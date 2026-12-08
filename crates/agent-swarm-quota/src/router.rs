//! Prompt-prefix affinity routing and harness fallback chains.

use agent_swarm_core::HarnessKind;
use sha2::{Digest, Sha256};

/// Sticky router: prompts sharing the same leading `prefix_bytes` map to the
/// same candidate (so provider-side KV / prompt caches stay warm), using
/// rendezvous (highest-random-weight) hashing so that adding or removing a
/// candidate only moves the keys that must move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvPrefixRouter {
    prefix_bytes: usize,
}

fn first_u64(digest: &[u8]) -> u64 {
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(buf)
}

impl KvPrefixRouter {
    /// Router keyed on the first `prefix_bytes` bytes of the prompt
    /// (rounded down to a char boundary). `0` keys on the whole prompt.
    pub fn new(prefix_bytes: usize) -> Self {
        KvPrefixRouter { prefix_bytes }
    }

    /// Configured prefix length.
    pub fn prefix_bytes(&self) -> usize {
        self.prefix_bytes
    }

    fn prefix<'p>(&self, prompt: &'p str) -> &'p str {
        if self.prefix_bytes == 0 || prompt.len() <= self.prefix_bytes {
            return prompt;
        }
        let mut end = self.prefix_bytes;
        while !prompt.is_char_boundary(end) {
            end -= 1;
        }
        &prompt[..end]
    }

    /// Stable 64-bit hash of the prompt's routing prefix.
    pub fn prefix_hash(&self, prompt: &str) -> u64 {
        first_u64(&Sha256::digest(self.prefix(prompt).as_bytes()))
    }

    /// Pick the candidate with the highest rendezvous score for `prompt`.
    /// Ties (practically impossible) resolve to the lexicographically
    /// smaller candidate. `None` when `candidates` is empty.
    pub fn pick<'a>(&self, prompt: &str, candidates: &'a [String]) -> Option<&'a String> {
        let key = self.prefix_hash(prompt).to_be_bytes();
        candidates
            .iter()
            .map(|c| {
                let mut h = Sha256::new();
                h.update(key);
                h.update([0_u8]);
                h.update(c.as_bytes());
                (first_u64(&h.finalize()), c)
            })
            .max_by(|(sa, ca), (sb, cb)| sa.cmp(sb).then_with(|| cb.cmp(ca)))
            .map(|(_, c)| c)
    }
}

/// Ordered list of harnesses to try when the preferred one is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FallbackChain {
    chain: Vec<HarnessKind>,
}

impl FallbackChain {
    /// Build a chain; duplicates are dropped (first occurrence wins).
    pub fn new(chain: Vec<HarnessKind>) -> Self {
        let mut out: Vec<HarnessKind> = Vec::with_capacity(chain.len());
        for k in chain {
            if !out.contains(&k) {
                out.push(k);
            }
        }
        FallbackChain { chain: out }
    }

    /// Chain contents in order.
    pub fn as_slice(&self) -> &[HarnessKind] {
        &self.chain
    }

    /// First eligible harness strictly after `after` (from the start when
    /// `after` is `None` or not in the chain; `after` itself is never
    /// returned). No wrap-around.
    pub fn next_eligible(
        &self,
        after: Option<&HarnessKind>,
        is_eligible: impl Fn(&HarnessKind) -> bool,
    ) -> Option<HarnessKind> {
        let start = after.and_then(|a| self.chain.iter().position(|k| k == a)).map_or(0, |p| p + 1);
        self.chain[start..].iter().filter(|k| after != Some(*k)).find(|k| is_eligible(k)).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("worker-{i}")).collect()
    }

    #[test]
    fn prefix_hash_ignores_suffix_and_respects_char_boundaries() {
        let r = KvPrefixRouter::new(16);
        let sys = "You are a careful reviewer. Task: ";
        assert_eq!(r.prefix_hash(&format!("{sys}A")), r.prefix_hash(&format!("{sys}B")));
        assert_ne!(r.prefix_hash("short a"), r.prefix_hash("short b"));
        // multibyte chars straddling the boundary must not panic
        let p = "ééééééééééé"; // 2 bytes each
        let r7 = KvPrefixRouter::new(7);
        assert_eq!(r7.prefix(p), "ééé");
        assert_eq!(r7.prefix_hash(p), r7.prefix_hash("éééé"));
        let whole = KvPrefixRouter::new(0);
        assert_ne!(whole.prefix_hash(&format!("{sys}A")), whole.prefix_hash(&format!("{sys}B")));
        assert_eq!(r.prefix_bytes(), 16);
    }

    #[test]
    fn pick_is_sticky_and_deterministic() {
        let r = KvPrefixRouter::new(64);
        let c = names(5);
        assert!(r.pick("x", &[]).is_none());
        for i in 0..50 {
            let prompt = format!("shared-system-prompt-{i} :: question");
            let a = r.pick(&prompt, &c).unwrap();
            for _ in 0..3 {
                assert_eq!(r.pick(&prompt, &c), Some(a));
            }
            // candidate order does not matter
            let mut rev = c.clone();
            rev.reverse();
            assert_eq!(r.pick(&prompt, &rev).unwrap(), a);
        }
    }

    #[test]
    fn pick_spreads_load() {
        let r = KvPrefixRouter::new(64);
        let c = names(4);
        let mut counts = std::collections::HashMap::new();
        for i in 0..4_000 {
            *counts.entry(r.pick(&format!("prompt {i}"), &c).unwrap().clone()).or_insert(0) += 1;
        }
        assert_eq!(counts.len(), 4);
        assert!(counts.values().all(|&n| n > 800 && n < 1_200), "{counts:?}");
    }

    #[test]
    fn minimal_remap_on_membership_change() {
        let r = KvPrefixRouter::new(64);
        let c = names(5);
        let removed = &c[2];
        let fewer: Vec<String> = c.iter().filter(|x| *x != removed).cloned().collect();
        let mut more = c.clone();
        more.push("worker-new".into());
        let mut moved_on_add = 0;
        for i in 0..2_000 {
            let p = format!("prompt {i}");
            let before = r.pick(&p, &c).unwrap();
            let after = r.pick(&p, &fewer).unwrap();
            if before != removed {
                assert_eq!(before, after, "key not on removed node must stay");
            }
            let grown = r.pick(&p, &more).unwrap();
            if grown != before {
                assert_eq!(grown, "worker-new", "keys only move to the new node");
                moved_on_add += 1;
            }
        }
        // ~1/6 of keys move to the new node
        assert!(moved_on_add > 200 && moved_on_add < 500, "{moved_on_add}");
    }

    #[test]
    fn fallback_chain_order_and_eligibility() {
        let chain = FallbackChain::new(vec![
            HarnessKind::Codex,
            HarnessKind::ClaudeCode,
            HarnessKind::Codex,
            HarnessKind::OpenCode,
            HarnessKind::Goose,
        ]);
        assert_eq!(chain.as_slice().len(), 4);
        assert_eq!(chain.next_eligible(None, |_| true), Some(HarnessKind::Codex));
        assert_eq!(chain.next_eligible(Some(&HarnessKind::Codex), |_| true), Some(HarnessKind::ClaudeCode));
        assert_eq!(
            chain.next_eligible(Some(&HarnessKind::Codex), |k| *k != HarnessKind::ClaudeCode),
            Some(HarnessKind::OpenCode)
        );
        assert_eq!(chain.next_eligible(Some(&HarnessKind::Goose), |_| true), None);
        // `after` outside the chain: start from the beginning, never return `after`
        assert_eq!(chain.next_eligible(Some(&HarnessKind::AcpV1), |_| true), Some(HarnessKind::Codex));
        assert_eq!(chain.next_eligible(None, |_| false), None);
        assert_eq!(FallbackChain::default().next_eligible(None, |_| true), None);
    }
}
