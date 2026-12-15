# `@omnisolo/agent-swarm-trajectory`

Zero-dependency, CSP-safe, Light-DOM CSS-token-themeable embeddable trajectory and log viewer template for `agent-swarm` runs.

## Host Theming (No Iframes Required)

Import the stylesheet and override `--swarm-*` CSS custom properties on your wrapper element:

```css
@import "@omnisolo/agent-swarm-trajectory/trajectory.css";

.my-host-trajectory .swarm-traj {
  --swarm-bg: var(--host-bg);
  --swarm-surface: var(--host-surface);
  --swarm-border: var(--host-border);
  --swarm-text: var(--host-text);
  --swarm-accent: var(--host-accent);
  --swarm-accent-text: var(--host-accent-text);
}
```

Use `mountTrajectoryTemplate(el, doc, { sanitizeText })` for vanilla DOM hosts (strictly `document.createElement` + `textContent`, zero `innerHTML`), or use the headless `normalizeTrajectory` / `filterTrajectoryEntries` / `paginateTrajectoryEntries` helpers with your own React/Vue/Svelte JSX and the `.swarm-traj*` classes.

Licensed under Apache-2.0.
