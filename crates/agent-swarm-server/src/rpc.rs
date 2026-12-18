//! Unary & streaming Protobuf RPC handlers (`/agent_swarm.v1.AgentSwarmService/*`).

use crate::{
    ApiError, CallerScope, EventsFormat, NegResult, NegotiatedError, ServerState, WireFormat, api_err_from_swarm,
    api_err_from_task, bind_caller_tenant, decode_pb, pb, pb_response, proto, require_operator_read,
    stream_task_events_response, wait_task_with_shutdown,
};
use agent_swarm_core::{SessionId, TaskId};
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;

pub(crate) async fn rpc_submit_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::SubmitTaskRequest = decode_pb(&state, &body, WireFormat::Protobuf, "SubmitTaskRequest")?;
    let task_pb = pb_req.task.ok_or_else(|| {
        NegotiatedError(WireFormat::Protobuf, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", "missing task"))
    })?;
    let mut req = proto::task_request_from_pb(task_pb).map_err(|e| {
        let msg = state.orchestrator.scrub_text(&format!("invalid task request: {e}"));
        NegotiatedError(WireFormat::Protobuf, ApiError::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg))
    })?;
    bind_caller_tenant(&mut req, &caller).map_err(|e| NegotiatedError(WireFormat::Protobuf, e))?;
    let handle = state
        .orchestrator
        .submit(req)
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, api_err_from_swarm(&state.orchestrator, e)))?;
    let id = handle.task_id.to_string();
    let result = if pb_req.wait {
        let res = wait_task_with_shutdown(&state, handle).await.map_err(|e| match e {
            Ok(te) => NegotiatedError(WireFormat::Protobuf, api_err_from_task(&state.orchestrator, te)),
            Err(api) => NegotiatedError(WireFormat::Protobuf, api),
        })?;
        Some(proto::task_result_to_pb(&res))
    } else {
        None
    };
    Ok(pb_response(
        StatusCode::OK,
        &pb::SubmitTaskResponse {
            events_url: format!("/v1/tasks/{id}/events"),
            status_url: format!("/v1/tasks/{id}"),
            task_id: id,
            result,
        },
    ))
}

pub(crate) async fn rpc_get_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::GetTaskRequest = decode_pb(&state, &body, WireFormat::Protobuf, "GetTaskRequest")?;
    let snap =
        state.orchestrator.task_for_tenant(&TaskId::new(pb_req.task_id.clone()), caller.tenant()).ok_or_else(|| {
            NegotiatedError(
                WireFormat::Protobuf,
                ApiError::new(StatusCode::NOT_FOUND, "TASK_NOT_FOUND", format!("task `{}` not found", pb_req.task_id)),
            )
        })?;
    Ok(pb_response(StatusCode::OK, &proto::task_snapshot_to_pb(&snap)))
}

pub(crate) async fn rpc_stream_events(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::StreamEventsRequest = decode_pb(&state, &body, WireFormat::Protobuf, "StreamEventsRequest")?;
    stream_task_events_response(
        &state,
        caller.tenant(),
        pb_req.task_id,
        pb_req.after_seq,
        EventsFormat::ProtobufStream,
        WireFormat::Protobuf,
    )
}

pub(crate) async fn rpc_cancel_task(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::CancelTaskRequest = decode_pb(&state, &body, WireFormat::Protobuf, "CancelTaskRequest")?;
    let cancelled = state.orchestrator.cancel_task_for_tenant(&TaskId::new(pb_req.task_id), caller.tenant());
    Ok(pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }))
}

pub(crate) async fn rpc_cancel_session(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::CancelSessionRequest = decode_pb(&state, &body, WireFormat::Protobuf, "CancelSessionRequest")?;
    let cancelled = state.orchestrator.cancel_session_for_tenant(&SessionId::new(pb_req.session_id), caller.tenant());
    Ok(pb_response(StatusCode::OK, &pb::CancelResponse { cancelled }))
}

pub(crate) async fn rpc_export_capsule(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::ExportCapsuleRequest = decode_pb(&state, &body, WireFormat::Protobuf, "ExportCapsuleRequest")?;
    let capsule = state
        .orchestrator
        .export_capsule_for_tenant(&SessionId::new(pb_req.session_id), caller.tenant())
        .await
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, api_err_from_swarm(&state.orchestrator, e)))?;
    Ok(pb_response(StatusCode::OK, &proto::capsule_to_pb(&capsule)))
}

pub(crate) async fn rpc_close_session(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    let pb_req: pb::CloseSessionRequest = decode_pb(&state, &body, WireFormat::Protobuf, "CloseSessionRequest")?;
    let closed = state
        .orchestrator
        .close_session_for_tenant(&SessionId::new(pb_req.session_id), caller.tenant())
        .await
        .map_err(|e| NegotiatedError(WireFormat::Protobuf, api_err_from_swarm(&state.orchestrator, e)))?;
    Ok(pb_response(StatusCode::OK, &pb::CloseSessionResponse { closed }))
}

pub(crate) async fn rpc_get_pool_status(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    require_operator_read(&caller).map_err(|e| NegotiatedError(WireFormat::Protobuf, e))?;
    let _req: pb::GetPoolStatusRequest = decode_pb(&state, &body, WireFormat::Protobuf, "GetPoolStatusRequest")?;
    Ok(pb_response(StatusCode::OK, &proto::pool_status_to_pb(&state.orchestrator.pool_status())))
}

pub(crate) async fn rpc_get_quota_status(
    State(state): State<ServerState>,
    Extension(caller): Extension<CallerScope>,
    body: axum::body::Bytes,
) -> NegResult<Response> {
    require_operator_read(&caller).map_err(|e| NegotiatedError(WireFormat::Protobuf, e))?;
    let _req: pb::GetQuotaStatusRequest = decode_pb(&state, &body, WireFormat::Protobuf, "GetQuotaStatusRequest")?;
    Ok(pb_response(StatusCode::OK, &proto::quota_status_to_pb(&state.orchestrator.quota_status())))
}
