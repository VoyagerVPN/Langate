use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use blake2::{Blake2sMac, digest::{Mac, consts::U8}};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Value, json};

use crate::{
    config::SERVER_REVISION,
    db::{LoginBudget, Networks, is_hex},
    error::ApiError,
};

const DEFAULT_BODY_LIMIT: usize = 4096;
const AVATAR_BODY_LIMIT: usize = 1_411_024;

type Blake2sTag = Blake2sMac<U8>;

pub trait LogSink: Send + Sync {
    fn write_line(&self, line: &str);
}

struct TracingLogSink;
impl LogSink for TracingLogSink {
    fn write_line(&self, line: &str) {
        tracing::info!(target: "langate_client_api", "{line}");
    }
}

pub struct ClientApiState {
    pub networks: Arc<Networks>,
    pub udp_endpoint: String,
    pub stun_servers: Vec<String>,
    pub maintenance_flag: PathBuf,
    pub login_budget: LoginBudget,
    pub log_key: [u8; 32],
    pub log_sink: Arc<dyn LogSink>,
}

impl ClientApiState {
    pub fn new(
        networks: Arc<Networks>,
        udp_endpoint: String,
        stun_servers: Vec<String>,
        maintenance_flag: PathBuf,
    ) -> Self {
        let mut log_key = [0u8; 32];
        OsRng.fill_bytes(&mut log_key);
        Self {
            networks,
            udp_endpoint,
            stun_servers,
            maintenance_flag,
            login_budget: LoginBudget::new(12, 60),
            log_key,
            log_sink: Arc::new(TracingLogSink),
        }
    }

    pub fn with_log_sink(mut self, sink: Arc<dyn LogSink>) -> Self {
        self.log_sink = sink;
        self
    }

    fn tag_ticket(&self, token: &str) -> String {
        let mut mac = Blake2sTag::new_from_slice(&self.log_key).expect("32-byte key");
        mac.update(token.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

pub fn build_client_router(state: Arc<ClientApiState>) -> Router {
    Router::new()
        .fallback(any(handle_client_request))
        .with_state(state)
}

fn stage_for_path(path: &str) -> &'static str {
    match path {
        "/v1/login" => "login",
        "/v1/bootstrap" => "bootstrap",
        "/v1/redeem" => "redeem",
        "/v1/profile" => "profile",
        "/v1/sync" => "sync",
        "/v1/share" => "share",
        "/v1/avatar" => "avatar",
        "/v1/nickname" => "nickname",
        "/v1/manage" => "manage",
        "/v1/ping" => "ping",
        "/v1/leave" => "leave",
        "/v1/ssh/request" => "ssh_request",
        "/v1/ssh/respond" => "ssh_respond",
        _ => "unknown",
    }
}

fn reason_for_error(message: &str) -> &'static str {
    match message {
        "Invalid network credentials" => "invalid_network_credentials",
        "Invalid credential" => "invalid_credential",
        "Invalid or expired invitation" => "invalid_or_expired_invitation",
        "Invitation already used" => "invitation_already_used",
        "Invitations are disabled" => "invitations_are_disabled",
        "Waiting for network join" => "waiting_for_network_join",
        "Membership revoked" => "membership_revoked",
        "Network engine unavailable" => "network_engine_unavailable",
        "Invalid network engine response" => "invalid_network_engine_response",
        "Session already enrolled" => "session_already_enrolled",
        "Network is full" => "network_is_full",
        "Network deleted" => "network_deleted",
        "Invalid session" => "invalid_session",
        "Invalid membership" => "invalid_membership",
        "Too many login attempts" => "too_many_login_attempts",
        "Invalid nickname" => "invalid_nickname",
        "Invalid node" => "invalid_node",
        "Invalid request" => "invalid_request",
        "Invalid body size" => "invalid_body_size",
        "Expected a JSON object" => "expected_a_json_object",
        "Local service unavailable" => "local_service_unavailable",
        "Client access only" => "client_access_only",
        "Unknown private network" => "unknown_private_network",
        "Invalid participant" => "invalid_participant",
        "Unknown participant" => "unknown_participant",
        "Invalid SSH request response" => "invalid_ssh_request_response",
        "Unknown SSH request" => "unknown_ssh_request",
        "SSH request already closed" => "ssh_request_already_closed",
        "Invalid SSH public key" => "invalid_ssh_public_key",
        "SSH request already has a key" => "ssh_request_already_has_key",
        "The server is updating" => "the_server_is_updating",
        "Invalid SSH grant" => "invalid_ssh_grant",
        "SSH access is already granted" => "ssh_access_is_already_granted",
        "Network management permission required" => "network_management_permission_required",
        "Owner permission required" => "owner_permission_required",
        _ => "request_failed",
    }
}

fn check_content_headers(headers: &HeaderMap, limit: usize) -> Result<(), ApiError> {
    if headers.contains_key("transfer-encoding") {
        return Err(ApiError::bad_request("Invalid body size"));
    }
    let lengths: Vec<_> = headers.get_all("content-length").iter().collect();
    if lengths.len() > 1 {
        return Err(ApiError::bad_request("Invalid body size"));
    }
    if let Some(raw) = lengths.first() {
        let s = raw
            .to_str()
            .map_err(|_| ApiError::bad_request("Invalid body size"))?;
        if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::bad_request("Invalid body size"));
        }
        let parsed: usize = s
            .parse()
            .map_err(|_| ApiError::bad_request("Invalid body size"))?;
        if parsed > limit {
            return Err(ApiError::payload_too_large("Invalid body size"));
        }
    }
    Ok(())
}

async fn handle_client_request(
    State(state): State<Arc<ClientApiState>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let limit = if method == Method::POST && path == "/v1/avatar" {
        AVATAR_BODY_LIMIT
    } else {
        DEFAULT_BODY_LIMIT
    };

    let mut request_data = Value::Object(Default::default());
    let outcome: Result<(StatusCode, Value), ApiError> = async {
        check_content_headers(req.headers(), limit)?;
        let raw_bytes = to_bytes(req.into_body(), limit)
            .await
            .map_err(|_| ApiError::payload_too_large("Invalid body size"))?;
        if !raw_bytes.is_empty() {
            let parsed: Value = serde_json::from_slice(&raw_bytes)
                .map_err(|_| ApiError::bad_request("Invalid request"))?;
            if !parsed.is_object() {
                return Err(ApiError::bad_request("Expected a JSON object"));
            }
            request_data = parsed;
        }
        route_client(&state, &method, &path, &request_data).await
    }
    .await;

    let (status, body) = match outcome {
        Ok((code, payload)) => (code, payload),
        Err(err) => (err.status, json!({ "error": err.message })),
    };

    let stage = stage_for_path(&path);
    let reason = if status.as_u16() < 400 {
        "ok"
    } else {
        body.get("error")
            .and_then(Value::as_str)
            .map(reason_for_error)
            .unwrap_or("request_failed")
    };
    let ticket_source = match path.as_str() {
        "/v1/login" | "/v1/share" => &body,
        _ => &request_data,
    };
    let ticket_tag = match path.as_str() {
        "/v1/login" | "/v1/share" | "/v1/bootstrap" | "/v1/redeem" => ticket_source
            .get("token")
            .and_then(Value::as_str)
            .filter(|tok| is_hex(tok, 64))
            .map(|tok| state.tag_ticket(tok))
            .unwrap_or_else(|| "-".to_owned()),
        _ => "-".to_owned(),
    };
    state.log_sink.write_line(&format!(
        "stage={stage} status={} reason={reason} ticket={ticket_tag}",
        status.as_u16()
    ));

    (status, Json(body)).into_response()
}

fn attach_transport_endpoints(state: &ClientApiState, mut profile: Value) -> Value {
    if let Some(obj) = profile.as_object_mut() {
        obj.insert(
            "endpoint".into(),
            Value::String(state.udp_endpoint.clone()),
        );
        obj.insert("stun_servers".into(), json!(state.stun_servers));
    }
    profile
}

pub async fn route_client(
    state: &ClientApiState,
    method: &Method,
    path: &str,
    data: &Value,
) -> Result<(StatusCode, Value), ApiError> {
    if *method != Method::POST {
        return Err(ApiError::forbidden("Client access only"));
    }
    if path == "/v1/ping" {
        return Ok((StatusCode::OK, json!({ "server_revision": SERVER_REVISION })));
    }
    if state.maintenance_flag.exists() {
        return Err(ApiError::unavailable("The server is updating"));
    }

    let api = &state.networks;
    let str_field = |k: &str| data.get(k).and_then(Value::as_str);

    match path {
        "/v1/bootstrap" => Ok((StatusCode::OK, api.lookup(str_field("token")).await?)),
        "/v1/login" => {
            let _permit = state.login_budget.admit()?;
            let token = api.login(str_field("name"), str_field("password")).await?;
            Ok((StatusCode::OK, json!({ "token": token })))
        }
        "/v1/redeem" => {
            let profile = api
                .redeem(str_field("token"), str_field("session"), str_field("nick"))
                .await?;
            Ok((StatusCode::OK, attach_transport_endpoints(state, profile)))
        }
        "/v1/profile" => {
            let profile = api.profile(str_field("session")).await?;
            Ok((StatusCode::OK, attach_transport_endpoints(state, profile)))
        }
        "/v1/leave" => Ok((StatusCode::OK, api.leave(str_field("session")).await?)),
        "/v1/ssh/request" => {
            let reply = api
                .request_ssh(
                    str_field("session"),
                    str_field("recipient"),
                    str_field("public_key"),
                )
                .await?;
            Ok((StatusCode::OK, reply))
        }
        "/v1/ssh/respond" => {
            let reply = api
                .respond_ssh(
                    str_field("session"),
                    str_field("id"),
                    str_field("decision"),
                    data.get("grant").cloned(),
                )
                .await?;
            Ok((StatusCode::OK, reply))
        }
        "/v1/sync" => {
            let session = str_field("session");
            let network = str_field("network").map(str::to_owned);
            let avatar_revision = str_field("avatar_revision").map(str::to_owned);
            let include_ssh = data.get("ssh_requests") == Some(&Value::Bool(true));
            let mut snapshot = api
                .sync(
                    session,
                    str_field("nick"),
                    avatar_revision,
                    network.clone(),
                    include_ssh,
                )
                .await?;
            snapshot["server_revision"] = json!(SERVER_REVISION);
            snapshot["stun_servers"] = json!(state.stun_servers);

            let expiry = data
                .get("credential_expires_at")
                .and_then(|v| (!v.is_boolean()).then(|| v.as_i64()).flatten());
            if let Some(exp) = expiry {
                if network.as_deref() == snapshot.get("id").and_then(Value::as_str)
                    && exp >= 0
                    && exp <= api.now()
                {
                    let profile = api.profile(session).await?;
                    snapshot["transport_profile"] = attach_transport_endpoints(state, profile);
                }
            }
            Ok((StatusCode::OK, snapshot))
        }
        "/v1/avatar" => Ok((
            StatusCode::OK,
            api.manage(str_field("session"), Some("avatar"), str_field("value"))
                .await?,
        )),
        "/v1/nickname" => Ok((
            StatusCode::OK,
            api.rename_member(str_field("session"), str_field("node"), str_field("nick"))
                .await?,
        )),
        "/v1/manage" => Ok((
            StatusCode::OK,
            api.manage(
                str_field("session"),
                str_field("action"),
                str_field("value"),
            )
            .await?,
        )),
        "/v1/share" => {
            let token = api.share(str_field("session")).await?;
            Ok((StatusCode::OK, json!({ "token": token })))
        }
        _ => Err(ApiError::forbidden("Client access only")),
    }
}

/// Test helper sink that captures every privacy-filtered client log line.
#[derive(Default)]
pub struct MemoryLogSink {
    pub lines: Mutex<Vec<String>>,
}

impl LogSink for MemoryLogSink {
    fn write_line(&self, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }
}
