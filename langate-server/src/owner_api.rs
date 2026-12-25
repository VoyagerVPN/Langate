use std::sync::Arc;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use serde_json::{Value, json};

use crate::{
    db::{Networks, is_hex},
    error::ApiError,
};

const OWNER_BODY_LIMIT: usize = 4096;

pub struct OwnerApiState {
    pub networks: Arc<Networks>,
}

pub fn build_owner_router(state: Arc<OwnerApiState>) -> Router {
    Router::new()
        .fallback(any(handle_owner_request))
        .with_state(state)
}

async fn handle_owner_request(
    State(state): State<Arc<OwnerApiState>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    let outcome: Result<(StatusCode, Value), ApiError> = async {
        let raw_bytes = to_bytes(req.into_body(), OWNER_BODY_LIMIT)
            .await
            .map_err(|_| ApiError::payload_too_large("Invalid body size"))?;
        let data = if raw_bytes.is_empty() {
            Value::Object(Default::default())
        } else {
            let parsed: Value = serde_json::from_slice(&raw_bytes)
                .map_err(|_| ApiError::bad_request("Invalid request"))?;
            if !parsed.is_object() {
                return Err(ApiError::bad_request("Expected a JSON object"));
            }
            parsed
        };
        route_owner(&state.networks, &method, &path, &data).await
    }
    .await;

    match outcome {
        Ok((code, payload)) => (code, Json(payload)).into_response(),
        Err(err) => err.into_response(),
    }
}

pub async fn route_owner(
    api: &Networks,
    method: &Method,
    path: &str,
    data: &Value,
) -> Result<(StatusCode, Value), ApiError> {
    if *method == Method::GET && path == "/v1/instance" {
        let groups: Vec<String> = api
            .list_groups()
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let active: Vec<String> = api.engine().active_groups().await;
        return Ok((
            StatusCode::OK,
            json!({
                "engine": "easytier",
                "networks": groups,
                "active_networks": active,
            }),
        ));
    }

    if let Some(group) = path.strip_prefix("/v1/groups/") {
        if *method == Method::PUT && is_hex(group, 32) {
            let (status, payload) = api
                .create_group(group, data.get("name").and_then(Value::as_str))
                .await?;
            return Ok((
                StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
                payload,
            ));
        }
    }

    if let Some(rest) = path.strip_prefix("/v1/networks/") {
        if let Some((group, tail)) = rest.split_once('/') {
            if is_hex(group, 32) {
                if *method == Method::POST && tail == "invites" {
                    let token = api.issue(group).await?;
                    return Ok((
                        StatusCode::CREATED,
                        json!({ "token": token, "expires_in": 3600 }),
                    ));
                }
                if *method == Method::PUT && tail == "owner" {
                    api.assign_owner(group, data.get("node").and_then(Value::as_str))
                        .await?;
                    return Ok((StatusCode::OK, json!({})));
                }
            }
        }
    }

    Err(ApiError::not_found("Unknown endpoint"))
}

#[cfg(unix)]
pub async fn serve_owner_unix(
    socket_path: &std::path::Path,
    state: Arc<OwnerApiState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::FromRawFd;

    let listener = if std::env::var("LISTEN_PID").ok().as_deref()
        == Some(std::process::id().to_string().as_str())
        && std::env::var("LISTEN_FDS").ok().as_deref() == Some("1")
    {
        let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
        std_listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(std_listener)?
    } else {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(socket_path);
        let listener = tokio::net::UnixListener::bind(socket_path)?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
        listener
    };

    tracing::info!(path = %socket_path.display(), "owner Unix API listening");
    let app = build_owner_router(state);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let service = app.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let hyper_service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let svc = service.clone();
                        async move {
                            use tower::ServiceExt;
                            svc.oneshot(req.map(Body::new)).await
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, hyper_service)
                        .await;
                });
            }
        }
    }
    Ok(())
}

/// Minimal HTTP/1.1 client over the local root-only Unix domain socket.
#[cfg(unix)]
pub async fn owner_unix_call(
    socket_path: &std::path::Path,
    method: &str,
    path: &str,
    body: &Value,
) -> anyhow::Result<(u16, Value)> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;

    let stream = tokio::net::UnixStream::connect(socket_path).await?;
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let encoded = serde_json::to_vec(body)?;
    let req = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(encoded)))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed: Value = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, parsed))
}
