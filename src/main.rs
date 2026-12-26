use std::{env, sync::Arc, time::Duration};

use adi::proxy::{ADIError, ADIProvisioningSession, ADIProxy, GRANDSLAM_DS_ID as DSID};
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, header::CACHE_CONTROL},
    response::Response,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use mac_adi_for_everywhere::PortableADI;
use serde_json::{Value, json};
mod legacy;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::timeout;

const LIMIT: usize = 64 * 1024;

const CLIENT_INFO: &str =
    "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

const USER_AGENT: &str = "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";

async fn client_info() -> Json<Value> {
    Json(json!({
        "client_info": CLIENT_INFO,
        "user_agent": USER_AGENT
    }))
}

async fn root(server: Arc<tokio::sync::Mutex<legacy::Server>>) -> Result<Json<Value>, StatusCode> {
    let device = server.lock().await.device().await.map_err(|reason| {
        if let Some(reason) = reason {
            eprintln!("Server provisioning unavailable: {reason}");
        }
        StatusCode::SERVICE_UNAVAILABLE
    })?;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut info = otp_headers(device.adi.as_ref()).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    info["X-Mme-Device-Id"] = json!(device.device_id);
    info["X-Apple-I-MD-LU"] = json!(device.local_user);
    info["X-Apple-I-Client-Time"] = json!(
        now.format(&Rfc3339)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    );
    info["X-Apple-I-SRL-NO"] = json!("0");
    info["X-Apple-I-TimeZone"] = json!("GMT");
    info["X-Apple-Locale"] = json!("en_US");
    info["X-MMe-Client-Info"] = json!(CLIENT_INFO);
    Ok(Json(info))
}

fn decode(data: &Value, key: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(data[key].as_str()?)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

fn identifier(data: &Value) -> Option<[u8; 16]> {
    decode(data, "identifier")?.get(..16)?.try_into().ok()
}

fn headers(data: &Value) -> Option<Value> {
    let state = decode(data, "adi_pb")?;
    let id = identifier(data)?;
    let Ok(adi) = PortableADI::from_state(id, &state) else {
        return Some(unprovisioned());
    };
    if !adi.is_machine_provisioned(DSID).ok()? {
        return Some(unprovisioned());
    }
    let mut result = otp_headers(&adi)?;
    result["result"] = json!("Headers");
    Some(result)
}

fn otp_headers(adi: &dyn ADIProxy) -> Option<Value> {
    let (mid, otp) = adi.request_otp(DSID).ok()?;
    let routing = adi.get_idms_routing(DSID).ok()?;
    Some(json!({
        "X-Apple-I-MD": STANDARD.encode(otp),
        "X-Apple-I-MD-M": STANDARD.encode(mid),
        "X-Apple-I-MD-RINFO": if routing == 0 { 17106176 } else { routing }.to_string()
    }))
}

fn unprovisioned() -> Value {
    json!({
        "result": "GetHeadersError",
        "message": ADIError::NotProvisioned.to_string()
    })
}

async fn get_headers(body: axum::body::Bytes) -> Json<Value> {
    let data = serde_json::from_slice(&body).ok();
    Json(data.as_ref().and_then(headers).unwrap_or_else(|| {
        json!({
            "result": "GetHeadersError", "message": "Invalid header request"
        })
    }))
}

async fn send(socket: &mut WebSocket, data: Value) -> Result<(), ()> {
    socket
        .send(Message::Text(data.to_string().into()))
        .await
        .map_err(|_| ())
}

async fn exchange(socket: &mut WebSocket, prompt: Value) -> Result<Value, &'static str> {
    send(socket, prompt).await.map_err(|_| "Disconnected")?;
    timeout(Duration::from_secs(30), async {
        loop {
            match socket.recv().await {
                Some(Ok(Message::Text(text))) => {
                    return Ok(serde_json::from_str(&text).unwrap_or(Value::Null));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Binary(_))) => return Ok(Value::Null),
                _ => return Err("Disconnected"),
            }
        }
    })
    .await
    .map_err(|_| "Timeout")?
}

async fn provision(socket: &mut WebSocket) -> Result<Value, &'static str> {
    let first = exchange(socket, json!({"result":"GiveIdentifier"})).await?;
    let adi = PortableADI::new(identifier(&first).ok_or("InvalidIdentifier")?);
    let start = exchange(socket, json!({"result":"GiveStartProvisioningData"})).await?;
    let spim = decode(&start, "spim").ok_or("StartProvisioningError")?;
    let (cpim, handle) = adi
        .start_provisioning(DSID, &spim)
        .map(|(cpim, session)| (cpim, session.into_id()))
        .map_err(|_| "StartProvisioningError")?;

    let finish = exchange(
        socket,
        json!({
            "result":"GiveEndProvisioningData", "cpim": STANDARD.encode(cpim)
        }),
    )
    .await?;
    let ptm = decode(&finish, "ptm").ok_or("EndProvisioningError")?;
    let tk = decode(&finish, "tk").ok_or("EndProvisioningError")?;
    adi.end_provisioning(ADIProvisioningSession::new(handle), &ptm, &tk)
        .map_err(|_| "EndProvisioningError")?;
    let state = adi
        .export_state()
        .ok()
        .flatten()
        .ok_or("EndProvisioningError")?;
    Ok(json!({"result":"ProvisioningSuccess", "adi_pb": STANDARD.encode(state)}))
}

async fn session(upgrade: WebSocketUpgrade) -> Response {
    upgrade
        .max_message_size(LIMIT)
        .max_frame_size(LIMIT)
        .on_upgrade(|mut socket| async move {
            let response = match provision(&mut socket).await {
                Ok(value) => value,
                Err("Disconnected") => return,
                Err(result) => json!({"result":result, "message":result}),
            };
            let _ = send(&mut socket, response).await;
            let _ = socket.send(Message::Close(None)).await;
        })
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let address = env::var("ANISETTE_BIND").unwrap_or_else(|_| "127.0.0.1:6969".into());
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => {}
        (Some(flag), None) if flag == "--fallback" => {}
        (Some(flag), None) if flag == "--help" || flag == "-h" => {
            println!(
                "Usage: {} [--fallback]\n  --fallback  Use the built-in iloader profile (already the default)",
                env!("CARGO_PKG_NAME")
            );
            return Ok(());
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Expected --fallback or --help",
            ));
        }
    };
    let server = Arc::new(tokio::sync::Mutex::new(legacy::Server::new()?));
    let app = Router::new()
        .route(
            "/",
            get(move || root(server)).head(|| async { StatusCode::OK }),
        )
        .route("/v3/client_info", get(client_info))
        .route("/v3/get_headers", post(get_headers))
        .route("/v3/provisioning_session", get(session))
        .layer(DefaultBodyLimit::max(LIMIT))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, "no-store".parse().unwrap());
                response.headers_mut().insert(
                    "implementation-version",
                    concat!("anisbackallright/", env!("CARGO_PKG_VERSION"))
                        .parse()
                        .unwrap(),
                );
                response
            },
        ));
    let listener = tokio::net::TcpListener::bind(&address).await?;
    println!("Listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await
}
