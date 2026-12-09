//! A stand-in AuthZEN 1.0 PDP for the README demo (`demo/setup.sh`), so the
//! demo runs on loopback without downloading the OPA AuthZEN plugin. It
//! serves the PDP metadata (§9.2) and the access evaluation API (§6) on the
//! address given as the first argument, and decides like
//! `examples/traefik/policy.rego`: any signed-in caller may list and read
//! todos, and only a caller whose `role` is `editor` may change or delete one.
//! Not for anything but the demo.

use std::net::SocketAddr;

use axum::Json;
use axum::routing::{get, post};
use serde_json::{Value, json};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:28181".into())
        .parse()?;
    let base = format!("http://{addr}");
    let metadata = json!({
        "policy_decision_point": base,
        "access_evaluation_endpoint": format!("{base}/access/v1/evaluation"),
    });
    let app = axum::Router::new()
        .route(
            "/.well-known/authzen-configuration",
            get(move || async move { Json(metadata) }),
        )
        .route("/access/v1/evaluation", post(evaluate));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn evaluate(Json(request): Json<Value>) -> Json<Value> {
    Json(json!({ "decision": allow(&request) }))
}

fn allow(request: &Value) -> bool {
    let subject_type = request["subject"]["type"].as_str();
    let role = request["subject"]["properties"]["role"].as_str();
    let resource_type = request["resource"]["type"].as_str();
    let resource_id = request["resource"]["id"].as_str();
    let action = request["action"]["name"].as_str();
    match (resource_type, action) {
        (Some("route"), Some("GET")) => {
            subject_type == Some("identity") && resource_id == Some("/todos")
        }
        (Some("todo"), Some("can_read_todo")) => subject_type == Some("identity"),
        (Some("todo"), Some("can_update_todo" | "can_delete_todo")) => role == Some("editor"),
        _ => false,
    }
}
