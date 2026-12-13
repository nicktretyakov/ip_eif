#[macro_use]
extern crate rocket;

use ip_auth_eif::auth::{extract_features, AuthContext, AuthDecision, AuthenticationEngine};
use ip_auth_eif::ml::HotReloadForest;
use ip_auth_eif::{build_engine_from_config, EngineConfig};
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;
use rocket::State;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct GuardedAuthContext(pub AuthContext);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for GuardedAuthContext {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let ip = req
            .headers()
            .get_one("X-Forwarded-For")
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| req.client_ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));

        let token = req.headers().get_one("X-API-Token").map(|s| s.to_string());
        let timestamp = req
            .headers()
            .get_one("X-Debug-Timestamp")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            });

        let request_rate_per_min = req
            .headers()
            .get_one("X-Request-Rate")
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(12.0);

        let payload_size_bytes = req
            .headers()
            .get_one("Content-Length")
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(512.0);

        Outcome::Success(GuardedAuthContext(AuthContext {
            ip,
            token,
            timestamp,
            request_rate_per_min,
            payload_size_bytes,
        }))
    }
}

#[derive(Serialize)]
struct ApiResponse {
    status: String,
    decision: AuthDecision,
    anomaly_score: f64,
}

#[derive(Deserialize)]
struct ExternalCheckRequest {
    context: AuthContext,
}

#[get("/secure-resource")]
fn secure_resource(
    guarded_ctx: GuardedAuthContext,
    engine: &State<AuthenticationEngine>,
    forest: &State<Arc<HotReloadForest>>,
) -> (Status, Json<ApiResponse>) {
    let ctx = guarded_ctx.0;
    let score = forest.score(&extract_features(&ctx));
    let decision = engine.authenticate(&ctx);

    let (status, label) = match &decision {
        AuthDecision::Allow => (Status::Ok, "granted"),
        AuthDecision::Deny { .. } => (Status::Forbidden, "denied"),
    };

    (
        status,
        Json(ApiResponse {
            status: label.to_string(),
            decision,
            anomaly_score: score,
        }),
    )
}

#[post("/api/v1/evaluate", data = "<payload>")]
fn evaluate_external(
    payload: Json<ExternalCheckRequest>,
    engine: &State<AuthenticationEngine>,
    forest: &State<Arc<HotReloadForest>>,
) -> (Status, Json<ApiResponse>) {
    let ctx = &payload.context;
    let score = forest.score(&extract_features(ctx));
    let decision = engine.authenticate(ctx);

    let (status, label) = match &decision {
        AuthDecision::Allow => (Status::Ok, "granted"),
        AuthDecision::Deny { .. } => (Status::Forbidden, "denied"),
    };

    (
        status,
        Json(ApiResponse {
            status: label.to_string(),
            decision,
            anomaly_score: score,
        }),
    )
}

#[launch]
fn rocket() -> _ {
    let mut token_bindings = HashMap::new();
    token_bindings.insert("secret-client-token".to_string(), "192.168.1.100".to_string());

    let cfg = EngineConfig {
        model_path: "eif_model.json".to_string(),
        threshold: 0.62,
        allowed_cidrs: vec![
            ("192.168.1.0".to_string(), 24),
            ("127.0.0.0".to_string(), 8),
        ],
        blacklist: vec!["192.168.1.250".to_string()],
        token_bindings,
        max_requests_per_min: 60,
        retrain_every_n_requests: 500,
    };

    let (engine, hot_forest) = build_engine_from_config(cfg);

    rocket::build()
        .manage(engine)
        .manage(hot_forest)
        .mount("/", routes![secure_resource, evaluate_external])
}
