pub mod auth;
pub mod ml;

use auth::{
    extract_features, AuthContext, AuthDecision, AuthenticationEngine, CidrStrategy,
    IpListStrategy, Ipv4Cidr, MlAnomalyStrategy, RateLimitStrategy, TokenIpBindingStrategy,
};
use ml::{CustomIsolationForest, HotReloadForest};
#[cfg(feature = "napi-addon")]
use napi::bindgen_prelude::*;
#[cfg(feature = "napi-addon")]
use napi_derive::napi;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
pub struct EngineConfig {
    pub model_path: String,
    pub threshold: f64,
    pub allowed_cidrs: Vec<(String, u8)>,
    pub blacklist: Vec<String>,
    pub token_bindings: HashMap<String, String>,
    pub max_requests_per_min: usize,
    pub retrain_every_n_requests: usize,
}

#[derive(Serialize)]
pub struct EvaluationOutput {
    pub allowed: bool,
    pub anomaly_score: f64,
    pub decision: AuthDecision,
}

pub fn build_engine_from_config(cfg: EngineConfig) -> (AuthenticationEngine, Arc<HotReloadForest>) {
    let mut rng = StdRng::seed_from_u64(42);
    let model_path = PathBuf::from(&cfg.model_path);

    let (initial_forest, seed_data) = if model_path.exists() {
        let loaded = CustomIsolationForest::load_from_disk(&model_path)
            .expect("Ошибка чтения файла модели с диска");
        (loaded, Vec::new())
    } else {
        let mut synthetic = Vec::with_capacity(10_000);
        for _ in 0..10_000 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, rng.gen_range(10..=200)));
            let timestamp = (rng.gen_range(9..=19) * 3600) + rng.gen_range(0..3600);
            let ctx = AuthContext {
                ip,
                token: Some("valid".to_string()),
                timestamp,
                request_rate_per_min: rng.gen_range(5.0..25.0),
                payload_size_bytes: rng.gen_range(200.0..2000.0),
            };
            synthetic.push(extract_features(&ctx));
        }
        let forest = CustomIsolationForest::fit(&synthetic, 300, 512, &mut rng);
        let _ = forest.save_to_disk(&model_path);
        (forest, synthetic)
    };

    let hot_forest = Arc::new(HotReloadForest::new(
        initial_forest,
        seed_data,
        model_path,
        10_000,
        cfg.retrain_every_n_requests,
        300,
        512,
    ));

    let blacklist: HashSet<IpAddr> = cfg
        .blacklist
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();

    let allowed_cidrs: Vec<Ipv4Cidr> = cfg
        .allowed_cidrs
        .iter()
        .filter_map(|(ip_str, mask)| {
            ip_str
                .parse::<Ipv4Addr>()
                .ok()
                .map(|ip| Ipv4Cidr::new(ip, *mask))
        })
        .collect();

    let mut bindings = HashMap::new();
    for (tok, ip_str) in cfg.token_bindings {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            bindings.insert(tok, ip);
        }
    }

    let engine = AuthenticationEngine::new(
        vec![
            Box::new(IpListStrategy {
                blacklist,
                strict_whitelist: None,
            }),
            Box::new(CidrStrategy { allowed_cidrs }),
            Box::new(RateLimitStrategy::new(cfg.max_requests_per_min, 60)),
            Box::new(TokenIpBindingStrategy { bindings }),
            Box::new(MlAnomalyStrategy {
                forest: Arc::clone(&hot_forest),
                threshold: cfg.threshold,
            }),
        ],
        Some(Arc::clone(&hot_forest)),
    );

    (engine, hot_forest)
}

#[cfg_attr(feature = "napi-addon", napi)]
pub struct JsAuthEngine {
    engine: AuthenticationEngine,
    forest: Arc<HotReloadForest>,
}

#[cfg(feature = "napi-addon")]
#[napi]
impl JsAuthEngine {
    #[napi(constructor)]
    pub fn new(config_json: String) -> Result<Self> {
        let cfg: EngineConfig = serde_json::from_str(&config_json)
            .map_err(|e| Error::from_reason(format!("Некорректный JSON конфигурации: {}", e)))?;
        let (engine, forest) = build_engine_from_config(cfg);
        Ok(Self { engine, forest })
    }

    #[napi]
    pub fn evaluate(
        &self,
        ip: String,
        token: Option<String>,
        timestamp: i64,
        request_rate_per_min: f64,
        payload_size_bytes: f64,
    ) -> Result<String> {
        let parsed_ip: IpAddr = ip
            .parse()
            .map_err(|_| Error::from_reason("Некорректный формат IP-адреса"))?;

        let ctx = AuthContext {
            ip: parsed_ip,
            token,
            timestamp: timestamp.max(0) as u64,
            request_rate_per_min,
            payload_size_bytes,
        };

        let score = self.forest.score(&extract_features(&ctx));
        let decision = self.engine.authenticate(&ctx);

        let output = EvaluationOutput {
            allowed: decision == AuthDecision::Allow,
            anomaly_score: score,
            decision,
        };

        serde_json::to_string(&output)
            .map_err(|e| Error::from_reason(format!("Ошибка сериализации: {}", e)))
    }

    #[napi]
    pub fn force_retrain(&self) -> Result<()> {
        self.forest
            .retrain_and_swap()
            .map_err(|e| Error::from_reason(format!("Ошибка переобучения: {}", e)))
    }
}

#[no_mangle]
pub unsafe extern "C" fn auth_engine_create(config_json_ptr: *const c_char) -> *mut JsAuthEngine {
    if config_json_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let c_str = CStr::from_ptr(config_json_ptr);
    let Ok(json_str) = c_str.to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(cfg) = serde_json::from_str::<EngineConfig>(json_str) else {
        return std::ptr::null_mut();
    };
    let (engine, forest) = build_engine_from_config(cfg);
    Box::into_raw(Box::new(JsAuthEngine { engine, forest }))
}

#[no_mangle]
pub unsafe extern "C" fn auth_engine_evaluate_json(
    engine_ptr: *const JsAuthEngine,
    ctx_json_ptr: *const c_char,
) -> *mut c_char {
    if engine_ptr.is_null() || ctx_json_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let wrapper = &*engine_ptr;
    let Ok(ctx_str) = CStr::from_ptr(ctx_json_ptr).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(ctx) = serde_json::from_str::<AuthContext>(ctx_str) else {
        return std::ptr::null_mut();
    };

    let score = wrapper.forest.score(&extract_features(&ctx));
    let decision = wrapper.engine.authenticate(&ctx);
    let out = EvaluationOutput {
        allowed: decision == AuthDecision::Allow,
        anomaly_score: score,
        decision,
    };

    let json = serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string());
    CString::new(json).unwrap().into_raw()
}

#[no_mangle]
pub unsafe extern "C" fn auth_engine_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[no_mangle]
pub unsafe extern "C" fn auth_engine_destroy(engine_ptr: *mut JsAuthEngine) {
    if !engine_ptr.is_null() {
        drop(Box::from_raw(engine_ptr));
    }
}
