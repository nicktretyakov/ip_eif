use crate::ml::HotReloadForest;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub ip: IpAddr,
    pub token: Option<String>,
    pub timestamp: u64,
    pub request_rate_per_min: f64,
    pub payload_size_bytes: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AuthDecision {
    Allow,
    Deny { strategy: String, reason: String },
}

pub trait AuthStrategy: Send + Sync {
    fn name(&self) -> &'static str;
    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision;
}

pub struct IpListStrategy {
    pub blacklist: HashSet<IpAddr>,
    pub strict_whitelist: Option<HashSet<IpAddr>>,
}

impl AuthStrategy for IpListStrategy {
    fn name(&self) -> &'static str {
        "IpListStrategy"
    }

    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision {
        if self.blacklist.contains(&ctx.ip) {
            return AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: format!("IP {} находится в чёрном списке", ctx.ip),
            };
        }
        if let Some(ref whitelist) = self.strict_whitelist {
            if !whitelist.contains(&ctx.ip) {
                return AuthDecision::Deny {
                    strategy: self.name().to_string(),
                    reason: format!("IP {} отсутствует в белом списке", ctx.ip),
                };
            }
        }
        AuthDecision::Allow
    }
}

#[derive(Debug, Clone)]
pub struct Ipv4Cidr {
    pub network: u32,
    pub mask: u32,
}

impl Ipv4Cidr {
    pub fn new(base: Ipv4Addr, prefix_len: u8) -> Self {
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len.min(32))
        };
        let network = u32::from(base) & mask;
        Self { network, mask }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

pub struct CidrStrategy {
    pub allowed_cidrs: Vec<Ipv4Cidr>,
}

impl AuthStrategy for CidrStrategy {
    fn name(&self) -> &'static str {
        "CidrStrategy"
    }

    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision {
        if self.allowed_cidrs.is_empty() {
            return AuthDecision::Allow;
        }
        match ctx.ip {
            IpAddr::V4(v4) => {
                if self.allowed_cidrs.iter().any(|cidr| cidr.contains(v4)) {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Deny {
                        strategy: self.name().to_string(),
                        reason: format!("IP {} не входит в разрешённые подсети CIDR", v4),
                    }
                }
            }
            IpAddr::V6(_) => AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: "IPv6 не разрешён политикой CIDR".to_string(),
            },
        }
    }
}

pub struct RateLimitStrategy {
    pub max_requests: usize,
    pub window_secs: u64,
    history: Mutex<HashMap<IpAddr, VecDeque<u64>>>,
}

impl RateLimitStrategy {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self {
            max_requests,
            window_secs,
            history: Mutex::new(HashMap::new()),
        }
    }
}

impl AuthStrategy for RateLimitStrategy {
    fn name(&self) -> &'static str {
        "RateLimitStrategy"
    }

    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision {
        let mut map = self.history.lock().unwrap();
        let queue = map.entry(ctx.ip).or_default();

        while let Some(&front) = queue.front() {
            if ctx.timestamp.saturating_sub(front) > self.window_secs {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.max_requests {
            return AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: format!(
                    "Превышен лимит запросов ({} за {} сек) для IP {}",
                    self.max_requests, self.window_secs, ctx.ip
                ),
            };
        }

        queue.push_back(ctx.timestamp);
        AuthDecision::Allow
    }
}

pub struct TokenIpBindingStrategy {
    pub bindings: HashMap<String, IpAddr>,
}

impl AuthStrategy for TokenIpBindingStrategy {
    fn name(&self) -> &'static str {
        "TokenIpBindingStrategy"
    }

    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision {
        let Some(ref token) = ctx.token else {
            return AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: "Отсутствует API-токен".to_string(),
            };
        };

        match self.bindings.get(token) {
            Some(&bound_ip) if bound_ip == ctx.ip => AuthDecision::Allow,
            Some(_) => AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: format!("Токен привязан к другому IP-адресу (текущий: {})", ctx.ip),
            },
            None => AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: "Неизвестный API-токен".to_string(),
            },
        }
    }
}

pub fn extract_features(ctx: &AuthContext) -> Vec<f64> {
    let (oct1, oct2, oct3, oct4) = match ctx.ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] as f64, o[1] as f64, o[2] as f64, o[3] as f64)
        }
        IpAddr::V6(_) => (255.0, 255.0, 255.0, 255.0),
    };

    let hour_of_day = ((ctx.timestamp % 86400) / 3600) as f64;
    let has_token = if ctx.token.is_some() { 1.0 } else { 0.0 };

    vec![
        oct1 / 255.0,
        oct2 / 255.0,
        oct3 / 255.0,
        oct4 / 255.0,
        hour_of_day / 24.0,
        has_token,
        (ctx.request_rate_per_min / 100.0).min(5.0),
        (ctx.payload_size_bytes / 10_000.0).min(5.0),
    ]
}

pub struct MlAnomalyStrategy {
    pub forest: Arc<HotReloadForest>,
    pub threshold: f64,
}

impl AuthStrategy for MlAnomalyStrategy {
    fn name(&self) -> &'static str {
        "MlAnomalyStrategy (Hot-Reload EIF)"
    }

    fn evaluate(&self, ctx: &AuthContext) -> AuthDecision {
        let features = extract_features(ctx);
        let score = self.forest.score(&features);

        if score > self.threshold {
            AuthDecision::Deny {
                strategy: self.name().to_string(),
                reason: format!(
                    "Обнаружена аномалия: score = {:.4} > threshold = {:.4}",
                    score, self.threshold
                ),
            }
        } else {
            AuthDecision::Allow
        }
    }
}

pub struct AuthenticationEngine {
    strategies: Vec<Box<dyn AuthStrategy>>,
    forest: Option<Arc<HotReloadForest>>,
    samples_since_retrain: Mutex<usize>,
    is_retraining: Arc<AtomicUsize>,
}

impl AuthenticationEngine {
    pub fn new(
        strategies: Vec<Box<dyn AuthStrategy>>,
        forest: Option<Arc<HotReloadForest>>,
    ) -> Self {
        Self {
            strategies,
            forest,
            samples_since_retrain: Mutex::new(0),
            is_retraining: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn authenticate(&self, ctx: &AuthContext) -> AuthDecision {
        for strategy in &self.strategies {
            if let decision @ AuthDecision::Deny { .. } = strategy.evaluate(ctx) {
                return decision;
            }
        }

        if let Some(ref forest) = self.forest {
            let features = extract_features(ctx);
            let should_retrain = {
                let mut counter = self.samples_since_retrain.lock().unwrap();
                forest.record_normal_sample(features, &mut counter)
            };

            if should_retrain && self.is_retraining.swap(1, Ordering::SeqCst) == 0 {
                let forest_clone = Arc::clone(forest);
                let flag = Arc::clone(&self.is_retraining);
                std::thread::spawn(move || {
                    let _ = forest_clone.retrain_and_swap();
                    flag.store(0, Ordering::SeqCst);
                });
            }
        }

        AuthDecision::Allow
    }
}
