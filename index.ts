import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { JsAuthEngine } = require('./ip_auth_eif.node');

export interface EvaluationResult {
  allowed: boolean;
  anomaly_score: number;
  decision: 'Allow' | { Deny: { strategy: string; reason: string } };
}

const engine = new JsAuthEngine(
  JSON.stringify({
    model_path: './eif_model.json',
    threshold: 0.62,
    allowed_cidrs: [['192.168.1.0', 24]],
    blacklist: ['192.168.1.250'],
    token_bindings: { 'secret-client-token': '192.168.1.100' },
    max_requests_per_min: 60,
    retrain_every_n_requests: 500,
  })
);

// 1. Нормальный запрос
const normalRes: EvaluationResult = JSON.parse(
  engine.evaluate('192.168.1.100', 'secret-client-token', 43200, 14.0, 512.0)
);
console.log('Нормальный запрос:', normalRes);

// 2. Аномальный ночной всплеск трафика
const anomalyRes: EvaluationResult = JSON.parse(
  engine.evaluate('192.168.1.100', 'secret-client-token', 10800, 480.0, 45000.0)
);
console.log('Аномальный запрос:', anomalyRes);
