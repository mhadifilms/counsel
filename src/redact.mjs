/**
 * Secret & sensitive-data redactor for Counsel Runtime Guardrail.
 *
 * Runs before any payload is sent to TypeSafe Jev or written to local audit logs
 * so credentials, tokens, private keys, and signed URLs never leave the machine.
 */

const SECRET_PATTERNS = [
  // Private key blocks
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  // Bearer / Basic auth headers
  [/(\bAuthorization\s*[:=]\s*["']?(?:Bearer|Basic)\s+)[^\s"',;}{]+/gi, '$1[REDACTED_TOKEN]'],
  [/(\bBearer\s+)[A-Za-z0-9._~+/=-]{16,}/g, '$1[REDACTED_TOKEN]'],
  // Known API key prefixes (OpenAI, Anthropic, GitHub, Slack, TypeSafe, AWS, Stripe, Google)
  [/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_API_KEY]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '[REDACTED_GH_TOKEN]'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_GH_TOKEN]'],
  [/\bxox[bpas]-[A-Za-z0-9-]{16,}\b/g, '[REDACTED_SLACK_TOKEN]'],
  [/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, '[REDACTED_GOOGLE_KEY]'],
  [/\bts_(?:(?:live|test|key)_)?[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_TYPESAFE_KEY]'],
  [/\bdp\.(?:st|pt|ct)\.[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_DOPPLER_TOKEN]'],
  // Connection strings with embedded password (postgres://user:pass@host)
  [/(\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp|https?):\/\/[^/\s:@]+:)[^@\s"']+@/gi, '$1[REDACTED_PASS]@'],
  // Pre-signed URL signatures & query tokens
  [/([?&](?:X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|Signature|sig|token|api_key|apikey|access_token|key)=)[^&\s"']+/gi, '$1[REDACTED]'],
  // Inline env/key assignments like API_KEY=..., SECRET=..., TOKEN=..., PASSWORD=...
  [
    /(\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)\s*[:=]\s*["']?)([^\s"'`,;}{]{8,})(["']?)/g,
    (match, prefix, val, suffix) => {
      // Preserve env var references like $TYPESAFE_AI_API_KEY or ${TOKEN}
      if (val.startsWith('$') || val.startsWith('[REDACTED')) return match;
      return `${prefix}[REDACTED]${suffix}`;
    },
  ],
];

export function redactText(input, extraPatterns = []) {
  if (typeof input !== 'string' || !input) return input;
  let out = input;
  for (const [re, replacement] of SECRET_PATTERNS) {
    out = out.replace(re, replacement);
  }
  for (const raw of extraPatterns) {
    try {
      const re = raw instanceof RegExp ? raw : new RegExp(String(raw), 'g');
      out = out.replace(re, '[REDACTED]');
    } catch {
      // Ignore invalid user regex rather than breaking guard
    }
  }
  return out;
}

export function redactValue(value, extraPatterns = [], depth = 0) {
  if (depth > 8 || value === null || value === undefined) return value;
  if (typeof value === 'string') return redactText(value, extraPatterns);
  if (Array.isArray(value)) return value.map((v) => redactValue(v, extraPatterns, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (/(?:^|_)(?:password|secret|token|api_?key|authorization|cookie|private_?key)$/i.test(k) && typeof v === 'string') {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactValue(v, extraPatterns, depth + 1);
      }
    }
    return out;
  }
  return value;
}
