const https = require('https');
const http = require('http');
const { URL } = require('url');

// All headers we check, with metadata
const HEADERS = [
  {
    name: 'Content-Security-Policy',
    key: 'content-security-policy',
    severity: 'HIGH',
    description: 'Prevents XSS by restricting resource origins. Most impactful security header.',
    fix: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; upgrade-insecure-requests;",
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
    validate: (val) => {
      const warnings = [];
      if (val.includes("'unsafe-inline'")) warnings.push("'unsafe-inline' weakens XSS protection");
      if (val.includes("'unsafe-eval'")) warnings.push("'unsafe-eval' allows dynamic code execution");
      if (val.includes('*')) warnings.push('Wildcard (*) source defeats the purpose of CSP');
      return warnings;
    },
  },
  {
    name: 'Strict-Transport-Security',
    key: 'strict-transport-security',
    severity: 'HIGH',
    description: 'Forces HTTPS. Prevents SSL stripping attacks.',
    fix: 'max-age=31536000; includeSubDomains',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security',
    validate: (val) => {
      const warnings = [];
      const match = val.match(/max-age=(\d+)/i);
      if (match && parseInt(match[1]) < 15768000) warnings.push('max-age below 6 months — consider 31536000 (1 year)');
      if (!val.toLowerCase().includes('includesubdomains')) warnings.push('includeSubDomains not set — subdomains unprotected');
      return warnings;
    },
  },
  {
    name: 'X-Frame-Options',
    key: 'x-frame-options',
    severity: 'MEDIUM',
    description: 'Prevents clickjacking by blocking iframe embedding.',
    fix: 'DENY',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options',
    validate: (val) => {
      if (!['deny', 'sameorigin'].includes(val.toLowerCase().trim())) {
        return [`Unexpected value: "${val}". Use DENY or SAMEORIGIN`];
      }
      return [];
    },
  },
  {
    name: 'X-Content-Type-Options',
    key: 'x-content-type-options',
    severity: 'MEDIUM',
    description: 'Stops MIME-type sniffing. Prevents content-type confusion attacks.',
    fix: 'nosniff',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options',
    validate: (val) => {
      if (val.toLowerCase().trim() !== 'nosniff') return [`Expected "nosniff", got "${val}"`];
      return [];
    },
  },
  {
    name: 'Referrer-Policy',
    key: 'referrer-policy',
    severity: 'LOW',
    description: 'Controls URL leakage in Referer header.',
    fix: 'strict-origin-when-cross-origin',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy',
    validate: (val) => {
      const risky = ['unsafe-url', 'no-referrer-when-downgrade'];
      if (risky.includes(val.toLowerCase().trim())) {
        return [`"${val}" leaks full URL to third parties — consider strict-origin-when-cross-origin`];
      }
      return [];
    },
  },
  {
    name: 'Permissions-Policy',
    key: 'permissions-policy',
    severity: 'LOW',
    description: 'Controls browser feature access (camera, mic, geolocation, etc.).',
    fix: 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy',
    validate: () => [],
  },
  {
    name: 'X-XSS-Protection',
    key: 'x-xss-protection',
    severity: 'INFO',
    description: 'Legacy XSS filter (deprecated in modern browsers — CSP is the replacement).',
    fix: '1; mode=block',
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection',
    validate: () => [],
  },
];

const SEVERITY_ORDER = { HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 };

async function checkUrl(rawUrl) {
  // Normalize URL
  if (!rawUrl.startsWith('http://') && !rawUrl.startsWith('https://')) {
    rawUrl = 'https://' + rawUrl;
  }

  const parsed = new URL(rawUrl);
  const responseHeaders = await fetchHeaders(parsed);

  const results = HEADERS.map((header) => {
    const value = responseHeaders[header.key];
    if (!value) {
      return { ...header, present: false, value: null, warnings: [] };
    }
    const warnings = header.validate(value);
    return { ...header, present: true, value, warnings };
  });

  // Score: each HIGH=20pts, MEDIUM=10pts, LOW=5pts, INFO=2pts
  // Max score: 2*20 + 2*10 + 2*5 + 1*2 = 72 → normalize to 100
  const weights = { HIGH: 20, MEDIUM: 10, LOW: 5, INFO: 2 };
  const maxScore = HEADERS.reduce((sum, h) => sum + weights[h.severity], 0);
  let earned = 0;
  for (const r of results) {
    if (r.present && r.warnings.length === 0) earned += weights[r.severity];
    else if (r.present && r.warnings.length > 0) earned += weights[r.severity] * 0.5;
  }
  const score = Math.round((earned / maxScore) * 100);

  const grade = score >= 90 ? 'A+' : score >= 80 ? 'A' : score >= 70 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    url: rawUrl,
    finalUrl: parsed.href,
    headers: responseHeaders,
    results: results.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]),
    score,
    grade,
    missing: results.filter((r) => !r.present),
    warned: results.filter((r) => r.present && r.warnings.length > 0),
    passing: results.filter((r) => r.present && r.warnings.length === 0),
  };
}

function fetchHeaders(parsedUrl) {
  return new Promise((resolve, reject) => {
    const lib = parsedUrl.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || undefined,
        path: parsedUrl.pathname + parsedUrl.search,
        method: 'HEAD',
        headers: {
          'User-Agent': 'headers-check/1.0.0 (https://github.com/kai-learner/headers-check)',
          Accept: '*/*',
        },
      },
      (res) => {
        res.resume();
        const headers = {};
        for (const [k, v] of Object.entries(res.headers)) {
          headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        }
        resolve(headers);
      }
    );
    req.on('error', reject);
    req.setTimeout(10000, () => {
      req.destroy(new Error('Request timed out after 10s'));
    });
    req.end();
  });
}

module.exports = { checkUrl, HEADERS };
