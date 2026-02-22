const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { checkUrl, HEADERS } = require('../src/checker.js');

describe('HEADERS definition', () => {
  it('has 7 headers defined', () => {
    assert.equal(HEADERS.length, 7);
  });

  it('every header has required fields', () => {
    for (const h of HEADERS) {
      assert.ok(h.name, 'missing name');
      assert.ok(h.key, 'missing key');
      assert.ok(['HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(h.severity), `bad severity: ${h.severity}`);
      assert.ok(h.fix, 'missing fix');
      assert.ok(typeof h.validate === 'function', 'validate not a function');
    }
  });

  it('CSP validate flags unsafe-inline', () => {
    const csp = HEADERS.find((h) => h.key === 'content-security-policy');
    const warnings = csp.validate("default-src 'self' 'unsafe-inline'");
    assert.ok(warnings.some((w) => w.includes('unsafe-inline')));
  });

  it('CSP validate flags wildcard', () => {
    const csp = HEADERS.find((h) => h.key === 'content-security-policy');
    const warnings = csp.validate("default-src *");
    assert.ok(warnings.some((w) => w.includes('Wildcard')));
  });

  it('CSP validate passes clean policy', () => {
    const csp = HEADERS.find((h) => h.key === 'content-security-policy');
    const warnings = csp.validate("default-src 'self'; object-src 'none';");
    assert.equal(warnings.length, 0);
  });

  it('HSTS validate flags short max-age', () => {
    const hsts = HEADERS.find((h) => h.key === 'strict-transport-security');
    const warnings = hsts.validate('max-age=3600');
    assert.ok(warnings.some((w) => w.includes('max-age')));
  });

  it('HSTS validate flags missing includeSubDomains', () => {
    const hsts = HEADERS.find((h) => h.key === 'strict-transport-security');
    const warnings = hsts.validate('max-age=31536000');
    assert.ok(warnings.some((w) => w.includes('includeSubDomains')));
  });

  it('HSTS validate passes full config', () => {
    const hsts = HEADERS.find((h) => h.key === 'strict-transport-security');
    const warnings = hsts.validate('max-age=31536000; includeSubDomains');
    assert.equal(warnings.length, 0);
  });

  it('X-Content-Type-Options validate flags wrong value', () => {
    const h = HEADERS.find((h) => h.key === 'x-content-type-options');
    const warnings = h.validate('sniff');
    assert.ok(warnings.length > 0);
  });

  it('X-Content-Type-Options validate passes nosniff', () => {
    const h = HEADERS.find((h) => h.key === 'x-content-type-options');
    assert.equal(h.validate('nosniff').length, 0);
  });

  it('Referrer-Policy validate flags unsafe-url', () => {
    const h = HEADERS.find((h) => h.key === 'referrer-policy');
    const warnings = h.validate('unsafe-url');
    assert.ok(warnings.length > 0);
  });
});
