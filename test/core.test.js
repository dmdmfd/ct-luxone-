'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-0123456789';

const core = require('../lib/core');

test('hashPassword / verifyPassword round-trip', () => {
  const stored = core.hashPassword('pw');
  assert.match(stored, /^pbkdf2\$[0-9a-f]+\$[0-9a-f]+$/);
  assert.equal(core.verifyPassword('pw', stored), true);
  assert.equal(core.verifyPassword('nope', stored), false);
});

test('verifyPassword rejects malformed stored values', () => {
  assert.equal(core.verifyPassword('x', ''), false);
  assert.equal(core.verifyPassword('x', 'plaintext'), false);
  assert.equal(core.verifyPassword('x', 'md5$s$h'), false);
});

test('signSession / verifySession round-trip', () => {
  const token = core.signSession('u1');
  assert.equal(core.verifySession(token).userId, 'u1');
});

test('verifySession rejects malformed, tampered and expired tokens', () => {
  assert.equal(core.verifySession(''), null);
  assert.equal(core.verifySession('no-dot'), null);
  assert.equal(core.verifySession('short.sig'), null);
  assert.equal(core.verifySession(core.signSession('u1', Date.now() - 1000)), null);
  const token = core.signSession('u1');
  const [payload] = token.split('.');
  assert.equal(core.verifySession(`${payload}.deadbeef`), null);
});

test('parseCookies extracts and decodes a named cookie', () => {
  assert.equal(core.parseCookies('a=1; ct_session=x%20y', 'ct_session'), 'x y');
  assert.equal(core.parseCookies('', 'ct_session'), '');
  assert.equal(core.parseCookies(undefined, 'ct_session'), '');
});

test('sanitizeUser strips password hash from both key styles', () => {
  const safe = core.sanitizeUser({ id: '1', role: 'admin', passwordHash: 'a', password_hash: 'b' });
  assert.equal(safe.passwordHash, undefined);
  assert.equal(safe.password_hash, undefined);
  assert.equal(safe.roleLabel, 'Administrator');
  assert.deepEqual(safe.permissions, core.roles.admin.permissions);
});

test('publicRoles exposes only label and permissions', () => {
  const pub = core.publicRoles();
  assert.deepEqual(Object.keys(pub.teller).sort(), ['label', 'permissions']);
});

test('userFromBody validates required fields and hashes password', () => {
  const user = core.userFromBody({ username: ' u ', fullName: 'U', email: 'u@x.com', password: 'pw', role: 'admin' });
  assert.equal(user.username, 'u');
  assert.equal(user.role, 'admin');
  assert.ok(core.verifyPassword('pw', user.passwordHash));
  assert.throws(() => core.userFromBody({ username: 'u' }), /required/);
  assert.throws(() => core.userFromBody({ username: 'u', fullName: 'U', email: 'u@x.com' }), /Password is required/);
});

test('normalizeProduct applies defaults and coercion', () => {
  const p = core.normalizeProduct({ name: '  Suit ', featured: 'true', status: 'bogus' });
  assert.equal(p.name, 'Suit');
  assert.equal(p.category, 'bespoke');
  assert.equal(p.status, 'active');
  assert.equal(p.featured, true);
  assert.equal(core.normalizeProduct({ status: 'draft' }).status, 'draft');
});
