'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-0123456789';

const api = require('../netlify/functions/api');

test('normalizePath strips /api prefix', () => {
  assert.equal(api.normalizePath('/api/login'), '/login');
  assert.equal(api.normalizePath('/api/products/123'), '/products/123');
});

test('normalizePath strips netlify functions prefix', () => {
  assert.equal(api.normalizePath('/.netlify/functions/api/session'), '/session');
});

test('normalizePath defaults empty path to /', () => {
  assert.equal(api.normalizePath('/api'), '/');
});

test('hashPassword produces verifiable pbkdf2 hash', () => {
  const stored = api.hashPassword('s3cret');
  assert.match(stored, /^pbkdf2\$[0-9a-f]+\$[0-9a-f]+$/);
  assert.equal(api.verifyPassword('s3cret', stored), true);
});

test('verifyPassword rejects wrong password', () => {
  const stored = api.hashPassword('correct-horse');
  assert.equal(api.verifyPassword('wrong', stored), false);
});

test('verifyPassword rejects malformed stored values', () => {
  assert.equal(api.verifyPassword('x', ''), false);
  assert.equal(api.verifyPassword('x', undefined), false);
  assert.equal(api.verifyPassword('x', 'plaintext'), false);
  assert.equal(api.verifyPassword('x', 'md5$salt$hash'), false);
});

test('hashPassword with same salt is deterministic', () => {
  const a = api.hashPassword('pw', 'abc123');
  const b = api.hashPassword('pw', 'abc123');
  assert.equal(a, b);
});

test('signSession / verifySession round-trips a valid token', () => {
  const token = api.signSession('user-1');
  const session = api.verifySession(token);
  assert.ok(session);
  assert.equal(session.userId, 'user-1');
});

test('verifySession rejects malformed tokens', () => {
  assert.equal(api.verifySession(''), null);
  assert.equal(api.verifySession('no-dot'), null);
  assert.equal(api.verifySession(undefined), null);
});

test('verifySession rejects expired tokens', () => {
  const token = api.signSession('user-1', Date.now() - 1000);
  assert.equal(api.verifySession(token), null);
});

test('verifySession rejects tampered payloads', () => {
  const token = api.signSession('user-1');
  const [, signature] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ userId: 'admin', expiresAt: Date.now() + 100000 })).toString('base64url');
  assert.equal(api.verifySession(`${forged}.${signature}`), null);
});

test('sessionSecret requires a strong secret and fails closed', () => {
  const prev = { s: process.env.SESSION_SECRET, n: process.env.NETLIFY_SITE_ID };
  delete process.env.SESSION_SECRET;
  delete process.env.NETLIFY_SITE_ID;
  assert.throws(() => api.sessionSecret(), /SESSION_SECRET/);
  process.env.SESSION_SECRET = 'too-short';
  assert.throws(() => api.sessionSecret(), /SESSION_SECRET/);
  process.env.SESSION_SECRET = 'a-sufficiently-long-secret';
  assert.equal(api.sessionSecret(), 'a-sufficiently-long-secret');
  if (prev.s === undefined) delete process.env.SESSION_SECRET; else process.env.SESSION_SECRET = prev.s;
  if (prev.n === undefined) delete process.env.NETLIFY_SITE_ID; else process.env.NETLIFY_SITE_ID = prev.n;
});

test('getCookie extracts a named cookie', () => {
  const event = { headers: { cookie: 'a=1; ct_session=abc%20def; b=2' } };
  assert.equal(api.getCookie(event, 'ct_session'), 'abc def');
});

test('getCookie handles capitalized header and missing cookie', () => {
  assert.equal(api.getCookie({ headers: { Cookie: 'x=y' } }, 'x'), 'y');
  assert.equal(api.getCookie({ headers: {} }, 'x'), '');
});

test('sanitizeUser removes password hash and adds role metadata', () => {
  const safe = api.sanitizeUser({ id: '1', username: 'u', role: 'admin', passwordHash: 'secret' });
  assert.equal(safe.passwordHash, undefined);
  assert.equal(safe.roleLabel, 'Administrator');
  assert.deepEqual(safe.permissions, api.roles.admin.permissions);
});

test('sanitizeUser falls back for unknown roles', () => {
  const safe = api.sanitizeUser({ id: '1', role: 'ghost', passwordHash: 'x' });
  assert.equal(safe.roleLabel, 'ghost');
  assert.deepEqual(safe.permissions, []);
});

test('publicRoles exposes labels and permissions only', () => {
  const pub = api.publicRoles();
  assert.deepEqual(Object.keys(pub).sort(), ['admin', 'catalog_manager', 'teller']);
  assert.deepEqual(Object.keys(pub.admin).sort(), ['label', 'permissions']);
});

test('userFromBody builds a valid user with hashed password', () => {
  const user = api.userFromBody({ username: 'jane', fullName: 'Jane Doe', email: 'j@x.com', password: 'pw', role: 'teller' });
  assert.equal(user.username, 'jane');
  assert.equal(user.role, 'teller');
  assert.ok(user.id);
  assert.ok(user.passwordHash);
  assert.equal(user.lastLogin, null);
});

test('userFromBody defaults unknown role to teller', () => {
  const user = api.userFromBody({ username: 'jane', fullName: 'Jane', email: 'j@x.com', password: 'pw', role: 'nope' });
  assert.equal(user.role, 'teller');
});

test('userFromBody throws when required fields missing', () => {
  assert.throws(() => api.userFromBody({ fullName: 'Jane', email: 'j@x.com', password: 'pw' }), /required/);
});

test('userFromBody throws when no password available', () => {
  assert.throws(() => api.userFromBody({ username: 'jane', fullName: 'Jane', email: 'j@x.com' }), /Password is required/);
});

test('userFromBody preserves existing password and id when updating', () => {
  const existing = { id: 'keep-id', passwordHash: 'existing-hash', createdAt: '2020-01-01' };
  const user = api.userFromBody({ username: 'jane', fullName: 'Jane', email: 'j@x.com' }, existing);
  assert.equal(user.id, 'keep-id');
  assert.equal(user.passwordHash, 'existing-hash');
  assert.equal(user.createdAt, '2020-01-01');
});

test('normalizeProduct applies defaults and trims', () => {
  const p = api.normalizeProduct({ name: '  Suit  ', featured: 'true' });
  assert.equal(p.name, 'Suit');
  assert.equal(p.category, 'bespoke');
  assert.equal(p.status, 'active');
  assert.equal(p.featured, true);
  assert.ok(p.id);
});

test('normalizeProduct validates status and coerces featured', () => {
  assert.equal(api.normalizeProduct({ status: 'draft' }).status, 'draft');
  assert.equal(api.normalizeProduct({ status: 'bogus' }).status, 'active');
  assert.equal(api.normalizeProduct({ featured: 'false' }).featured, false);
  assert.equal(api.normalizeProduct({ featured: true }).featured, true);
});

test('normalizeProduct keeps existing id and createdAt', () => {
  const existing = { id: 'p1', createdAt: '2019-05-05', name: 'Old' };
  const p = api.normalizeProduct({ name: 'New' }, existing);
  assert.equal(p.id, 'p1');
  assert.equal(p.createdAt, '2019-05-05');
  assert.equal(p.name, 'New');
});

test('seedProducts returns six active products with unique ids', () => {
  const products = api.seedProducts();
  assert.equal(products.length, 6);
  assert.ok(products.every(p => p.status === 'active'));
  assert.equal(new Set(products.map(p => p.id)).size, 6);
});

test('parseJson parses body or returns empty object', () => {
  assert.deepEqual(api.parseJson('{"a":1}'), { a: 1 });
  assert.deepEqual(api.parseJson(''), {});
  assert.deepEqual(api.parseJson(null), {});
});

test('parseMultipart falls back to JSON for non-multipart bodies', () => {
  const event = { headers: { 'content-type': 'application/json' }, body: '{"name":"x"}' };
  assert.deepEqual(api.parseMultipart(event), { name: 'x' });
});

test('parseMultipart parses text fields and file uploads', () => {
  const boundary = 'BOUND';
  const body = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="name"',
    '',
    'Classic Suit',
    `--${boundary}`,
    'Content-Disposition: form-data; name="image"; filename="pic.png"',
    'Content-Type: image/png',
    '',
    'BINARYDATA',
    `--${boundary}--`,
    ''
  ].join('\r\n');
  const event = { headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, body };
  const fields = api.parseMultipart(event);
  assert.equal(fields.name, 'Classic Suit');
  assert.match(fields.image, /^data:image\/png;base64,/);
});

test('sessionHeader and clearSessionHeader set cookies', () => {
  assert.match(api.sessionHeader('user-1')['Set-Cookie'], /^ct_session=[^;]+; HttpOnly/);
  assert.match(api.clearSessionHeader()['Set-Cookie'], /Max-Age=0/);
});

test('json builds a serverless response envelope', () => {
  const res = api.json(201, { ok: true }, { 'X-Test': '1' });
  assert.equal(res.statusCode, 201);
  assert.equal(res.headers['X-Test'], '1');
  assert.equal(res.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.deepEqual(JSON.parse(res.body), { ok: true });
});
