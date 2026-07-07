'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const server = require('../server');

test('hashPassword produces verifiable pbkdf2 hash', () => {
  const stored = server.hashPassword('s3cret');
  assert.match(stored, /^pbkdf2\$[0-9a-f]+\$[0-9a-f]+$/);
  assert.equal(server.verifyPassword('s3cret', stored), true);
});

test('verifyPassword rejects wrong password and malformed input', () => {
  const stored = server.hashPassword('correct');
  assert.equal(server.verifyPassword('wrong', stored), false);
  assert.equal(server.verifyPassword('x', ''), false);
  assert.equal(server.verifyPassword('x', 'plaintext'), false);
});

test('getCookie reads a cookie from the request headers', () => {
  const req = { headers: { cookie: 'foo=bar; ct_session=tok%20en' } };
  assert.equal(server.getCookie(req, 'ct_session'), 'tok en');
  assert.equal(server.getCookie(req, 'foo'), 'bar');
});

test('getCookie returns empty string when cookie absent', () => {
  assert.equal(server.getCookie({ headers: {} }, 'ct_session'), '');
});

test('sanitizeUser strips passwordHash and adds role info', () => {
  const safe = server.sanitizeUser({ id: '1', role: 'catalog_manager', passwordHash: 'x' });
  assert.equal(safe.passwordHash, undefined);
  assert.equal(safe.roleLabel, 'Catalog Manager');
  assert.deepEqual(safe.permissions, server.roles.catalog_manager.permissions);
});

test('sanitizeUser handles unknown role', () => {
  const safe = server.sanitizeUser({ id: '1', role: 'unknown', passwordHash: 'x' });
  assert.equal(safe.roleLabel, 'unknown');
  assert.deepEqual(safe.permissions, []);
});

test('publicRoles omits internal structure', () => {
  const pub = server.publicRoles();
  assert.deepEqual(Object.keys(pub).sort(), ['admin', 'catalog_manager', 'teller']);
  assert.deepEqual(Object.keys(pub.teller).sort(), ['label', 'permissions']);
});

test('userFromBody validates and builds users', () => {
  const user = server.userFromBody({ username: ' bob ', fullName: 'Bob', email: 'b@x.com', password: 'pw', role: 'admin' });
  assert.equal(user.username, 'bob');
  assert.equal(user.role, 'admin');
  assert.ok(user.passwordHash);
});

test('userFromBody throws without required fields', () => {
  assert.throws(() => server.userFromBody({ username: 'bob' }), /required/);
});

test('userFromBody throws without a password', () => {
  assert.throws(() => server.userFromBody({ username: 'bob', fullName: 'Bob', email: 'b@x.com' }), /Password is required/);
});

test('normalizeProduct applies defaults, trimming and coercion', () => {
  const p = server.normalizeProduct({ name: '  Gown ', category: ' femme ', featured: 'true' });
  assert.equal(p.name, 'Gown');
  assert.equal(p.category, 'femme');
  assert.equal(p.status, 'active');
  assert.equal(p.featured, true);
});

test('normalizeProduct validates status against allow-list', () => {
  assert.equal(server.normalizeProduct({ status: 'archived' }).status, 'archived');
  assert.equal(server.normalizeProduct({ status: 'weird' }).status, 'active');
});

test('seedProducts returns the default catalog', () => {
  const products = server.seedProducts();
  assert.equal(products.length, 6);
  assert.ok(products.every(p => p.id && p.name && p.category));
});

test('product factory sets active defaults', () => {
  const p = server.product('Tee', 'bespoke', 'desc', 'img.png', true);
  assert.equal(p.status, 'active');
  assert.equal(p.featured, true);
  assert.ok(p.createdAt);
});

test('mimeTypes maps common extensions', () => {
  assert.equal(server.mimeTypes['.html'], 'text/html; charset=utf-8');
  assert.equal(server.mimeTypes['.png'], 'image/png');
});

test('createServer returns an http server without listening', () => {
  const srv = server.createServer();
  assert.equal(typeof srv.listen, 'function');
  assert.equal(srv.listening, false);
  srv.close();
});
