'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const store = require('../lib/store');

test('userToRow / userFromRow round-trip camelCase <-> snake_case', () => {
  const user = {
    id: 'u1',
    username: 'jane',
    fullName: 'Jane Doe',
    email: 'j@x.com',
    role: 'admin',
    passwordHash: 'h',
    lastLogin: null,
    mustChangeCredentials: true,
    createdAt: '2020-01-01T00:00:00.000Z',
    updatedAt: '2020-01-02T00:00:00.000Z'
  };
  const row = store.userToRow(user);
  assert.equal(row.full_name, 'Jane Doe');
  assert.equal(row.password_hash, 'h');
  assert.equal(row.must_change_credentials, true);
  const back = store.userFromRow(row);
  assert.equal(back.fullName, 'Jane Doe');
  assert.equal(back.mustChangeCredentials, true);
  assert.equal(back.passwordHash, 'h');
});

test('userFromRow omits mustChangeCredentials when falsy and handles null', () => {
  assert.equal(store.userFromRow(null), null);
  const back = store.userFromRow({ id: '1', username: 'x', must_change_credentials: false });
  assert.equal('mustChangeCredentials' in back, false);
});

test('productToRow / productFromRow round-trip and coerce featured', () => {
  const product = {
    id: 'p1',
    name: 'Suit',
    category: 'bespoke',
    description: 'desc',
    image: 'img.png',
    status: 'active',
    featured: 1,
    createdAt: '2020-01-01T00:00:00.000Z',
    updatedAt: '2020-01-01T00:00:00.000Z'
  };
  const row = store.productToRow(product);
  assert.equal(row.featured, true);
  const back = store.productFromRow(row);
  assert.equal(back.featured, true);
  assert.equal(back.name, 'Suit');
  assert.equal(store.productFromRow(null), null);
});

test('seedProducts returns six unique active products', () => {
  const products = store.seedProducts();
  assert.equal(products.length, 6);
  assert.ok(products.every(p => p.status === 'active'));
  assert.equal(new Set(products.map(p => p.id)).size, 6);
});

test('defaultAdminUser builds a must-change admin with hashed password', () => {
  const admin = store.defaultAdminUser();
  assert.equal(admin.role, 'admin');
  assert.equal(admin.mustChangeCredentials, true);
  assert.match(admin.passwordHash, /^pbkdf2\$/);
});

test('getClient throws without Supabase environment variables', () => {
  const prev = { url: process.env.SUPABASE_URL, key: process.env.SUPABASE_SERVICE_ROLE_KEY };
  delete process.env.SUPABASE_URL;
  delete process.env.SUPABASE_SERVICE_ROLE_KEY;
  assert.throws(() => store.getClient(), /SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY/);
  if (prev.url !== undefined) process.env.SUPABASE_URL = prev.url;
  if (prev.key !== undefined) process.env.SUPABASE_SERVICE_ROLE_KEY = prev.key;
});
