'use strict';

const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');
const { hashPassword } = require('./core');

let client = null;

function getClient() {
  if (client) return client;
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) {
    throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables are required.');
  }
  client = createClient(url, key, {
    auth: { persistSession: false, autoRefreshToken: false }
  });
  return client;
}

// ---- Row <-> app object mapping -------------------------------------------

function userToRow(user) {
  return {
    id: user.id,
    username: user.username,
    full_name: user.fullName,
    email: user.email,
    role: user.role,
    password_hash: user.passwordHash,
    last_login: user.lastLogin || null,
    must_change_credentials: Boolean(user.mustChangeCredentials),
    created_at: user.createdAt || new Date().toISOString(),
    updated_at: user.updatedAt || new Date().toISOString()
  };
}

function userFromRow(row) {
  if (!row) return null;
  const user = {
    id: row.id,
    username: row.username,
    fullName: row.full_name,
    email: row.email,
    role: row.role,
    passwordHash: row.password_hash,
    lastLogin: row.last_login,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
  if (row.must_change_credentials) user.mustChangeCredentials = true;
  return user;
}

function productToRow(product) {
  return {
    id: product.id,
    name: product.name,
    category: product.category,
    description: product.description,
    image: product.image,
    status: product.status,
    featured: Boolean(product.featured),
    created_at: product.createdAt || new Date().toISOString(),
    updated_at: product.updatedAt || new Date().toISOString()
  };
}

function productFromRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    category: row.category,
    description: row.description,
    image: row.image,
    status: row.status,
    featured: Boolean(row.featured),
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function assertOk(error, action) {
  if (error) throw new Error(`Database error while ${action}: ${error.message}`);
}

// ---- Users ----------------------------------------------------------------

async function listUsers() {
  const { data, error } = await getClient().from('users').select('*').order('created_at', { ascending: true });
  assertOk(error, 'listing users');
  return (data || []).map(userFromRow);
}

async function getUserById(id) {
  const { data, error } = await getClient().from('users').select('*').eq('id', id).maybeSingle();
  assertOk(error, 'fetching user');
  return userFromRow(data);
}

async function getUserByUsername(username) {
  const { data, error } = await getClient().from('users').select('*').ilike('username', username).maybeSingle();
  assertOk(error, 'fetching user by username');
  return userFromRow(data);
}

async function getUserByEmail(email) {
  const { data, error } = await getClient().from('users').select('*').ilike('email', email).maybeSingle();
  assertOk(error, 'fetching user by email');
  return userFromRow(data);
}

async function createUser(user) {
  const { data, error } = await getClient().from('users').insert(userToRow(user)).select('*').single();
  assertOk(error, 'creating user');
  return userFromRow(data);
}

async function updateUser(id, patch) {
  const row = userToRow({ ...patch, id });
  delete row.created_at;
  if (patch.passwordHash === undefined) delete row.password_hash;
  const { data, error } = await getClient().from('users').update(row).eq('id', id).select('*').single();
  assertOk(error, 'updating user');
  return userFromRow(data);
}

async function setMustChangeCredentials(id, value) {
  const { error } = await getClient().from('users').update({ must_change_credentials: value }).eq('id', id);
  assertOk(error, 'updating credentials flag');
}

async function touchLastLogin(id, when = new Date().toISOString()) {
  const { error } = await getClient().from('users').update({ last_login: when }).eq('id', id);
  assertOk(error, 'updating last login');
}

async function deleteUser(id) {
  const { error } = await getClient().from('users').delete().eq('id', id);
  assertOk(error, 'deleting user');
}

// ---- Products -------------------------------------------------------------

async function listProducts() {
  const { data, error } = await getClient().from('products').select('*').order('created_at', { ascending: false });
  assertOk(error, 'listing products');
  return (data || []).map(productFromRow);
}

async function getProductById(id) {
  const { data, error } = await getClient().from('products').select('*').eq('id', id).maybeSingle();
  assertOk(error, 'fetching product');
  return productFromRow(data);
}

async function createProduct(product) {
  const { data, error } = await getClient().from('products').insert(productToRow(product)).select('*').single();
  assertOk(error, 'creating product');
  return productFromRow(data);
}

async function updateProduct(id, product) {
  const row = productToRow({ ...product, id });
  delete row.created_at;
  const { data, error } = await getClient().from('products').update(row).eq('id', id).select('*').single();
  assertOk(error, 'updating product');
  return productFromRow(data);
}

async function deleteProduct(id) {
  const { error } = await getClient().from('products').delete().eq('id', id);
  assertOk(error, 'deleting product');
}

// ---- Seeding --------------------------------------------------------------

const DEFAULT_ADMIN_USERNAME = 'admin';
const DEFAULT_ADMIN_PASSWORD = 'ChangeMe123!';

function defaultAdminUser() {
  const defaultUsername = process.env.ADMIN_USERNAME || DEFAULT_ADMIN_USERNAME;
  const defaultPassword = process.env.ADMIN_PASSWORD || DEFAULT_ADMIN_PASSWORD;
  console.log('==================================================');
  console.log('INITIAL SETUP: Default admin account created.');
  console.log(`Username: ${defaultUsername}`);
  console.log(`Password: ${defaultPassword}`);
  console.log('Please log in and change these credentials immediately.');
  console.log('==================================================');
  return {
    id: crypto.randomUUID(),
    username: defaultUsername,
    fullName: 'System Administrator',
    email: 'admin@ctluxone.co.zm',
    role: 'admin',
    passwordHash: hashPassword(defaultPassword),
    lastLogin: null,
    mustChangeCredentials: true,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
}

function seedProducts() {
  const now = new Date().toISOString();
  return [
    ['Classic Suit', 'bespoke', 'A timeless classic suit perfect for formal occasions.', 'PICS_SITE/SUIT.jpeg', true],
    ['Slim-Fit Business Suit', 'bespoke', 'Modern slim-fit business suit for professionals.', 'PICS_SITE/MEN SUITS.png', false],
    ['Premium Double-Breasted Suit', 'bespoke', 'A premium tailored suit with a strong formal silhouette.', 'PICS_SITE/MEN SUITS3.jpeg', false],
    ['Custom Bridal Gown', 'femme', 'Elegant white bridal gown with custom finishing.', 'PICS_SITE/WHITE DRESS.png', true],
    ['Traditional Wedding Dress', 'femme', 'Traditional occasion dress tailored for ceremonies.', 'PICS_SITE/TREDIATIONAL .png', false],
    ['Handcrafted Traditional Hat', 'accessories', 'Traditional hat with multi-pattern detailing.', 'PICS_SITE/TREDITIONAL HAT.png', false]
  ].map(([name, category, description, image, featured]) => ({
    id: crypto.randomUUID(),
    name,
    category,
    description,
    image,
    status: 'active',
    featured,
    createdAt: now,
    updatedAt: now
  }));
}

let seedPromise = null;

async function runSeed() {
  const users = await listUsers();
  if (!users.length || !users.some(user => user.role === 'admin')) {
    await createUser(defaultAdminUser());
  }
  const products = await listProducts();
  if (!products.length) {
    for (const product of seedProducts()) {
      await createProduct(product);
    }
  }
}

// Runs once per process; the Netlify handler invokes this on every request, so
// the cached promise keeps warm invocations from re-querying on each call.
function ensureSeed() {
  if (!seedPromise) {
    seedPromise = runSeed().catch((error) => {
      seedPromise = null;
      throw error;
    });
  }
  return seedPromise;
}

module.exports = {
  getClient,
  userToRow,
  userFromRow,
  productToRow,
  productFromRow,
  listUsers,
  getUserById,
  getUserByUsername,
  getUserByEmail,
  createUser,
  updateUser,
  setMustChangeCredentials,
  touchLastLogin,
  deleteUser,
  listProducts,
  getProductById,
  createProduct,
  updateProduct,
  deleteProduct,
  defaultAdminUser,
  seedProducts,
  ensureSeed
};
