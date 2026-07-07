'use strict';

const crypto = require('crypto');

const SESSION_COOKIE = 'ct_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 8;

const roles = {
  admin: {
    label: 'Administrator',
    permissions: ['products:read', 'products:write', 'users:read', 'users:write', 'orders:read']
  },
  catalog_manager: {
    label: 'Catalog Manager',
    permissions: ['products:read', 'products:write', 'orders:read']
  },
  teller: {
    label: 'Teller',
    permissions: ['products:read', 'orders:read']
  }
};

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 210000, 32, 'sha256').toString('hex');
  return `pbkdf2$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  const [method, salt, hash] = String(stored || '').split('$');
  if (method !== 'pbkdf2' || !salt || !hash) return false;
  const candidate = hashPassword(password, salt).split('$')[2];
  return crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(hash, 'hex'));
}

function sessionSecret() {
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error('SESSION_SECRET environment variable must be set to a strong, random value (at least 16 characters) to sign session tokens.');
  }
  return secret;
}

function signSession(userId, expiresAt = Date.now() + SESSION_TTL_MS) {
  const payload = Buffer.from(JSON.stringify({ userId, expiresAt })).toString('base64url');
  const signature = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

function verifySession(token) {
  const [payload, signature] = String(token || '').split('.');
  if (!payload || !signature) return null;
  const expected = crypto.createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  const signatureBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (signatureBuffer.length !== expectedBuffer.length) return null;
  if (!crypto.timingSafeEqual(signatureBuffer, expectedBuffer)) return null;
  const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  return session.expiresAt > Date.now() ? session : null;
}

function parseCookies(header, name) {
  const found = String(header || '')
    .split(';')
    .map(item => item.trim())
    .find(item => item.startsWith(`${name}=`));
  return found ? decodeURIComponent(found.slice(name.length + 1)) : '';
}

function sanitizeUser(user) {
  const { passwordHash, password_hash, ...safe } = user;
  return {
    ...safe,
    roleLabel: roles[user.role]?.label || user.role,
    permissions: roles[user.role]?.permissions || []
  };
}

function publicRoles() {
  return Object.fromEntries(
    Object.entries(roles).map(([key, value]) => [key, { label: value.label, permissions: value.permissions }])
  );
}

function userFromBody(body, existing = {}) {
  const username = String(body.username || existing.username || '').trim();
  const fullName = String(body.fullName || existing.fullName || '').trim();
  const email = String(body.email || existing.email || '').trim();
  const role = roles[body.role] ? body.role : existing.role || 'teller';
  if (!username || !fullName || !email) throw new Error('Username, full name, and email are required.');
  const next = {
    ...existing,
    id: existing.id || crypto.randomUUID(),
    username,
    fullName,
    email,
    role,
    lastLogin: existing.lastLogin || null,
    createdAt: existing.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  if (body.password) next.passwordHash = hashPassword(String(body.password));
  if (!next.passwordHash) throw new Error('Password is required.');
  return next;
}

function normalizeProduct(fields, existing = {}) {
  const now = new Date().toISOString();
  return {
    ...existing,
    id: existing.id || crypto.randomUUID(),
    name: String(fields.name || existing.name || '').trim(),
    category: String(fields.category || existing.category || 'bespoke').trim(),
    description: String(fields.description || existing.description || '').trim(),
    image: fields.image || existing.image || '',
    status: ['active', 'draft', 'archived'].includes(fields.status) ? fields.status : existing.status || 'active',
    featured: fields.featured === 'true' || fields.featured === true,
    createdAt: existing.createdAt || now,
    updatedAt: now
  };
}

module.exports = {
  SESSION_COOKIE,
  SESSION_TTL_MS,
  roles,
  hashPassword,
  verifyPassword,
  sessionSecret,
  signSession,
  verifySession,
  parseCookies,
  sanitizeUser,
  publicRoles,
  userFromBody,
  normalizeProduct
};
