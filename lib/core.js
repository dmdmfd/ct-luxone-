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

function publicRoles() {
  return Object.fromEntries(Object.entries(roles).map(([key, value]) => [key, { label: value.label, permissions: value.permissions }]));
}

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

function sanitizeUser(user) {
  const { passwordHash, ...safe } = user;
  return {
    ...safe,
    roleLabel: roles[user.role]?.label || user.role,
    permissions: roles[user.role]?.permissions || []
  };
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

function parseCookie(cookieHeader, name) {
  const found = String(cookieHeader || '')
    .split(';')
    .map(cookie => cookie.trim())
    .find(cookie => cookie.startsWith(`${name}=`));
  return found ? decodeURIComponent(found.slice(name.length + 1)) : '';
}

function parseJson(body) {
  return body ? JSON.parse(body) : {};
}

function extractBoundary(contentType) {
  const match = String(contentType || '').match(/boundary=(?:"([^"]+)"|([^;]+))/);
  return match ? (match[1] || match[2]) : '';
}

function parseMultipart(buffer, boundary, onFile) {
  const rawParts = buffer.toString('binary').split(`--${boundary}`).slice(1, -1);
  const fields = {};
  for (const rawPart of rawParts) {
    const trimmed = rawPart.replace(/^\r\n/, '');
    const splitIndex = trimmed.indexOf('\r\n\r\n');
    if (splitIndex === -1) continue;
    const header = trimmed.slice(0, splitIndex);
    const valueBinary = trimmed.slice(splitIndex + 4).replace(/\r\n$/, '');
    const name = header.match(/name="([^"]+)"/)?.[1];
    const filename = header.match(/filename="([^"]*)"/)?.[1];
    if (!name) continue;
    if (filename) {
      const value = onFile(filename, valueBinary, header);
      if (value != null) fields[name] = value;
    } else {
      fields[name] = Buffer.from(valueBinary, 'binary').toString('utf8');
    }
  }
  return fields;
}

module.exports = {
  SESSION_COOKIE,
  SESSION_TTL_MS,
  roles,
  publicRoles,
  hashPassword,
  verifyPassword,
  sanitizeUser,
  userFromBody,
  normalizeProduct,
  seedProducts,
  parseCookie,
  parseJson,
  extractBoundary,
  parseMultipart
};
