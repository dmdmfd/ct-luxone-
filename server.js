const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { URL } = require('url');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');
const SESSION_COOKIE = 'ct_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 8;
const sessions = new Map();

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

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function ensureStore() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });

  if (!fs.existsSync(USERS_FILE)) {
    const defaultUsername = process.env.ADMIN_USERNAME || 'admin_' + crypto.randomBytes(4).toString('hex');
    const defaultPassword = process.env.ADMIN_PASSWORD || crypto.randomBytes(8).toString('hex');
    writeJson(USERS_FILE, [
      {
        id: crypto.randomUUID(),
        username: defaultUsername,
        fullName: 'System Administrator',
        email: 'admin@ctluxone.co.zm',
        role: 'admin',
        passwordHash: hashPassword(defaultPassword),
        lastLogin: null,
        mustChangeCredentials: true,
        createdAt: new Date().toISOString()
      }
    ]);
    console.log(`==================================================`);
    console.log(`INITIAL SETUP: Default admin account created.`);
    console.log(`Username: ${defaultUsername}`);
    console.log(`Password: ${defaultPassword}`);
    console.log(`Please log in and change these credentials immediately.`);
    console.log(`==================================================`);
  }

  if (!fs.existsSync(PRODUCTS_FILE)) {
    writeJson(PRODUCTS_FILE, seedProducts());
  }
}

function seedProducts() {
  return [
    product('Classic Suit', 'bespoke', 'A timeless classic suit perfect for formal occasions.', 'PICS_SITE/SUIT.jpeg', true),
    product('Slim-Fit Business Suit', 'bespoke', 'Modern slim-fit business suit for professionals.', 'PICS_SITE/MEN SUITS.png', false),
    product('Premium Double-Breasted Suit', 'bespoke', 'A premium tailored suit with a strong formal silhouette.', 'PICS_SITE/MEN SUITS3.jpeg', false),
    product('Custom Bridal Gown', 'femme', 'Elegant white bridal gown with custom finishing.', 'PICS_SITE/WHITE DRESS.png', true),
    product('Traditional Wedding Dress', 'femme', 'Traditional occasion dress tailored for ceremonies.', 'PICS_SITE/TREDIATIONAL .png', false),
    product('Handcrafted Traditional Hat', 'accessories', 'Traditional hat with multi-pattern detailing.', 'PICS_SITE/TREDITIONAL HAT.png', false)
  ];
}

function product(name, category, description, image, featured) {
  return {
    id: crypto.randomUUID(),
    name,
    category,
    description,
    image,
    status: 'active',
    featured,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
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

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(payload));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const body = await readBody(req);
  return body.length ? JSON.parse(body.toString('utf8')) : {};
}

function getCookie(req, name) {
  const cookies = String(req.headers.cookie || '').split(';').map(cookie => cookie.trim());
  const target = cookies.find(cookie => cookie.startsWith(`${name}=`));
  return target ? decodeURIComponent(target.slice(name.length + 1)) : '';
}

function getCurrentUser(req) {
  const token = getCookie(req, SESSION_COOKIE);
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (token) sessions.delete(token);
    return null;
  }
  const user = readJson(USERS_FILE).find(item => item.id === session.userId);
  if (!user) return null;
  return sanitizeUser(user);
}

function sanitizeUser(user) {
  const { passwordHash, ...safe } = user;
  return {
    ...safe,
    roleLabel: roles[user.role]?.label || user.role,
    permissions: roles[user.role]?.permissions || []
  };
}

function requirePermission(req, res, permission) {
  const user = getCurrentUser(req);
  if (!user) {
    sendJson(res, 401, { error: 'Authentication required.' });
    return null;
  }
  if (permission && !user.permissions.includes(permission)) {
    sendJson(res, 403, { error: 'You do not have permission to perform this operation.' });
    return null;
  }
  return user;
}

function setSessionCookie(res, token, maxAgeSeconds) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}${secure}`);
}

function routeStatic(req, res, pathname) {
  const safePath = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  const filePath = path.normalize(path.join(ROOT, safePath));
  if (!filePath.startsWith(ROOT)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': mimeTypes[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });
}

async function handleApi(req, res, pathname) {
  const currentUser = getCurrentUser(req);
  if (currentUser && currentUser.mustChangeCredentials && pathname !== '/api/change-credentials' && pathname !== '/api/logout' && pathname !== '/api/session') {
    return sendJson(res, 403, { error: 'You must change your default username and password before performing this operation.' });
  }

  if (req.method === 'GET' && pathname === '/api/session') {
    return sendJson(res, 200, { user: currentUser, roles: publicRoles() });
  }

  if (req.method === 'POST' && pathname === '/api/change-credentials') {
    if (!currentUser) {
      return sendJson(res, 401, { error: 'Authentication required.' });
    }
    const body = await readJsonBody(req);
    const newUsername = String(body.username || '').trim();
    const newPassword = String(body.password || '');

    if (newUsername.length < 3) {
      return sendJson(res, 400, { error: 'Username must be at least 3 characters long.' });
    }
    if (newPassword.length < 6) {
      return sendJson(res, 400, { error: 'Password must be at least 6 characters long.' });
    }

    const users = readJson(USERS_FILE);
    if (users.some(u => u.id !== currentUser.id && u.username.toLowerCase() === newUsername.toLowerCase())) {
      return sendJson(res, 409, { error: 'Username is already taken.' });
    }

    const index = users.findIndex(u => u.id === currentUser.id);
    if (index === -1) {
      return sendJson(res, 404, { error: 'User not found.' });
    }

    users[index].username = newUsername;
    users[index].passwordHash = hashPassword(newPassword);
    delete users[index].mustChangeCredentials;
    users[index].updatedAt = new Date().toISOString();

    writeJson(USERS_FILE, users);
    return sendJson(res, 200, { success: true, user: sanitizeUser(users[index]) });
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    const body = await readJsonBody(req);
    const users = readJson(USERS_FILE);
    const user = users.find(item => item.username.toLowerCase() === String(body.username || '').toLowerCase());
    if (!user || !verifyPassword(String(body.password || ''), user.passwordHash)) {
      return sendJson(res, 401, { error: 'Invalid username or password.' });
    }
    user.lastLogin = new Date().toISOString();
    writeJson(USERS_FILE, users);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 200, { user: sanitizeUser(user) });
  }

  if (req.method === 'POST' && pathname === '/api/register') {
    const body = await readJsonBody(req);
    const users = readJson(USERS_FILE);
    if (users.some(user => user.username.toLowerCase() === String(body.username || '').toLowerCase())) {
      return sendJson(res, 409, { error: 'Username already exists.' });
    }
    if (users.some(user => user.email.toLowerCase() === String(body.email || '').toLowerCase())) {
      return sendJson(res, 409, { error: 'Email already exists.' });
    }
    const user = userFromBody({ ...body, role: 'teller' });
    users.push(user);
    writeJson(USERS_FILE, users);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 201, { user: sanitizeUser(user) });
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    const token = getCookie(req, SESSION_COOKIE);
    if (token) sessions.delete(token);
    setSessionCookie(res, '', 0);
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/products') {
    if (req.method === 'GET') {
      const products = readJson(PRODUCTS_FILE);
      const user = getCurrentUser(req);
      return sendJson(res, 200, {
        products: user ? products : products.filter(item => item.status === 'active')
      });
    }
    if (req.method === 'POST') {
      if (!requirePermission(req, res, 'products:write')) return;
      const fields = await readMultipart(req);
      const products = readJson(PRODUCTS_FILE);
      const newProduct = normalizeProduct(fields);
      products.unshift(newProduct);
      writeJson(PRODUCTS_FILE, products);
      return sendJson(res, 201, { product: newProduct });
    }
  }

  const productMatch = pathname.match(/^\/api\/products\/([^/]+)$/);
  if (productMatch) {
    if (req.method === 'PUT') {
      if (!requirePermission(req, res, 'products:write')) return;
      const fields = await readMultipart(req);
      const products = readJson(PRODUCTS_FILE);
      const index = products.findIndex(item => item.id === productMatch[1]);
      if (index === -1) return sendJson(res, 404, { error: 'Product not found.' });
      products[index] = normalizeProduct(fields, products[index]);
      writeJson(PRODUCTS_FILE, products);
      return sendJson(res, 200, { product: products[index] });
    }
    if (req.method === 'DELETE') {
      if (!requirePermission(req, res, 'products:write')) return;
      const products = readJson(PRODUCTS_FILE);
      const nextProducts = products.filter(item => item.id !== productMatch[1]);
      if (nextProducts.length === products.length) return sendJson(res, 404, { error: 'Product not found.' });
      writeJson(PRODUCTS_FILE, nextProducts);
      return sendJson(res, 200, { ok: true });
    }
  }

  if (pathname === '/api/users') {
    if (req.method === 'GET') {
      if (!requirePermission(req, res, 'users:read')) return;
      return sendJson(res, 200, { users: readJson(USERS_FILE).map(sanitizeUser), roles: publicRoles() });
    }
    if (req.method === 'POST') {
      if (!requirePermission(req, res, 'users:write')) return;
      const body = await readJsonBody(req);
      const users = readJson(USERS_FILE);
      if (users.some(user => user.username.toLowerCase() === String(body.username || '').toLowerCase())) {
        return sendJson(res, 409, { error: 'Username already exists.' });
      }
      const newUser = userFromBody(body);
      users.push(newUser);
      writeJson(USERS_FILE, users);
      return sendJson(res, 201, { user: sanitizeUser(newUser) });
    }
  }

  const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
  if (userMatch) {
    if (!requirePermission(req, res, 'users:write')) return;
    const users = readJson(USERS_FILE);
    const index = users.findIndex(user => user.id === userMatch[1]);
    if (index === -1) return sendJson(res, 404, { error: 'User not found.' });
    if (req.method === 'PUT') {
      const body = await readJsonBody(req);
      users[index] = userFromBody(body, users[index]);
      writeJson(USERS_FILE, users);
      return sendJson(res, 200, { user: sanitizeUser(users[index]) });
    }
    if (req.method === 'DELETE') {
      if (users[index].username === 'admin') return sendJson(res, 400, { error: 'The primary admin account cannot be deleted.' });
      users.splice(index, 1);
      writeJson(USERS_FILE, users);
      return sendJson(res, 200, { ok: true });
    }
  }

  sendJson(res, 404, { error: 'API route not found.' });
}

function publicRoles() {
  return Object.fromEntries(Object.entries(roles).map(([key, value]) => [key, { label: value.label, permissions: value.permissions }]));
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

async function readMultipart(req) {
  const contentType = req.headers['content-type'] || '';
  if (!contentType.includes('multipart/form-data')) return readJsonBody(req);
  const boundary = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/)?.[1] || contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/)?.[2];
  if (!boundary) return {};
  const body = await readBody(req);
  const rawParts = body.toString('binary').split(`--${boundary}`).slice(1, -1);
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
      if (!filename) continue;
      const ext = path.extname(filename).toLowerCase();
      if (!['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext)) continue;
      const safeName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
      fs.writeFileSync(path.join(UPLOAD_DIR, safeName), Buffer.from(valueBinary, 'binary'));
      fields[name] = `uploads/${safeName}`;
    } else {
      fields[name] = Buffer.from(valueBinary, 'binary').toString('utf8');
    }
  }
  return fields;
}

function createServer() {
  return http.createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, `http://${req.headers.host}`);
      if (pathname.startsWith('/api/')) {
        await handleApi(req, res, pathname);
      } else {
        routeStatic(req, res, pathname);
      }
    } catch (error) {
      console.error(error);
      sendJson(res, 500, { error: error.message || 'Server error.' });
    }
  });
}

if (require.main === module) {
  ensureStore();
  createServer().listen(PORT, () => {
    console.log(`CT Luxone site running at http://localhost:${PORT}`);
  });
}

module.exports = {
  roles,
  mimeTypes,
  hashPassword,
  verifyPassword,
  getCookie,
  sanitizeUser,
  publicRoles,
  userFromBody,
  normalizeProduct,
  seedProducts,
  product,
  createServer
};
