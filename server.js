const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { URL } = require('url');

const core = require('./lib/core');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PRODUCTS_FILE = path.join(DATA_DIR, 'products.json');
const { SESSION_COOKIE, SESSION_TTL_MS } = core;
const sessions = new Map();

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
        passwordHash: core.hashPassword(defaultPassword),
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
    writeJson(PRODUCTS_FILE, core.seedProducts());
  }
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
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
  return core.parseCookie(req.headers.cookie, name);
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
  return core.sanitizeUser(user);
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
    return sendJson(res, 200, { user: currentUser, roles: core.publicRoles() });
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
    users[index].passwordHash = core.hashPassword(newPassword);
    delete users[index].mustChangeCredentials;
    users[index].updatedAt = new Date().toISOString();

    writeJson(USERS_FILE, users);
    return sendJson(res, 200, { success: true, user: core.sanitizeUser(users[index]) });
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    const body = await readJsonBody(req);
    const users = readJson(USERS_FILE);
    const user = users.find(item => item.username.toLowerCase() === String(body.username || '').toLowerCase());
    if (!user || !core.verifyPassword(String(body.password || ''), user.passwordHash)) {
      return sendJson(res, 401, { error: 'Invalid username or password.' });
    }
    user.lastLogin = new Date().toISOString();
    writeJson(USERS_FILE, users);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 200, { user: core.sanitizeUser(user) });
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
    const user = core.userFromBody({ ...body, role: 'teller' });
    users.push(user);
    writeJson(USERS_FILE, users);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 201, { user: core.sanitizeUser(user) });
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
      const newProduct = core.normalizeProduct(fields);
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
      products[index] = core.normalizeProduct(fields, products[index]);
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
      return sendJson(res, 200, { users: readJson(USERS_FILE).map(core.sanitizeUser), roles: core.publicRoles() });
    }
    if (req.method === 'POST') {
      if (!requirePermission(req, res, 'users:write')) return;
      const body = await readJsonBody(req);
      const users = readJson(USERS_FILE);
      if (users.some(user => user.username.toLowerCase() === String(body.username || '').toLowerCase())) {
        return sendJson(res, 409, { error: 'Username already exists.' });
      }
      const newUser = core.userFromBody(body);
      users.push(newUser);
      writeJson(USERS_FILE, users);
      return sendJson(res, 201, { user: core.sanitizeUser(newUser) });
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
      users[index] = core.userFromBody(body, users[index]);
      writeJson(USERS_FILE, users);
      return sendJson(res, 200, { user: core.sanitizeUser(users[index]) });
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

async function readMultipart(req) {
  const contentType = req.headers['content-type'] || '';
  if (!contentType.includes('multipart/form-data')) return readJsonBody(req);
  const boundary = core.extractBoundary(contentType);
  if (!boundary) return {};
  const body = await readBody(req);
  return core.parseMultipart(body, boundary, (filename, valueBinary) => {
    if (!filename) return null;
    const ext = path.extname(filename).toLowerCase();
    if (!['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext)) return null;
    const safeName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
    fs.writeFileSync(path.join(UPLOAD_DIR, safeName), Buffer.from(valueBinary, 'binary'));
    return `uploads/${safeName}`;
  });
}

ensureStore();

const server = http.createServer(async (req, res) => {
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

server.listen(PORT, () => {
  console.log(`CT Luxone site running at http://localhost:${PORT}`);
});
