const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { URL } = require('url');

const core = require('./lib/core');
const store = require('./lib/store');

const {
  SESSION_COOKIE,
  SESSION_TTL_MS,
  roles,
  hashPassword,
  verifyPassword,
  signSession,
  verifySession,
  parseCookies,
  sanitizeUser,
  publicRoles,
  userFromBody,
  normalizeProduct
} = core;

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const UPLOAD_DIR = path.join(ROOT, 'uploads');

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
  return parseCookies(req.headers.cookie, name);
}

async function getCurrentUser(req) {
  const session = verifySession(getCookie(req, SESSION_COOKIE));
  if (!session) return null;
  const user = await store.getUserById(session.userId);
  return user ? sanitizeUser(user) : null;
}

async function requirePermission(req, res, permission) {
  const user = await getCurrentUser(req);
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
  const currentUser = await getCurrentUser(req);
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

    const existing = await store.getUserByUsername(newUsername);
    if (existing && existing.id !== currentUser.id) {
      return sendJson(res, 409, { error: 'Username is already taken.' });
    }

    const updated = await store.updateUser(currentUser.id, {
      username: newUsername,
      passwordHash: hashPassword(newPassword),
      mustChangeCredentials: false,
      updatedAt: new Date().toISOString()
    });
    if (!updated) return sendJson(res, 404, { error: 'User not found.' });
    return sendJson(res, 200, { success: true, user: sanitizeUser(updated) });
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    const body = await readJsonBody(req);
    const user = await store.getUserByUsername(String(body.username || ''));
    if (!user || !verifyPassword(String(body.password || ''), user.passwordHash)) {
      return sendJson(res, 401, { error: 'Invalid username or password.' });
    }
    await store.touchLastLogin(user.id);
    const token = signSession(user.id);
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 200, { user: sanitizeUser(user) });
  }

  if (req.method === 'POST' && pathname === '/api/register') {
    const body = await readJsonBody(req);
    if (await store.getUserByUsername(String(body.username || ''))) {
      return sendJson(res, 409, { error: 'Username already exists.' });
    }
    if (await store.getUserByEmail(String(body.email || ''))) {
      return sendJson(res, 409, { error: 'Email already exists.' });
    }
    const user = await store.createUser(userFromBody({ ...body, role: 'teller' }));
    const token = signSession(user.id);
    setSessionCookie(res, token, SESSION_TTL_MS / 1000);
    return sendJson(res, 201, { user: sanitizeUser(user) });
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    setSessionCookie(res, '', 0);
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/products') {
    if (req.method === 'GET') {
      const products = await store.listProducts();
      const user = await getCurrentUser(req);
      return sendJson(res, 200, {
        products: user ? products : products.filter(item => item.status === 'active')
      });
    }
    if (req.method === 'POST') {
      if (!(await requirePermission(req, res, 'products:write'))) return;
      const fields = await readMultipart(req);
      const newProduct = await store.createProduct(normalizeProduct(fields));
      return sendJson(res, 201, { product: newProduct });
    }
  }

  const productMatch = pathname.match(/^\/api\/products\/([^/]+)$/);
  if (productMatch) {
    if (req.method === 'PUT') {
      if (!(await requirePermission(req, res, 'products:write'))) return;
      const existing = await store.getProductById(productMatch[1]);
      if (!existing) return sendJson(res, 404, { error: 'Product not found.' });
      const fields = await readMultipart(req);
      const updated = await store.updateProduct(productMatch[1], normalizeProduct(fields, existing));
      return sendJson(res, 200, { product: updated });
    }
    if (req.method === 'DELETE') {
      if (!(await requirePermission(req, res, 'products:write'))) return;
      const existing = await store.getProductById(productMatch[1]);
      if (!existing) return sendJson(res, 404, { error: 'Product not found.' });
      await store.deleteProduct(productMatch[1]);
      return sendJson(res, 200, { ok: true });
    }
  }

  if (pathname === '/api/users') {
    if (req.method === 'GET') {
      if (!(await requirePermission(req, res, 'users:read'))) return;
      const users = await store.listUsers();
      return sendJson(res, 200, { users: users.map(sanitizeUser), roles: publicRoles() });
    }
    if (req.method === 'POST') {
      if (!(await requirePermission(req, res, 'users:write'))) return;
      const body = await readJsonBody(req);
      if (await store.getUserByUsername(String(body.username || ''))) {
        return sendJson(res, 409, { error: 'Username already exists.' });
      }
      const newUser = await store.createUser(userFromBody(body));
      return sendJson(res, 201, { user: sanitizeUser(newUser) });
    }
  }

  const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
  if (userMatch) {
    if (!(await requirePermission(req, res, 'users:write'))) return;
    const existing = await store.getUserById(userMatch[1]);
    if (!existing) return sendJson(res, 404, { error: 'User not found.' });
    if (req.method === 'PUT') {
      const body = await readJsonBody(req);
      const updated = await store.updateUser(userMatch[1], userFromBody(body, existing));
      return sendJson(res, 200, { user: sanitizeUser(updated) });
    }
    if (req.method === 'DELETE') {
      if (existing.username === 'admin') return sendJson(res, 400, { error: 'The primary admin account cannot be deleted.' });
      await store.deleteUser(userMatch[1]);
      return sendJson(res, 200, { ok: true });
    }
  }

  sendJson(res, 404, { error: 'API route not found.' });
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
      const ext = path.extname(filename).toLowerCase();
      if (!['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext)) continue;
      fs.mkdirSync(UPLOAD_DIR, { recursive: true });
      const safeName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
      fs.writeFileSync(path.join(UPLOAD_DIR, safeName), Buffer.from(valueBinary, 'binary'));
      fields[name] = `uploads/${safeName}`;
    } else {
      fields[name] = Buffer.from(valueBinary, 'binary').toString('utf8');
    }
  }
  return fields;
}

function product(name, category, description, image, featured) {
  const now = new Date().toISOString();
  return {
    id: crypto.randomUUID(),
    name,
    category,
    description,
    image,
    status: 'active',
    featured,
    createdAt: now,
    updatedAt: now
  };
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
  store.ensureSeed()
    .then(() => {
      createServer().listen(PORT, () => {
        console.log(`CT Luxone site running at http://localhost:${PORT}`);
      });
    })
    .catch((error) => {
      console.error('Failed to initialize data store:', error.message);
      process.exit(1);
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
  seedProducts: store.seedProducts,
  product,
  createServer
};
