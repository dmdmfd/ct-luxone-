const crypto = require('crypto');

const core = require('../../lib/core');

const { SESSION_COOKIE, SESSION_TTL_MS } = core;
const STORE_NAME = 'ct-luxone-admin';
let activeEvent = null;

exports.handler = async (event) => {
  try {
    activeEvent = event;
    await ensureStore();
    const path = normalizePath(event.path);
    const method = event.httpMethod;

    const currentUser = await getCurrentUser(event);
    if (currentUser && currentUser.mustChangeCredentials && path !== '/change-credentials' && path !== '/logout' && path !== '/session') {
      return json(403, { error: 'You must change your default username and password before performing this operation.' });
    }

    if (method === 'GET' && path === '/session') {
      return json(200, { user: currentUser, roles: core.publicRoles() });
    }

    if (method === 'POST' && path === '/change-credentials') {
      if (!currentUser) {
        return json(401, { error: 'Authentication required.' });
      }
      const body = core.parseJson(event.body);
      const newUsername = String(body.username || '').trim();
      const newPassword = String(body.password || '');

      if (newUsername.length < 3) {
        return json(400, { error: 'Username must be at least 3 characters long.' });
      }
      if (newPassword.length < 6) {
        return json(400, { error: 'Password must be at least 6 characters long.' });
      }

      const users = await getUsers();
      if (users.some(u => u.id !== currentUser.id && u.username.toLowerCase() === newUsername.toLowerCase())) {
        return json(409, { error: 'Username is already taken.' });
      }

      const index = users.findIndex(u => u.id === currentUser.id);
      if (index === -1) {
        return json(404, { error: 'User not found.' });
      }

      users[index].username = newUsername;
      users[index].passwordHash = core.hashPassword(newPassword);
      delete users[index].mustChangeCredentials;
      users[index].updatedAt = new Date().toISOString();

      await setUsers(users);
      return json(200, { success: true, user: core.sanitizeUser(users[index]) });
    }

    if (method === 'POST' && path === '/login') {
      const body = core.parseJson(event.body);
      const users = await getUsers();
      const user = users.find(item => item.username.toLowerCase() === String(body.username || '').toLowerCase());
      if (!user || !core.verifyPassword(String(body.password || ''), user.passwordHash)) {
        return json(401, { error: 'Invalid username or password.' });
      }
      user.lastLogin = new Date().toISOString();
      await setUsers(users);
      return json(200, { user: core.sanitizeUser(user) }, sessionHeader(user.id));
    }

    if (method === 'POST' && path === '/register') {
      const body = core.parseJson(event.body);
      const users = await getUsers();
      if (users.some(user => user.username.toLowerCase() === String(body.username || '').toLowerCase())) {
        return json(409, { error: 'Username already exists.' });
      }
      if (users.some(user => user.email.toLowerCase() === String(body.email || '').toLowerCase())) {
        return json(409, { error: 'Email already exists.' });
      }
      const user = core.userFromBody({ ...body, role: 'teller' });
      users.push(user);
      await setUsers(users);
      return json(201, { user: core.sanitizeUser(user) }, sessionHeader(user.id));
    }

    if (method === 'POST' && path === '/logout') {
      return json(200, { ok: true }, clearSessionHeader());
    }

    if (path === '/products') {
      if (method === 'GET') {
        const products = await getProducts();
        const user = await getCurrentUser(event);
        return json(200, { products: user ? products : products.filter(item => item.status === 'active') });
      }
      if (method === 'POST') {
        const user = await requirePermission(event, 'products:write');
        if (!user.ok) return user.response;
        const fields = parseMultipart(event);
        const products = await getProducts();
        const product = core.normalizeProduct(fields);
        products.unshift(product);
        await setProducts(products);
        return json(201, { product });
      }
    }

    const productMatch = path.match(/^\/products\/([^/]+)$/);
    if (productMatch) {
      const user = await requirePermission(event, 'products:write');
      if (!user.ok) return user.response;
      const products = await getProducts();
      const index = products.findIndex(item => item.id === productMatch[1]);
      if (index === -1) return json(404, { error: 'Product not found.' });
      if (method === 'PUT') {
        products[index] = core.normalizeProduct(parseMultipart(event), products[index]);
        await setProducts(products);
        return json(200, { product: products[index] });
      }
      if (method === 'DELETE') {
        products.splice(index, 1);
        await setProducts(products);
        return json(200, { ok: true });
      }
    }

    if (path === '/users') {
      if (method === 'GET') {
        const user = await requirePermission(event, 'users:read');
        if (!user.ok) return user.response;
        return json(200, { users: (await getUsers()).map(core.sanitizeUser), roles: core.publicRoles() });
      }
      if (method === 'POST') {
        const user = await requirePermission(event, 'users:write');
        if (!user.ok) return user.response;
        const body = core.parseJson(event.body);
        const users = await getUsers();
        if (users.some(item => item.username.toLowerCase() === String(body.username || '').toLowerCase())) {
          return json(409, { error: 'Username already exists.' });
        }
        const newUser = core.userFromBody(body);
        users.push(newUser);
        await setUsers(users);
        return json(201, { user: core.sanitizeUser(newUser) });
      }
    }

    const userMatch = path.match(/^\/users\/([^/]+)$/);
    if (userMatch) {
      const permission = await requirePermission(event, 'users:write');
      if (!permission.ok) return permission.response;
      const users = await getUsers();
      const index = users.findIndex(user => user.id === userMatch[1]);
      if (index === -1) return json(404, { error: 'User not found.' });
      if (method === 'PUT') {
        users[index] = core.userFromBody(core.parseJson(event.body), users[index]);
        await setUsers(users);
        return json(200, { user: core.sanitizeUser(users[index]) });
      }
      if (method === 'DELETE') {
        if (users[index].username === 'admin') return json(400, { error: 'The primary admin account cannot be deleted.' });
        users.splice(index, 1);
        await setUsers(users);
        return json(200, { ok: true });
      }
    }

    return json(404, { error: 'API route not found.' });
  } catch (error) {
    console.error(error);
    return json(500, { error: error.message || 'Server error.' });
  }
};

function normalizePath(path) {
  return path.replace(/^\/api/, '').replace(/^\/\.netlify\/functions\/api/, '') || '/';
}

async function ensureStore() {
  const users = await storeGet('users');
  if (!Array.isArray(users) || users.length === 0) {
    await setUsers([defaultAdminUser()]);
  } else if (!users.some(user => user.role === 'admin')) {
    users.unshift(defaultAdminUser());
    await setUsers(users);
  }
  const products = await storeGet('products');
  if (!Array.isArray(products) || products.length === 0) await setProducts(core.seedProducts());
}

function defaultAdminUser() {
  const defaultUsername = process.env.ADMIN_USERNAME || 'admin_' + crypto.randomBytes(4).toString('hex');
  const defaultPassword = process.env.ADMIN_PASSWORD || crypto.randomBytes(8).toString('hex');
  console.log(`==================================================`);
  console.log(`INITIAL SETUP: Default admin account created.`);
  console.log(`Username: ${defaultUsername}`);
  console.log(`Password: ${defaultPassword}`);
  console.log(`Please log in and change these credentials immediately.`);
  console.log(`==================================================`);
  return {
      id: crypto.randomUUID(),
      username: defaultUsername,
      fullName: 'System Administrator',
      email: 'admin@ctluxone.co.zm',
      role: 'admin',
      passwordHash: core.hashPassword(defaultPassword),
      lastLogin: null,
      mustChangeCredentials: true,
      createdAt: new Date().toISOString()
  };
}

function getStoreHandle() {
  return getNetlifyBlobs().then(({ getStore }) => getStore(STORE_NAME));
}

async function storeGet(key) {
  return (await getStoreHandle()).get(key, { type: 'json' });
}

async function storeSet(key, value) {
  await (await getStoreHandle()).setJSON(key, value);
}

async function getNetlifyBlobs() {
  const blobs = await import('@netlify/blobs');
  blobs.connectLambda(activeEvent);
  return blobs;
}

async function getUsers() {
  return await storeGet('users') || [];
}

async function setUsers(users) {
  await storeSet('users', users);
}

async function getProducts() {
  return await storeGet('products') || [];
}

async function setProducts(products) {
  await storeSet('products', products);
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
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
  const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  return session.expiresAt > Date.now() ? session : null;
}

function sessionSecret() {
  return process.env.SESSION_SECRET || process.env.NETLIFY_SITE_ID || 'ct-luxone-local-secret';
}

async function getCurrentUser(event) {
  const cookieHeader = event.headers.cookie || event.headers.Cookie;
  const session = verifySession(core.parseCookie(cookieHeader, SESSION_COOKIE));
  if (!session) return null;
  const user = (await getUsers()).find(item => item.id === session.userId);
  return user ? core.sanitizeUser(user) : null;
}

async function requirePermission(event, permission) {
  const user = await getCurrentUser(event);
  if (!user) return { ok: false, response: json(401, { error: 'Authentication required.' }) };
  if (permission && !user.permissions.includes(permission)) {
    return { ok: false, response: json(403, { error: 'You do not have permission to perform this operation.' }) };
  }
  return { ok: true, user };
}

function parseMultipart(event) {
  const contentType = event.headers['content-type'] || event.headers['Content-Type'] || '';
  if (!contentType.includes('multipart/form-data')) return core.parseJson(event.body);
  const boundary = core.extractBoundary(contentType);
  if (!boundary) return {};
  const buffer = Buffer.from(event.body || '', event.isBase64Encoded ? 'base64' : 'utf8');
  return core.parseMultipart(buffer, boundary, (filename, valueBinary, header) => {
    const contentTypeMatch = header.match(/Content-Type:\s*([^\r\n]+)/i);
    const fileType = contentTypeMatch?.[1] || 'image/jpeg';
    return `data:${fileType};base64,${Buffer.from(valueBinary, 'binary').toString('base64')}`;
  });
}

function sessionHeader(userId) {
  return {
    'Set-Cookie': `${SESSION_COOKIE}=${encodeURIComponent(signSession(userId))}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}; Secure`
  };
}

function clearSessionHeader() {
  return {
    'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure`
  };
}

function json(statusCode, body, headers = {}) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...headers
    },
    body: JSON.stringify(body)
  };
}
