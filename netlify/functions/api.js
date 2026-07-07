const core = require('../../lib/core');
const store = require('../../lib/store');

const {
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
} = core;

exports.handler = async (event) => {
  try {
    await store.ensureSeed();
    const path = normalizePath(event.path);
    const method = event.httpMethod;

    const currentUser = await getCurrentUser(event);
    if (currentUser && currentUser.mustChangeCredentials && path !== '/change-credentials' && path !== '/logout' && path !== '/session') {
      return json(403, { error: 'You must change your default username and password before performing this operation.' });
    }

    if (method === 'GET' && path === '/session') {
      return json(200, { user: currentUser, roles: publicRoles() });
    }

    if (method === 'POST' && path === '/change-credentials') {
      if (!currentUser) {
        return json(401, { error: 'Authentication required.' });
      }
      const body = parseJson(event.body);
      const newUsername = String(body.username || '').trim();
      const newPassword = String(body.password || '');

      if (newUsername.length < 3) {
        return json(400, { error: 'Username must be at least 3 characters long.' });
      }
      if (newPassword.length < 6) {
        return json(400, { error: 'Password must be at least 6 characters long.' });
      }

      const existing = await store.getUserByUsername(newUsername);
      if (existing && existing.id !== currentUser.id) {
        return json(409, { error: 'Username is already taken.' });
      }

      const updated = await store.updateUser(currentUser.id, {
        username: newUsername,
        passwordHash: hashPassword(newPassword),
        mustChangeCredentials: false,
        updatedAt: new Date().toISOString()
      });
      if (!updated) return json(404, { error: 'User not found.' });
      return json(200, { success: true, user: sanitizeUser(updated) });
    }

    if (method === 'POST' && path === '/login') {
      const body = parseJson(event.body);
      const user = await store.getUserByUsername(String(body.username || ''));
      if (!user || !verifyPassword(String(body.password || ''), user.passwordHash)) {
        return json(401, { error: 'Invalid username or password.' });
      }
      await store.touchLastLogin(user.id);
      return json(200, { user: sanitizeUser(user) }, sessionHeader(user.id));
    }

    if (method === 'POST' && path === '/register') {
      const body = parseJson(event.body);
      if (await store.getUserByUsername(String(body.username || ''))) {
        return json(409, { error: 'Username already exists.' });
      }
      if (await store.getUserByEmail(String(body.email || ''))) {
        return json(409, { error: 'Email already exists.' });
      }
      const user = await store.createUser(userFromBody({ ...body, role: 'teller' }));
      return json(201, { user: sanitizeUser(user) }, sessionHeader(user.id));
    }

    if (method === 'POST' && path === '/logout') {
      return json(200, { ok: true }, clearSessionHeader());
    }

    if (path === '/products') {
      if (method === 'GET') {
        const products = await store.listProducts();
        const user = await getCurrentUser(event);
        return json(200, { products: user ? products : products.filter(item => item.status === 'active') });
      }
      if (method === 'POST') {
        const auth = await requirePermission(event, 'products:write');
        if (!auth.ok) return auth.response;
        const fields = parseMultipart(event);
        const product = await store.createProduct(normalizeProduct(fields));
        return json(201, { product });
      }
    }

    const productMatch = path.match(/^\/products\/([^/]+)$/);
    if (productMatch) {
      const auth = await requirePermission(event, 'products:write');
      if (!auth.ok) return auth.response;
      const existing = await store.getProductById(productMatch[1]);
      if (!existing) return json(404, { error: 'Product not found.' });
      if (method === 'PUT') {
        const updated = await store.updateProduct(productMatch[1], normalizeProduct(parseMultipart(event), existing));
        return json(200, { product: updated });
      }
      if (method === 'DELETE') {
        await store.deleteProduct(productMatch[1]);
        return json(200, { ok: true });
      }
    }

    if (path === '/users') {
      if (method === 'GET') {
        const auth = await requirePermission(event, 'users:read');
        if (!auth.ok) return auth.response;
        const users = await store.listUsers();
        return json(200, { users: users.map(sanitizeUser), roles: publicRoles() });
      }
      if (method === 'POST') {
        const auth = await requirePermission(event, 'users:write');
        if (!auth.ok) return auth.response;
        const body = parseJson(event.body);
        if (await store.getUserByUsername(String(body.username || ''))) {
          return json(409, { error: 'Username already exists.' });
        }
        const newUser = await store.createUser(userFromBody(body));
        return json(201, { user: sanitizeUser(newUser) });
      }
    }

    const userMatch = path.match(/^\/users\/([^/]+)$/);
    if (userMatch) {
      const auth = await requirePermission(event, 'users:write');
      if (!auth.ok) return auth.response;
      const existing = await store.getUserById(userMatch[1]);
      if (!existing) return json(404, { error: 'User not found.' });
      if (method === 'PUT') {
        const updated = await store.updateUser(userMatch[1], userFromBody(parseJson(event.body), existing));
        return json(200, { user: sanitizeUser(updated) });
      }
      if (method === 'DELETE') {
        if (existing.username === 'admin') return json(400, { error: 'The primary admin account cannot be deleted.' });
        await store.deleteUser(userMatch[1]);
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

function getCookie(event, name) {
  return parseCookies(event.headers.cookie || event.headers.Cookie, name);
}

async function getCurrentUser(event) {
  const session = verifySession(getCookie(event, SESSION_COOKIE));
  if (!session) return null;
  const user = await store.getUserById(session.userId);
  return user ? sanitizeUser(user) : null;
}

async function requirePermission(event, permission) {
  const user = await getCurrentUser(event);
  if (!user) return { ok: false, response: json(401, { error: 'Authentication required.' }) };
  if (permission && !user.permissions.includes(permission)) {
    return { ok: false, response: json(403, { error: 'You do not have permission to perform this operation.' }) };
  }
  return { ok: true, user };
}

function parseJson(body) {
  return body ? JSON.parse(body) : {};
}

function parseMultipart(event) {
  const contentType = event.headers['content-type'] || event.headers['Content-Type'] || '';
  if (!contentType.includes('multipart/form-data')) return parseJson(event.body);
  const boundary = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/)?.[1] || contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/)?.[2];
  if (!boundary) return {};
  const buffer = Buffer.from(event.body || '', event.isBase64Encoded ? 'base64' : 'utf8');
  const rawParts = buffer.toString('binary').split(`--${boundary}`).slice(1, -1);
  const fields = {};
  rawParts.forEach((rawPart) => {
    const trimmed = rawPart.replace(/^\r\n/, '');
    const splitIndex = trimmed.indexOf('\r\n\r\n');
    if (splitIndex === -1) return;
    const header = trimmed.slice(0, splitIndex);
    const valueBinary = trimmed.slice(splitIndex + 4).replace(/\r\n$/, '');
    const name = header.match(/name="([^"]+)"/)?.[1];
    const filename = header.match(/filename="([^"]*)"/)?.[1];
    if (!name) return;
    if (filename) {
      const contentTypeMatch = header.match(/Content-Type:\s*([^\r\n]+)/i);
      const fileType = contentTypeMatch?.[1] || 'image/jpeg';
      fields[name] = `data:${fileType};base64,${Buffer.from(valueBinary, 'binary').toString('base64')}`;
    } else {
      fields[name] = Buffer.from(valueBinary, 'binary').toString('utf8');
    }
  });
  return fields;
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

Object.assign(exports, {
  roles,
  normalizePath,
  hashPassword,
  verifyPassword,
  signSession,
  verifySession,
  sessionSecret,
  getCookie,
  sanitizeUser,
  publicRoles,
  userFromBody,
  normalizeProduct,
  seedProducts: store.seedProducts,
  parseJson,
  parseMultipart,
  sessionHeader,
  clearSessionHeader,
  json
});
