# CT Luxone

Marketing site + staff admin panel for CT Luxone (tailoring & fashion house).
Static front-end (`index.html`, `shop.html`, `about.html`, `contact.html`, `admin/`)
served by a small Node backend that talks to **Supabase Postgres**.

## Default admin credentials

On first boot with an empty `users` table, an administrator is seeded:

| Username | Password       |
|----------|----------------|
| `admin`  | `ChangeMe123!` |

The account is flagged **must-change-credentials**, so the very first login
forces you to set a new username and password before you can do anything else.

Override the seed by setting `ADMIN_USERNAME` / `ADMIN_PASSWORD` before the
first boot. Change these defaults immediately in any real deployment.

## Local development

```bash
npm install
cp .env.example .env      # fill in SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY
# then, with the vars exported:
npm start                 # http://localhost:3000
npm test                  # run the unit test suite
```

## Deploying to Netlify

1. **Database** — in the Supabase dashboard, open the SQL Editor and run
   [`supabase-schema.sql`](supabase-schema.sql). It creates the `users` and
   `products` tables with row-level security and the `service_role` grants the
   app needs.
2. **Environment variables** — in Netlify → Site settings → Environment
   variables, add:
   - `SUPABASE_URL` — your project URL (Project Settings → API)
   - `SUPABASE_SERVICE_ROLE_KEY` — the service-role key (Project Settings → API)
   - `SESSION_SECRET` — a long random string used to sign session cookies
   - *(optional)* `ADMIN_USERNAME` / `ADMIN_PASSWORD` to override the seed above
3. **Deploy** — `netlify.toml` already publishes the static files and routes
   `/api/*` to the serverless function in `netlify/functions/api.js`. No build
   step is required; Netlify installs dependencies and bundles the function
   (including `lib/`) automatically.
4. On first request the function seeds the admin + sample products, then
   log in at `/admin/login.html` and change the default credentials.

## Security notes

- Passwords are hashed with PBKDF2-SHA256 (210,000 iterations, per-user salt,
  constant-time comparison) — plaintext passwords are never stored.
- Sessions are stateless HMAC-SHA256 signed tokens with an 8-hour expiry,
  delivered as `HttpOnly`, `SameSite=Strict` cookies (marked `Secure` when
  `NODE_ENV=production`).
- The service-role key bypasses RLS and must only ever live server-side
  (Netlify env vars) — never ship it to the browser.
