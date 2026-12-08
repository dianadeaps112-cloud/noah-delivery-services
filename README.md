# Noah Delivery Services

Package tracking website with an admin dashboard. Node.js (no npm dependencies) + SQLite.

## Run locally
Requires Node 22.5 or newer.

    export ADMIN_PASSWORD='a-long-password-10+chars'
    npm start            # http://localhost:3000
    npm test             # API tests (uses a temporary database)

Admin: open `/#admin-login`, log in with `ADMIN_USERNAME` (default `admin`) and `ADMIN_PASSWORD`.

## Deploy (Docker, any host)
    docker build -t noah-delivery .
    docker run -d -p 80:3000 -v noah-data:/data -e ADMIN_PASSWORD='long-password' --restart always noah-delivery

The `/data` volume holds the SQLite database: keep it mounted or you lose shipments.

## Deploy on Render
Push this folder to GitHub, create a Blueprint from `render.yaml`, set `ADMIN_PASSWORD`. The persistent disk is included (a paid plan is needed for disks).

## Deploy on a VPS without Docker
Install Node 22, copy the folder, set the env vars, run `node server.js` under systemd or pm2, and put Caddy or nginx in front for HTTPS.

## Security notes
- HTTPS is required in production (login cookie is `Secure`); use your host's TLS or a reverse proxy.
- Admin password is read from the environment and never stored in the code; sessions are random tokens, expire after 8 hours, cookies are HttpOnly + SameSite=Strict.
- Login is rate limited (8 attempts / 15 min per IP); tracking lookups are limited to 60/min per IP. Behind a proxy the limiter sees the proxy's IP; for stricter limits add rate limiting at the proxy.
- Customers can only fetch one shipment at a time by exact tracking number (random, 10 characters). All admin routes require a session.
- Back up `data/noah.db` regularly (copy the file, or `sqlite3 noah.db ".backup backup.db"`).
- Add your phone, email and address on the Contact page (search `Add your phone` in `public/index.html`).
