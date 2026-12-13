# NOVA PROXY prototype

This ZIP contains:
- `google-sites-embed.html` — frontend code for Google Sites (no iframe element).
- `server.js` — Node.js backend.
- `package.json` — backend dependencies and start command.
- `render.yaml` — Render Blueprint configuration.

## Deploy backend
1. Upload the files to a GitHub repository.
2. In Render, create a Blueprint from that repository.
3. Set the `ALLOWED_ORIGINS` environment variable to the exact origin of your published Google Site. Example: `https://sites.google.com` (use the actual origin shown in your browser).
4. Deploy and copy the service URL.

## Connect frontend
1. Open `google-sites-embed.html`.
2. Find `const BACKEND="https://YOUR-RENDER-SERVICE.onrender.com";`
3. Replace the placeholder with your Render service URL.
4. Copy the entire file contents into Google Sites > Insert > Embed > Embed code.

## Important limitations
This is an experimental, simplified HTML-fetching proxy, not a full browser. It removes scripts, forms, frames and styles for safety, so modern interactive websites and most browser games will not work. It cannot guarantee access to blocked websites or bypass network controls. Do not run this as an unrestricted public proxy.

Before public deployment, add robust SSRF protection (including DNS pinning/rebinding defenses), authentication, persistent rate limiting, strict outbound network controls, and operational monitoring. The basic DNS validation in this prototype is not sufficient for a production public proxy.
