# Independent Analytics → MCP Bridge

Pull Independent Analytics data from **any number of WordPress sites** into ChatGPT (or Claude) via a single MCP connector.

```
ChatGPT ──OAuth 2.1──▶ MCP server (your VPS) ──bearer token──▶ WP plugin ──▶ Independent Analytics
```

Two components:

1. **`wp-plugin/iawp-bridge/`** — install on every site that runs Independent Analytics. Exposes read-only REST endpoints, locked with a per-site bearer token.
2. **`mcp-server/`** — one Docker container on your VPS. Speaks MCP over HTTPS with OAuth 2.1 (required by ChatGPT connectors) and fans out to all your sites.

## MCP tools exposed

| Tool | What it returns |
|---|---|
| `list_sites` | All configured sites + live status |
| `get_overview` | Visitors, views, sessions, bounce rate, session duration, WooCommerce & form stats, growth vs previous period, optional time series |
| `get_report` | Ranked reports: `pages`, `referrers`, `countries`, `cities`, `device_types`, `browsers`, `os`, `campaigns`, `landing_pages`, `exit_pages` |
| `get_top_posts` | Top posts by views/visitors/sessions with permalinks, filterable by post type & category |

Every tool takes a `site` parameter, so one connector covers your whole portfolio.

## 1. Install the WP plugin (per site)

1. Zip `wp-plugin/iawp-bridge/` (or use the pre-built `iawp-bridge.zip`) and install via **Plugins → Add New → Upload**. Activate.
2. Go to **Settings → IA MCP Bridge → Generate token**. Copy the 64-char token (shown once; only a SHA-256 hash is stored).
   - Alternative: `define('IAWP_BRIDGE_TOKEN', '<64-char-random>');` in `wp-config.php` — the token then never touches the database.
3. Verify: `curl -H "Authorization: Bearer <token>" https://yoursite.com/wp-json/iawp-bridge/v1/info`

## 2. Deploy the MCP server (once)

```bash
cd mcp-server
cp data/sites.json.example data/sites.json   # add every site + its token
export BASE_URL=https://analytics-mcp.yourdomain.com
export ACCESS_KEY="a-long-passphrase-you-choose"   # asked for when connecting from ChatGPT
docker compose up -d --build
```

Put it behind your reverse proxy with TLS, forwarding `https://analytics-mcp.yourdomain.com` → `127.0.0.1:3111`.

## 3. Connect from ChatGPT

Requires a paid ChatGPT plan. Enable **Settings → Apps & Connectors → Advanced → Developer mode**, then **Create connector**:

- MCP server URL: `https://analytics-mcp.yourdomain.com/mcp`
- Authentication: **OAuth**

ChatGPT redirects to the consent page; enter your `ACCESS_KEY` once. Done — the connector (and any custom GPT/agent using it) can now query analytics across all sites.

Works identically as a Claude custom connector.

## Adding a site later

Install the plugin on the new site, generate its token, add one entry to `data/sites.json`, `docker compose restart`. No ChatGPT-side changes needed.

## Security design

- **WordPress side:** GET-only routes; 64-char random bearer tokens stored only as SHA-256 hashes; timing-safe comparison; per-IP rate limiting (120 req / 5 min, filterable); no PII exposed (IAWP stores none); errors never leak internals; queries run through Independent Analytics' own query layer (no raw SQL).
- **MCP side:** OAuth 2.1 with PKCE (S256) and dynamic client registration; human approval via access key on every new client; single-use 5-minute authorization codes; 256-bit tokens stored hashed; refresh-token rotation that revokes the paired access token; consent form HMAC-signed; https-only redirect URIs; site tokens live only on the server and are never exposed to the client/LLM.
- **Isolation:** the LLM can only ever reach the four read-only tools; even a fully compromised OAuth client cannot write to WordPress or read anything beyond analytics aggregates.

## Notes

- `campaigns` requires Independent Analytics **Pro** on that site (the API returns a clear 501 otherwise).
- Dates are interpreted in each site's own WordPress timezone; defaults to the last 28 days.
