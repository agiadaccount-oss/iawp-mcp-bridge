import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { InvalidTokenError, InvalidGrantError } from "@modelcontextprotocol/sdk/server/auth/errors.js";

/**
 * Minimal, self-contained OAuth 2.1 provider for the MCP SDK's auth router.
 *
 * Security model:
 *  - Dynamic client registration is open (required by ChatGPT), but a client
 *    is useless until a human approves the connection by entering ACCESS_KEY
 *    on the consent page.
 *  - PKCE (S256) is enforced by the SDK token handler.
 *  - Authorization codes are single-use, 5 min TTL.
 *  - Access/refresh tokens are 256-bit random values; only SHA-256 hashes are
 *    persisted. Refresh tokens rotate on use.
 *  - All state persists to DATA_DIR so restarts don't break the connector.
 */

const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex");
const randomToken = () => crypto.randomBytes(32).toString("hex");
const now = () => Math.floor(Date.now() / 1000);

class JsonStore {
  /**
   * @param {string} baseDir Operator-configured data directory (DATA_DIR env
   *   var, set at deploy time — never derived from request input).
   * @param {string} name    Hard-coded filename constant at every call site.
   */
  constructor(baseDir, name) {
    // Containment guard: the store file must be a plain filename that
    // resolves to a direct child of the data directory. Rejects path
    // traversal ("../"), nested paths and anything outside baseDir.
    const base = path.resolve(baseDir);
    const file = path.resolve(base, name);
    if (name.includes("..") || file !== path.join(base, path.basename(name))) {
      throw new Error(`Invalid store file path: ${name}`);
    }
    this.file = file;
    this.data = {};
    try {
      if (fs.existsSync(file)) this.data = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      this.data = {};
    }
  }
  save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }
}

/**
 * Join a fixed, hard-coded filename onto the operator-configured data
 * directory. `dataDir` comes exclusively from the DATA_DIR environment
 * variable set at deploy time (never from request input), and `name` is a
 * literal constant at every call site. The containment check below makes
 * that contract explicit and guards against misconfiguration.
 */
function dataFile(dataDir, name) {
  const base = path.resolve(dataDir);
  const resolved = path.resolve(base, name);
  if (resolved !== path.join(base, path.basename(name))) {
    throw new Error(`Refusing to use path outside the data directory: ${name}`);
  }
  return resolved;
}

export class BridgeOAuthProvider {
  constructor({ dataDir, accessKey, tokenTtlSeconds, refreshTtlSeconds }) {
    this.accessKey = accessKey;
    this.tokenTtl = tokenTtlSeconds;
    this.refreshTtl = refreshTtlSeconds;
    this.clients = new JsonStore(dataDir, "oauth-clients.json");
    this.tokens = new JsonStore(dataDir, "oauth-tokens.json"); // keyed by sha256(token)
    this.codes = new Map(); // in-memory: codes are short-lived
    // HMAC key for signing the consent form payload, persisted so a restart
    // mid-authorization doesn't invalidate the form.
    const keyFile = dataFile(dataDir, "consent-hmac.key");
    if (!fs.existsSync(keyFile)) {
      fs.mkdirSync(path.resolve(dataDir), { recursive: true });
      fs.writeFileSync(keyFile, randomToken(), { mode: 0o600 });
    }
    this.hmacKey = fs.readFileSync(keyFile, "utf8").trim();
  }

  /* ---- clients store (used by SDK registration handler) ---- */
  get clientsStore() {
    return {
      getClient: (clientId) => this.clients.data[clientId],
      registerClient: (client) => {
        // Only allow https redirect URIs (localhost http allowed for testing).
        for (const uri of client.redirect_uris || []) {
          const u = new URL(uri);
          const isLocal = u.hostname === "localhost" || u.hostname === "127.0.0.1";
          if (u.protocol !== "https:" && !isLocal) {
            throw new Error("redirect_uris must use https");
          }
        }
        this.clients.data[client.client_id] = client;
        this.clients.save();
        return client;
      }
    };
  }

  sign(payload) {
    return crypto.createHmac("sha256", this.hmacKey).update(payload).digest("hex");
  }

  /* ---- authorization endpoint: render consent page ---- */
  async authorize(client, params, res) {
    const payload = Buffer.from(
      JSON.stringify({
        clientId: client.client_id,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        state: params.state ?? null,
        resource: params.resource ? String(params.resource) : null,
        exp: now() + 600
      })
    ).toString("base64url");
    const sig = this.sign(payload);
    const clientName = escapeHtml(client.client_name || client.client_id);

    res.status(200).type("html").send(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect Analytics</title>
<style>
 body{font-family:system-ui,sans-serif;background:#f5f3ef;display:flex;justify-content:center;padding-top:8vh}
 .card{background:#fff;border-radius:12px;padding:32px;max-width:400px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
 input{width:100%;padding:10px;font-size:16px;margin:12px 0;border:1px solid #ccc;border-radius:8px;box-sizing:border-box}
 button{width:100%;padding:12px;font-size:16px;background:#1a1a1a;color:#fff;border:0;border-radius:8px;cursor:pointer}
 .err{color:#b32d2e}
</style></head><body>
<div class="card">
  <h2>Independent Analytics MCP</h2>
  <p><strong>${clientName}</strong> is requesting read-only access to your website analytics.</p>
  <form method="post" action="/authorize/decision">
    <input type="hidden" name="payload" value="${payload}">
    <input type="hidden" name="sig" value="${sig}">
    <label for="key">Access key</label>
    <input id="key" name="access_key" type="password" autocomplete="off" required>
    <button type="submit">Approve connection</button>
  </form>
</div></body></html>`);
  }

  /* ---- consent form POST handler (registered manually in server.js) ---- */
  handleDecision(req, res) {
    const { payload, sig, access_key } = req.body ?? {};
    if (typeof payload !== "string" || typeof sig !== "string" || typeof access_key !== "string") {
      return res.status(400).send("Bad request");
    }
    if (!timingSafeEqual(this.sign(payload), sig)) {
      return res.status(400).send("Invalid form signature");
    }
    let data;
    try {
      data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    } catch {
      return res.status(400).send("Bad payload");
    }
    if (data.exp < now()) return res.status(400).send("This authorization request expired. Retry from your client.");

    const redirect = new URL(data.redirectUri);
    if (!timingSafeEqual(sha256(this.accessKey), sha256(access_key))) {
      // Re-render page would be nicer; keep it simple and unambiguous.
      return res.status(403).type("html").send('<p style="font-family:sans-serif">Wrong access key. Go back and try again.</p>');
    }

    const code = randomToken();
    this.codes.set(code, {
      clientId: data.clientId,
      codeChallenge: data.codeChallenge,
      redirectUri: data.redirectUri,
      resource: data.resource,
      exp: now() + 300
    });
    redirect.searchParams.set("code", code);
    if (data.state) redirect.searchParams.set("state", data.state);
    res.redirect(302, redirect.toString());
  }

  /* ---- PKCE ---- */
  async challengeForAuthorizationCode(client, authorizationCode) {
    const record = this.codes.get(authorizationCode);
    if (!record || record.exp < now() || record.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid or expired authorization code");
    }
    return record.codeChallenge;
  }

  /* ---- code -> tokens ---- */
  async exchangeAuthorizationCode(client, authorizationCode) {
    const record = this.codes.get(authorizationCode);
    if (!record || record.exp < now() || record.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid or expired authorization code");
    }
    this.codes.delete(authorizationCode); // single use
    return this.issueTokens(client.client_id);
  }

  /* ---- refresh -> tokens (rotating) ---- */
  async exchangeRefreshToken(client, refreshToken) {
    const key = sha256(refreshToken);
    const record = this.tokens.data[key];
    if (!record || record.type !== "refresh" || record.clientId !== client.client_id || record.exp < now()) {
      throw new InvalidGrantError("Invalid refresh token");
    }
    delete this.tokens.data[key];
    // Also revoke the access token that was paired with this refresh token.
    if (record.pair && this.tokens.data[record.pair]) delete this.tokens.data[record.pair];
    return this.issueTokens(client.client_id);
  }

  issueTokens(clientId) {
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const accessKeyHash = sha256(accessToken);
    const refreshKeyHash = sha256(refreshToken);
    this.tokens.data[accessKeyHash] = { type: "access", clientId, exp: now() + this.tokenTtl };
    this.tokens.data[refreshKeyHash] = { type: "refresh", clientId, exp: now() + this.refreshTtl, pair: accessKeyHash };
    this.gc();
    this.tokens.save();
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: this.tokenTtl,
      refresh_token: refreshToken
    };
  }

  /* ---- bearer verification (used by requireBearerAuth) ---- */
  async verifyAccessToken(token) {
    const record = this.tokens.data[sha256(token)];
    if (!record || record.type !== "access" || record.exp < now()) {
      throw new InvalidTokenError("Invalid or expired access token");
    }
    return {
      token,
      clientId: record.clientId,
      scopes: ["analytics:read"],
      expiresAt: record.exp
    };
  }

  async revokeToken(client, request) {
    const key = sha256(request.token);
    const record = this.tokens.data[key];
    if (record && record.clientId === client.client_id) {
      if (record.pair && this.tokens.data[record.pair]) delete this.tokens.data[record.pair];
      delete this.tokens.data[key];
      this.tokens.save();
    }
  }

  gc() {
    const t = now();
    for (const [k, v] of Object.entries(this.tokens.data)) {
      if (v.exp < t) delete this.tokens.data[k];
    }
    for (const [k, v] of this.codes) {
      if (v.exp < t) this.codes.delete(k);
    }
  }
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
