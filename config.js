import fs from "node:fs";
import path from "node:path";

const DATA_DIR = process.env.DATA_DIR || "/data";

function fail(msg) {
  console.error(`[config] ${msg}`);
  process.exit(1);
}

export function loadConfig() {
  const baseUrl = process.env.BASE_URL;
  if (!baseUrl || !baseUrl.startsWith("https://")) {
    // https is required by ChatGPT; allow http only for local testing
    if (process.env.ALLOW_INSECURE_BASE_URL !== "1") {
      fail("BASE_URL must be set to the public https URL of this server (e.g. https://mcp.example.com)");
    }
  }

  const accessKey = process.env.ACCESS_KEY;
  if (!accessKey || accessKey.length < 16) {
    fail("ACCESS_KEY must be set (>=16 chars). It is the passphrase you enter when connecting from ChatGPT.");
  }

  // Site registry: { "wineguide101": { "url": "https://wineguide101.com", "token": "..." }, ... }
  const sitesPath = process.env.SITES_FILE || path.join(DATA_DIR, "sites.json");
  let sites;
  if (process.env.SITES) {
    sites = JSON.parse(process.env.SITES);
  } else if (fs.existsSync(sitesPath)) {
    sites = JSON.parse(fs.readFileSync(sitesPath, "utf8"));
  } else {
    fail(`No sites configured. Create ${sitesPath} or set the SITES env var.`);
  }

  for (const [name, site] of Object.entries(sites)) {
    if (!/^[a-z0-9_-]{1,50}$/i.test(name)) fail(`Invalid site name "${name}" (use letters/numbers/dashes).`);
    const httpOk = process.env.ALLOW_INSECURE_BASE_URL === "1" && site.url && site.url.startsWith("http://");
    if (!site.url || (!site.url.startsWith("https://") && !httpOk)) fail(`Site "${name}": url must be https.`);
    if (!site.token || site.token.length < 32) fail(`Site "${name}": token must be >=32 chars.`);
    site.url = site.url.replace(/\/+$/, "");
  }

  return {
    baseUrl: baseUrl || "http://localhost:3000",
    port: Number(process.env.PORT || 3000),
    accessKey,
    dataDir: DATA_DIR,
    sites,
    tokenTtlSeconds: Number(process.env.TOKEN_TTL_SECONDS || 30 * 24 * 3600),
    refreshTtlSeconds: Number(process.env.REFRESH_TTL_SECONDS || 180 * 24 * 3600)
  };
}
