/**
 * Thin client for the iawp-bridge WordPress plugin endpoints.
 */
export class WpBridgeClient {
  constructor(sites) {
    this.sites = sites;
  }

  siteNames() {
    return Object.keys(this.sites);
  }

  async call(siteName, route, params = {}) {
    const site = this.sites[siteName];
    if (!site) {
      throw new Error(`Unknown site "${siteName}". Available sites: ${this.siteNames().join(", ")}`);
    }
    const url = new URL(`${site.url}/wp-json/iawp-bridge/v1/${route}`);
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    let res;
    try {
      res = await fetch(url, {
        headers: {
          authorization: `Bearer ${site.token}`,
          accept: "application/json",
          "user-agent": `iawp-mcp-bridge/1.0`
        },
        redirect: "error",
        signal: controller.signal
      });
    } catch (e) {
      throw new Error(`Could not reach ${site.url}: ${e.message}`);
    } finally {
      clearTimeout(timer);
    }

    const body = await res.text();
    let json;
    try {
      json = JSON.parse(body);
    } catch {
      throw new Error(`Site "${siteName}" returned a non-JSON response (HTTP ${res.status}).`);
    }
    if (!res.ok) {
      const message = json?.message || `HTTP ${res.status}`;
      throw new Error(`Site "${siteName}": ${message}`);
    }
    return json;
  }
}
