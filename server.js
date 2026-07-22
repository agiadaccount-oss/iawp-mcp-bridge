import express from "express";
import helmet from "helmet";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { loadConfig } from "./config.js";
import { BridgeOAuthProvider } from "./oauth.js";
import { WpBridgeClient } from "./wp.js";

const config = loadConfig();
const provider = new BridgeOAuthProvider(config);
const wp = new WpBridgeClient(config.sites);

/* ------------------------------------------------------------------ */
/* MCP server + tools                                                  */
/* ------------------------------------------------------------------ */

const REPORT_TYPES = [
  "pages", "referrers", "countries", "cities", "device_types",
  "browsers", "os", "campaigns", "landing_pages", "exit_pages"
];

const dateShape = {
  from: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional()
    .describe("Start date YYYY-MM-DD (default: 28 days ago, site timezone)"),
  to: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional()
    .describe("End date YYYY-MM-DD (default: today)")
};

// Plain string (validated at call time) so adding/removing sites never
// requires clients to refresh the cached tool schema.
const siteShape = {
  site: z.string().describe("Which website to query. Use list_sites to see valid names.")
};

function json(data) {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 1) }] };
}

function errorResult(e) {
  return { content: [{ type: "text", text: `Error: ${e.message}` }], isError: true };
}

function buildMcpServer() {
  const server = new McpServer({ name: "independent-analytics", version: "1.0.0" });

  server.tool(
    "list_sites",
    "List the websites available for analytics queries, with live status info for each.",
    {},
    async () => {
      const results = await Promise.all(
        wp.siteNames().map(async (name) => {
          try {
            const info = await wp.call(name, "info");
            return { site: name, ...info };
          } catch (e) {
            return { site: name, error: e.message };
          }
        })
      );
      return json(results);
    }
  );

  server.tool(
    "get_overview",
    "Get site-wide analytics totals (visitors, views, sessions, bounce rate, session duration, ecommerce and form stats if enabled) for a date range, with growth vs the previous period. Set include_series=true for a chart-ready time series.",
    { ...siteShape, ...dateShape, include_series: z.boolean().optional() },
    async ({ site, from, to, include_series }) => {
      try {
        return json(await wp.call(site, "overview", { from, to, include_series: include_series ? 1 : undefined }));
      } catch (e) {
        return errorResult(e);
      }
    }
  );

  server.tool(
    "get_report",
    "Get a ranked analytics report for one website. Types: pages, referrers, countries, cities, device_types, browsers, os, campaigns, landing_pages, exit_pages. Each row includes views, visitors, sessions, bounce rate and more.",
    {
      ...siteShape,
      type: z.enum(REPORT_TYPES).describe("Which report to fetch"),
      ...dateShape,
      limit: z.number().int().min(1).max(200).optional().describe("Max rows (default 25)"),
      sort_by: z.string().optional().describe("Column to sort by, e.g. views, visitors, sessions (default views)"),
      sort_dir: z.enum(["asc", "desc"]).optional()
    },
    async ({ site, type, from, to, limit, sort_by, sort_dir }) => {
      try {
        return json(await wp.call(site, "report", { type, from, to, limit, sort_by, sort_dir }));
      } catch (e) {
        return errorResult(e);
      }
    }
  );

  server.tool(
    "get_top_posts",
    "Get the top posts or pages by views/visitors/sessions for one website, optionally filtered by post type and category. Includes permalinks.",
    {
      ...siteShape,
      ...dateShape,
      post_type: z.string().optional().describe("WordPress post type (default: post)"),
      category: z.number().int().optional().describe("Category term ID to filter by"),
      limit: z.number().int().min(1).max(100).optional(),
      sort_by: z.enum(["views", "visitors", "sessions"]).optional()
    },
    async ({ site, from, to, post_type, category, limit, sort_by }) => {
      try {
        return json(await wp.call(site, "top-posts", { from, to, post_type, category, limit, sort_by }));
      } catch (e) {
        return errorResult(e);
      }
    }
  );

  return server;
}

/* ------------------------------------------------------------------ */
/* Express wiring                                                      */
/* ------------------------------------------------------------------ */

const app = express();
app.set("trust proxy", 1); // behind reverse proxy
app.disable("x-powered-by");
// Security headers (HSTS, CSP, X-Frame-Options, nosniff, etc.).
// The consent page uses an inline <style> block, which Helmet's default CSP
// permits for styles; no scripts are used anywhere.
app.use(helmet());
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));

// OAuth: metadata, /authorize, /token, /register, /revoke
app.use(
  mcpAuthRouter({
    provider,
    issuerUrl: new URL(config.baseUrl),
    scopesSupported: ["analytics:read"],
    resourceName: "Independent Analytics MCP"
  })
);

// Consent form submission
app.post("/authorize/decision", (req, res) => provider.handleDecision(req, res));

app.get("/healthz", (_req, res) => res.json({ ok: true }));

// MCP endpoint (stateless streamable HTTP)
const bearer = requireBearerAuth({
  verifier: provider,
  resourceMetadataUrl: new URL("/.well-known/oauth-protected-resource", config.baseUrl).toString()
});

app.post("/mcp", bearer, async (req, res) => {
  const server = buildMcpServer();
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close();
    server.close();
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (e) {
    console.error("[mcp]", e);
    if (!res.headersSent) {
      res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal server error" }, id: null });
    }
  }
});

app.all("/mcp", bearer, (_req, res) => {
  res.status(405).json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Method not allowed. This server runs in stateless mode; use POST." },
    id: null
  });
});

app.listen(config.port, () => {
  console.log(`iawp-mcp-bridge listening on :${config.port}`);
  console.log(`MCP endpoint: ${config.baseUrl}/mcp`);
  console.log(`Sites: ${Object.keys(config.sites).join(", ")}`);
});
