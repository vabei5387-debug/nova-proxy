const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const sanitizeHtml = require("sanitize-html");
const dns = require("node:dns").promises;
const ipaddr = require("ipaddr.js");

const app = express();
const PORT = process.env.PORT || 3000;
app.disable("x-powered-by");

const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",").map(x => x.trim()).filter(Boolean);

function isAllowedOrigin(origin) {
  if (!origin) return true;

  if (allowedOrigins.includes(origin)) return true;

  return /^https:\/\/\d+-atari-embeds\.googleusercontent\.com$/.test(origin);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin not permitted"));
  },
  methods: ["GET"]
}));

app.get("/", (_req, res) => res.json({ name: "NOVA PROXY", status: "online" }));
app.get("/health", (_req, res) => res.json({ status: "healthy" }));

// Simple in-memory limiter. For production, use a shared store and authentication.
const requestLog = new Map();
app.use("/api", (req, res, next) => {
  const now = Date.now();
  const key = req.ip;
  const recent = (requestLog.get(key) || []).filter(t => now - t < 60000);
  if (recent.length >= 20) {
    return res.status(429).json({ error: "Request limit reached. Try again shortly." });
  }
  recent.push(now);
  requestLog.set(key, recent);
  next();
});

function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

async function validateDestination(value) {
  const url = new URL(value);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only HTTP and HTTPS are supported");
  if (url.username || url.password) throw new Error("URLs containing credentials are not allowed");
  if (url.port && !["80", "443"].includes(url.port)) throw new Error("Destination port is not permitted");

  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || !host.includes(".")) {
    throw new Error("Local destinations are not allowed");
  }

  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records.length || records.some(record => !isPublicAddress(record.address))) {
    throw new Error("Private or restricted IP address");
  }
  return url;
}

const sanitizeOptions = {
  allowedTags: [
    "html","head","body","title","main","header","footer","nav","section","article",
    "aside","div","span","p","br","hr","h1","h2","h3","h4","h5","h6","strong",
    "b","em","i","u","ul","ol","li","dl","dt","dd","a","img","figure","figcaption",
    "blockquote","pre","code","table","thead","tbody","tr","th","td","small","sub","sup"
  ],
  allowedAttributes: {
    "*": ["class","id","title","lang","dir"],
    "a": ["href","target","rel"],
    "img": ["src","alt","width","height","loading"],
    "td": ["colspan","rowspan"],
    "th": ["colspan","rowspan","scope"]
  },
  allowedSchemes: ["http","https","mailto"],
  allowProtocolRelative: false,
  disallowedTagsMode: "discard"
};

app.get("/api/proxy", async (req, res) => {
  try {
    if (typeof req.query.url !== "string") return res.status(400).json({ error: "Missing URL" });

    let current = await validateDestination(req.query.url);
    let response;

    for (let redirects = 0; redirects <= 4; redirects++) {
      response = await fetch(current.href, {
        method: "GET",
        redirect: "manual",
        signal: AbortSignal.timeout(12000),
        headers: {
          "User-Agent": "NOVA-Proxy/1.0",
          "Accept": "text/html,application/xhtml+xml"
        }
      });

      if ([301,302,303,307,308].includes(response.status)) {
        const location = response.headers.get("location");
        if (!location || redirects === 4) throw new Error("Redirect limit reached");
        current = await validateDestination(new URL(location, current).href);
        continue;
      }
      break;
    }

    if (!response || !response.ok) throw new Error("Website returned an unsuccessful response");
    const contentType = response.headers.get("content-type") || "";
    if (!/text\/html|application\/xhtml\+xml/i.test(contentType)) {
      throw new Error("This prototype supports HTML pages only");
    }

    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 1024 * 1024) {
        await reader.cancel();
        throw new Error("Page exceeds the 1 MB response limit");
      }
      chunks.push(value);
    }

    const raw = new TextDecoder().decode(Buffer.concat(chunks));
    const titleMatch = raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const title = titleMatch
      ? titleMatch[1].replace(/<[^>]*>/g, "").trim().slice(0, 200)
      : current.hostname;

    const html = sanitizeHtml(raw, sanitizeOptions);
    res.set("Cache-Control", "no-store");
    res.json({ title, html, finalUrl: current.href });
  } catch (error) {
    res.status(400).json({ error: error.message || "Unable to retrieve website" });
  }
});

app.listen(PORT, "0.0.0.0", () => console.log(`NOVA PROXY listening on ${PORT}`));
