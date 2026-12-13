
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
  .split(",")
  .map(x => x.trim())
  .filter(Boolean);

function isAllowedOrigin(origin) {
  if (!origin) return true;

  if (allowedOrigins.includes(origin)) return true;

  return /^https:\/\/\d+-atari-embeds\.googleusercontent\.com$/.test(origin);
}

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(cors({
  origin(origin, callback) {
    if (isAllowedOrigin(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not permitted"));
  },
  methods: ["GET", "HEAD", "OPTIONS"]
}));

app.get("/", (_req, res) => {
  res.json({
    name: "NOVA PROXY",
    status: "online"
  });
});

app.get("/health", (_req, res) => {
  res.json({
    status: "healthy"
  });
});

// Rate limiting
const requestLog = new Map();

app.use("/api", (req, res, next) => {
  const now = Date.now();
  const key = req.ip;

  const recent = (requestLog.get(key) || [])
    .filter(time => now - time < 60000);

  if (recent.length >= 20) {
    return res.status(429).json({
      error: "Request limit reached. Try again shortly."
    });
  }

  recent.push(now);
  requestLog.set(key, recent);

  if (requestLog.size > 5000) {
    for (const [ip, times] of requestLog) {
      if (!times.some(time => now - time < 60000)) {
        requestLog.delete(ip);
      }
    }
  }

  next();
});

// Block private and restricted destinations
function isPublicAddress(address) {
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

async function validateDestination(value) {
  const url = new URL(value);

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS are supported");
  }

  if (url.username || url.password) {
    throw new Error("URLs containing credentials are not allowed");
  }

  if (url.port && !["80", "443"].includes(url.port)) {
    throw new Error("Destination port is not permitted");
  }

  const host = url.hostname.toLowerCase();

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    !host.includes(".")
  ) {
    throw new Error("Local destinations are not allowed");
  }

  const records = await dns.lookup(host, {
    all: true,
    verbatim: true
  });

  if (
    !records.length ||
    records.some(record => !isPublicAddress(record.address))
  ) {
    throw new Error("Private or restricted IP address");
  }

  return url;
}

// Fetch a destination while validating every redirect
async function fetchDestination(value, headers = {}) {
  let current = await validateDestination(value);

  for (let redirects = 0; redirects <= 4; redirects++) {
    const response = await fetch(current.href, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(20000),
      headers: {
        "User-Agent": "NOVA-Proxy/2.0",
        ...headers
      }
    });

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");

      if (!location || redirects === 4) {
        throw new Error("Redirect limit reached");
      }

      current = await validateDestination(
        new URL(location, current).href
      );

      continue;
    }

    return {
      response,
      finalUrl: current.href
    };
  }

  throw new Error("Unable to follow destination");
}

// Read response data without exceeding the size limit
async function readLimited(response, maxBytes) {
  if (!response.body) {
    return Buffer.alloc(0);
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) break;

      total += value.length;

      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("Website response exceeds the size limit");
      }

      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks);
}

// Existing sanitized HTML endpoint.
// Kept for compatibility with the current frontend.
const sanitizeOptions = {
  allowedTags: [
    "html", "head", "body", "title",
    "main", "header", "footer", "nav",
    "section", "article", "aside",
    "div", "span", "p", "br", "hr",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "strong", "b", "em", "i", "u",
    "ul", "ol", "li", "dl", "dt", "dd",
    "a", "img", "figure", "figcaption",
    "blockquote", "pre", "code",
    "table", "thead", "tbody", "tr",
    "th", "td", "small", "sub", "sup"
  ],

  allowedAttributes: {
    "*": ["class", "id", "title", "lang", "dir"],
    "a": ["href", "target", "rel"],
    "img": ["src", "alt", "width", "height", "loading"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan", "scope"]
  },

  allowedSchemes: ["http", "https", "mailto"],
  allowProtocolRelative: false,
  disallowedTagsMode: "discard"
};

app.get("/api/proxy", async (req, res) => {
  try {
    if (typeof req.query.url !== "string") {
      return res.status(400).json({
        error: "Missing URL"
      });
    }

    const { response, finalUrl } = await fetchDestination(
      req.query.url,
      {
        "Accept": "text/html,application/xhtml+xml"
      }
    );

    if (!response.ok) {
      return res.status(502).json({
        error: "Website returned an unsuccessful response"
      });
    }

    const contentType = response.headers.get("content-type") || "";

    if (!/text\/html|application\/xhtml\+xml/i.test(contentType)) {
      return res.status(415).json({
        error: "This endpoint supports HTML pages only"
      });
    }

    const raw = await readLimited(response, 2 * 1024 * 1024);
    const source = raw.toString("utf8");

    const titleMatch = source.match(
      /<title[^>]*>([\s\S]*?)<\/title>/i
    );

    const title = titleMatch
      ? titleMatch[1].replace(/<[^>]*>/g, "").trim().slice(0, 200)
      : new URL(finalUrl).hostname;

    const html = sanitizeHtml(source, sanitizeOptions);

    res.set({
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    });

    res.json({
      title,
      html,
      finalUrl
    });

  } catch (error) {
    res.status(400).json({
      error: error.message || "Unable to retrieve website"
    });
  }
});

// New resource endpoint for the next frontend version.
// Supports scripts, stylesheets, images, fonts, audio,
// video, WebAssembly and other browser resources.
app.get("/api/resource", async (req, res) => {
  try {
    if (typeof req.query.url !== "string") {
      return res.status(400).json({
        error: "Missing resource URL"
      });
    }

    const requestHeaders = {
      "Accept": req.get("accept") || "*/*"
    };

    const range = req.get("range");

    if (range && /^bytes=\d*-\d*$/.test(range)) {
      requestHeaders.Range = range;
    }

    const { response, finalUrl } = await fetchDestination(
      req.query.url,
      requestHeaders
    );

    if (!response.ok && response.status !== 206) {
      return res.status(502).json({
        error: "Resource could not be loaded"
      });
    }

    const contentType =
      response.headers.get("content-type") ||
      "application/octet-stream";

    const allowedTypes =
      /^(text\/|application\/(javascript|x-javascript|json|wasm|octet-stream|xml|font-)|image\/|audio\/|video\/|font\/)/i;

    if (!allowedTypes.test(contentType)) {
      return res.status(415).json({
        error: "Unsupported resource type"
      });
    }

    const data = await readLimited(response, 12 * 1024 * 1024);

    res.status(response.status);

    res.set({
      "Content-Type": contentType,
      "Content-Length": String(data.length),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Access-Control-Expose-Headers": "Content-Type, Content-Length, Content-Range"
    });

    const contentRange = response.headers.get("content-range");

    if (contentRange) {
      res.set("Content-Range", contentRange);
    }

    res.set("X-NOVA-Final-URL", finalUrl);

    res.send(data);

  } catch (error) {
    res.status(400).json({
      error: error.message || "Unable to load resource"
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`NOVA Proxy listening on ${PORT}`);
});
