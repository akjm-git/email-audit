import { UA } from "../config.mjs";

const MAX_AVATAR_BYTES = 2 * 1024 * 1024;
const CACHE_LIMIT = 100;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;

// Only build upstream URLs ourselves from validated identifiers. Never proxy
// an arbitrary URL supplied by the client.
export function avatarSource(url) {
  const provider = url.searchParams.get("provider");
  if (provider === "gravatar") {
    const hash = (url.searchParams.get("hash") || "").toLowerCase();
    if (/^[a-f0-9]{32}$/.test(hash)) {
      return { key: `gravatar:${hash}`, url: `https://secure.gravatar.com/avatar/${hash}?s=160&r=g` };
    }
  }
  if (provider === "github") {
    const login = (url.searchParams.get("login") || "").trim();
    if (/^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/i.test(login)) {
      return { key: `github:${login.toLowerCase()}`, url: `https://github.com/${encodeURIComponent(login)}.png?size=160` };
    }
  }
  return null;
}

function sendImage(res, { body, contentType }) {
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": body.length,
    "cache-control": "public, max-age=86400",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  res.end(body);
}

function notFound(res) {
  res.writeHead(404, {
    "content-type": "text/plain; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end("avatar not found");
}

export function createAvatarHandler({ avatarFetch = fetch } = {}) {
  const cache = new Map();
  return async function handleAvatar(res, url) {
    const source = avatarSource(url);
    if (!source) return notFound(res);
    const cached = cache.get(source.key);
    if (cached && Date.now() - cached.at < CACHE_TTL_MS) return sendImage(res, cached);
    try {
      const response = await avatarFetch(source.url, {
        redirect: "follow",
        headers: { "user-agent": UA, accept: "image/*" },
        signal: AbortSignal.timeout(8000),
      });
      const contentType = String(response.headers.get("content-type") || "").toLowerCase();
      if (!response.ok || !contentType.startsWith("image/")) return notFound(res);
      const body = Buffer.from(await response.arrayBuffer());
      if (!body.length || body.length > MAX_AVATAR_BYTES) return notFound(res);
      const record = { body, contentType, at: Date.now() };
      if (cache.size >= CACHE_LIMIT) cache.delete(cache.keys().next().value);
      cache.set(source.key, record);
      return sendImage(res, record);
    } catch {
      return notFound(res);
    }
  };
}
