// Offline-shell Service Worker for Diskrete Phone Remote PWA.
// Strictly caches allowlisted static shell assets ONLY; NEVER caches /api/, /pair, auth, or arbitrary GET paths.

const SHELL_CACHE_NAME = "diskrete-shell-v1";
const SHELL_ASSETS = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./icons/icon.svg",
  "./icons/icon-maskable.svg",
];

function getScopePathPrefix() {
  const scopeHref =
    (self.registration && self.registration.scope) ||
    (self.location && self.location.href) ||
    "/";
  try {
    const base = (self.location && self.location.origin) || undefined;
    const scopeUrl = new URL("./", base ? new URL(scopeHref, base).href : scopeHref);
    return scopeUrl.pathname.endsWith("/") ? scopeUrl.pathname : `${scopeUrl.pathname}/`;
  } catch {
    return "/";
  }
}

const STATIC_SHELL_EXACT_PATHS = [
  "",
  "index.html",
  "manifest.webmanifest",
  "icons/icon.svg",
  "icons/icon-maskable.svg",
];

function isAllowlistedStaticAsset(url) {
  const scopePrefix = getScopePathPrefix();
  const path = url.pathname;
  if (!path.startsWith(scopePrefix)) {
    return false;
  }
  const rel = path.slice(scopePrefix.length);
  if (STATIC_SHELL_EXACT_PATHS.includes(rel)) {
    return true;
  }
  return /^assets\/[a-z0-9._-]+\.(js|css|svg|png|woff2)$/i.test(rel);
}

function responsePreventsCaching(networkResponse) {
  if (!networkResponse || !networkResponse.headers || typeof networkResponse.headers.has !== "function") {
    return false;
  }
  if (networkResponse.headers.has("set-cookie")) {
    return true;
  }
  const cacheControl =
    typeof networkResponse.headers.get === "function"
      ? (networkResponse.headers.get("cache-control") || "").toLowerCase()
      : "";
  return cacheControl.includes("no-store") || cacheControl.includes("private");
}

function isSensitiveOrBypassedRequest(request, url) {
  if (!request || request.method !== "GET") {
    return true;
  }
  if (!url || url.origin !== self.location.origin) {
    return true;
  }
  const path = url.pathname.toLowerCase();
  if (
    path.includes("/api/") ||
    path.endsWith("/api") ||
    path.includes("/pair/") ||
    path.endsWith("/pair") ||
    path.includes("/stream") ||
    url.searchParams.has("code") ||
    url.searchParams.has("fp") ||
    url.hash.length > 1
  ) {
    return true;
  }
  if (request.headers && request.headers.has("authorization")) {
    return true;
  }
  return false;
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => undefined),
  );
  if (typeof self.skipWaiting === "function") {
    self.skipWaiting();
  }
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key !== SHELL_CACHE_NAME)
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => {
        if (self.clients && typeof self.clients.claim === "function") {
          return self.clients.claim();
        }
        return undefined;
      }),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  let url;
  try {
    url = new URL(request.url, self.location.href);
  } catch {
    return;
  }

  // Never intercept or cache /api/, /pair, stream ranges, auth headers, or cross-origin requests.
  if (isSensitiveOrBypassedRequest(request, url)) {
    return;
  }

  // Always prefer live network for navigation requests so security updates & auth gates are never stale.
  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request).catch(() => caches.match("./index.html")),
    );
    return;
  }

  // Only cache explicitly allowlisted static shell assets.
  if (!isAllowlistedStaticAsset(url)) {
    return;
  }

  event.respondWith(
    caches.match(request).then((cached) => {
      if (cached) {
        return cached;
      }
      return fetch(request).then((networkResponse) => {
        if (
          networkResponse &&
          networkResponse.ok &&
          networkResponse.type === "basic" &&
          !responsePreventsCaching(networkResponse) &&
          !isSensitiveOrBypassedRequest(request, url) &&
          isAllowlistedStaticAsset(url)
        ) {
          const clone = networkResponse.clone();
          caches
            .open(SHELL_CACHE_NAME)
            .then((cache) => cache.put(request, clone))
            .catch(() => undefined);
        }
        return networkResponse;
      });
    }),
  );
});
