// SPDX-License-Identifier: Apache-2.0
// Hardened zero-dependency reference HTTP/HTTPS server for FindMeStill.

import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { readFile, realpath } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

const staticFiles = new Set([
  "/index.html", "/style.css", "/app.mjs", "/discovery.mjs", "/contact-book.mjs",
  "/publish-page.mjs", "/publisher-ui.mjs", "/release.json",
  "/spec/discovery-v0.1.md", "/spec/contact-book-v1.md", "/spec/searchable-page.md",
  "/fixtures/discovery-v0.1.json", "/fixtures/contact-book-v1.json",
  "/fixtures/discovery-predecessor-v0.1.json", "/source.tar.gz", "/LICENSE",
  "/robots.txt", "/sitemap.xml", "/interop.json", "/sw.js", "/manifest.webmanifest",
  "/icons/findmestill-192.png", "/icons/findmestill-512.png",
]);

const cardRoute = /^\/(?:cards|contact)\/(?!\.)[A-Za-z0-9_~-](?:[A-Za-z0-9_~.-]*[A-Za-z0-9_~-])?\.json$/;

const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".png": "image/png",
  ".webmanifest": "application/manifest+json",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
  ".gz": "application/gzip",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml",
};

const appCsp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; worker-src 'self'; manifest-src 'self'; connect-src 'self' https:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const contactPageCsp = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const assetCsp = "default-src 'none'; frame-ancestors 'none'";
const healthBody = Buffer.from('{"ok":true}\n');

function isWithinRoot(candidate, root) {
  return candidate === root || candidate.startsWith(root.endsWith(sep) ? root : root + sep);
}

export function createSite(root, tls) {
  const resolvedRoot = resolve(root);
  const realRootPromise = realpath(resolvedRoot).catch(() => resolvedRoot);

  const handle = async (request, response) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("X-Frame-Options", "DENY");
    response.setHeader("Referrer-Policy", "no-referrer");
    response.setHeader("Permissions-Policy", "geolocation=(), microphone=(), payment=(), usb=()");
    response.setHeader("Cache-Control", "no-store");

    if (request.method !== "HEAD" && request.method !== "GET") {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      response.writeHead(405, { Allow: "GET, HEAD" }).end();
      return;
    }

    const rawUrl = request.url ?? "";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(rawUrl)) {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      response.writeHead(400).end();
      return;
    }

    if (rawUrl === "/healthz") {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      response.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": healthBody.length,
      }).end(request.method === "HEAD" ? "" : healthBody);
      return;
    }

    const isContactPage = rawUrl === "/fms";
    const pathname = isContactPage ? "/fms/index.html" : rawUrl === "/" ? "/index.html" : rawUrl;
    const isCard = pathname === "/fms/card.json" || (cardRoute.test(pathname) && !pathname.includes(".."));

    if (!isContactPage && !isCard && !staticFiles.has(pathname)) {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      response.writeHead(404).end();
      return;
    }

    const target = resolve(resolvedRoot, "." + pathname);
    if (!isWithinRoot(target, resolvedRoot)) {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      response.writeHead(404).end();
      return;
    }

    try {
      const [realRoot, realTarget] = await Promise.all([realRootPromise, realpath(target)]);
      if (!isWithinRoot(realTarget, realRoot)) {
        response.setHeader("Content-Security-Policy", assetCsp);
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        response.writeHead(404).end();
        return;
      }
      const body = await readFile(realTarget);
      if (isContactPage) {
        response.setHeader("Content-Security-Policy", contactPageCsp);
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      } else if (isCard) {
        response.setHeader("Content-Security-Policy", assetCsp);
        response.setHeader("Access-Control-Allow-Origin", "*");
        response.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
      } else {
        response.setHeader("Content-Security-Policy", appCsp);
        if (pathname === "/index.html") {
          response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        }
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      }
      response.writeHead(200, {
        "Content-Type": contentTypes[extname(pathname)] ?? contentTypes[".txt"],
        "Content-Length": body.length,
      }).end(request.method === "HEAD" ? "" : body);
    } catch (error) {
      response.setHeader("Content-Security-Policy", assetCsp);
      response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
      const notFound = error.code === "ENOENT" || error.code === "EISDIR" || error.code === "ENOTDIR" || error.code === "ELOOP";
      response.writeHead(notFound ? 404 : 500).end();
    }
  };

  const server = tls ? createHttpsServer(tls, handle) : createHttpServer(handle);
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8080);
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) throw new Error("Invalid port");
  const host = process.env.HOST ?? "127.0.0.1";
  const server = createSite(process.argv[2] ?? "dist");
  server.listen(port, host);
  const shutdown = () => {
    server.close(() => process.exit(0));
    server.closeIdleConnections?.();
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
