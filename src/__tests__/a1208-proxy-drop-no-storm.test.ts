// SPDX-License-Identifier: Apache-2.0
/**
 * A proxy that accepts the CONNECT and then drops the connection (audit 2026-12-08, finding 8).
 *
 * With undici 7.30.2 one lookup through such a proxy reconnected without pause: 38,637 connections
 * during a 14 s scan of a one-dependency project and 29,889 more in the 10 s after the call
 * returned, about one CPU core, for as long as the server ran. The answer stayed honest (NOT
 * CHECKED); the machine and the proxy paid for it. undici 7.30.5 fails the request once
 * (UND_ERR_PRX_CONN). This test holds the dependency to that: it runs the real dispatcher the
 * server uses against a local proxy that reads the CONNECT and closes the socket.
 */

import net from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { fetch as undiciFetch } from "undici";

import { proxyDispatcher } from "../live/http-utils.js";

const PROXY_KEYS = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"];
let server: net.Server | undefined;
let saved: Record<string, string | undefined> = {};
beforeEach(() => {
  saved = Object.fromEntries(PROXY_KEYS.map((k) => [k, process.env[k]]));
  for (const k of PROXY_KEYS) delete process.env[k];
});
afterEach(async () => {
  for (const k of PROXY_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
  server = undefined;
});

describe("a proxy that drops the connection after CONNECT", () => {
  it("fails the request without a reconnect storm, during the request and after it", async () => {
    let connections = 0;
    server = net.createServer((socket) => {
      connections++;
      socket.on("error", () => undefined);
      socket.once("data", () => socket.destroy());
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const proxy = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
    // The agent reads the process environment itself, so the variables are set there for the test.
    process.env.HTTPS_PROXY = proxy;
    process.env.HTTP_PROXY = proxy;
    const dispatcher = proxyDispatcher();
    expect(dispatcher).not.toBeNull();

    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 1500);
    const started = Date.now();
    // The host is never reached: the only connection made is to the local proxy.
    const outcome = await undiciFetch("https://api.osv.dev/v1/query", { method: "POST", body: "{}", dispatcher: dispatcher!, signal: abort.signal }).then(
      () => "answered",
      (e: Error) => e.name,
    );
    clearTimeout(timer);
    const during = connections;
    await new Promise((resolve) => setTimeout(resolve, 500));
    await dispatcher!.destroy().catch(() => undefined);

    expect(outcome).not.toBe("answered");
    // 7.30.2: several thousand in 1.5 s, and more every second after. A handful allows a retry policy.
    expect(during).toBeLessThanOrEqual(5);
    expect(connections - during).toBeLessThanOrEqual(2);
    // It fails as a connection error, well before the abort.
    expect(outcome).toBe("TypeError");
    expect(Date.now() - started).toBeLessThan(1400 + 500);
  });
});
