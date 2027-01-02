// SPDX-License-Identifier: Apache-2.0
/**
 * `--doctor` and NO_PROXY (cloud review 2026-12-22, one of two behaviours no sentence covered).
 *
 * With a proxy set, the doctor said every host was asked "through the configured proxy", also a host NO_PROXY names,
 * which the request layer asks directly: "not reachable through the configured proxy" then sent the reader to a proxy
 * that host never saw. Which hosts NO_PROXY names is decided inside the request layer, so with NO_PROXY set the
 * doctor says both ways are possible; without it, the sentence is as it was.
 */
import { describe, expect, it } from "vitest";

import { checkLookupReachability } from "../doctor-network.js";

const ENDPOINTS = [{ name: "x", url: "https://x.invalid/" }];
const answers = async () => new Response("", { status: 200 });
const fails = async () => {
  throw new Error("connect ECONNREFUSED");
};

describe("the doctor's sentence on how a host was reached", () => {
  it.each([
    ["HTTPS_PROXY and NO_PROXY", { HTTPS_PROXY: "http://127.0.0.1:9", NO_PROXY: "x.invalid" }],
    ["lower-case variables", { https_proxy: "http://127.0.0.1:9", no_proxy: ".invalid" }],
  ])("%s: it does not say which way, since NO_PROXY may name the host", async (_name, env) => {
    const [ok] = await checkLookupReachability({ env, endpoints: ENDPOINTS, fetcher: answers });
    expect(ok.detail).toMatch(/^answered HTTP 200 through the configured proxy, or directly if NO_PROXY names this host in \d+ ms$/);
    const [bad] = await checkLookupReachability({ env, endpoints: ENDPOINTS, fetcher: fails });
    expect(bad.status).toBe("fail");
    expect(bad.detail).toMatch(/^not reachable through the configured proxy, or directly if NO_PROXY names this host \(connect ECONNREFUSED\)/);
    expect(bad.detail).toMatch(/check HTTPS_PROXY \/ HTTP_PROXY and NO_PROXY$/);
  });

  it("a proxy and no NO_PROXY: every host goes through the proxy, and the sentence says so", async () => {
    const env = { HTTPS_PROXY: "http://127.0.0.1:9", NO_PROXY: "  " };
    const [ok] = await checkLookupReachability({ env, endpoints: ENDPOINTS, fetcher: answers });
    expect(ok.detail).toMatch(/^answered HTTP 200 through the configured proxy in \d+ ms$/);
    const [bad] = await checkLookupReachability({ env, endpoints: ENDPOINTS, fetcher: fails });
    expect(bad.detail).toMatch(/^not reachable through the configured proxy \(connect ECONNREFUSED\)/);
  });

  it("NO_PROXY with no proxy set names nothing: the sentence has no proxy in it", async () => {
    const [ok] = await checkLookupReachability({ env: { NO_PROXY: "x.invalid" }, endpoints: ENDPOINTS, fetcher: answers });
    expect(ok.detail).toMatch(/^answered HTTP 200 in \d+ ms$/);
    const [bad] = await checkLookupReachability({ env: { NO_PROXY: "x.invalid" }, endpoints: ENDPOINTS, fetcher: fails });
    expect(bad.detail).toBe("not reachable (connect ECONNREFUSED): its lookups will answer NOT CHECKED");
  });
});
