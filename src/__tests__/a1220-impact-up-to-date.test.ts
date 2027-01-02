// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20, F-UI-1: "nothing to upgrade" must not read as "nothing wrong".
 *
 * upgrade_impact on an install already at the newest stable release answered "request 2.88.2 is
 * already at or past the newest stable release (2.88.2); nothing to upgrade." and made no advisory
 * lookup, while request 2.88.2 is deprecated and has advisories no release fixes, and ip 2.0.1 too
 * (f34-ui-uptodate.mjs). The answer now says it is about newer releases only, that it says nothing
 * of advisories on the installed release or a deprecation of it, and which tools answer that; it
 * still looks nothing more up.
 */
import { describe, expect, it } from "vitest";
import { analyzeUpgradeImpact } from "../tools/upgrade-impact.js";
import { createUpgradeNet } from "../live/upgrade-sources.js";
import type { FetchFn } from "../live/package-archive.js";

describe("F-UI-1: upgrade_impact on the newest stable release", () => {
  it("says it is about newer releases only and names the tools that answer for the installed one, with no further request", async () => {
    const calls: string[] = [];
    const fetch: FetchFn = async (url) => {
      calls.push(url);
      if (url === "https://registry.npmjs.org/request") {
        return Response.json({
          name: "request",
          "dist-tags": { latest: "2.88.2" },
          time: { "2.88.0": "2018-08-10T00:00:00.000Z", "2.88.2": "2020-02-11T00:00:00.000Z" },
          versions: Object.fromEntries(["2.88.0", "2.88.2"].map((v) => [v, { deprecated: "request has been deprecated", dist: { tarball: `https://registry.npmjs.org/request/-/request-${v}.tgz` } }])),
        });
      }
      return new Response("not found", { status: 404 });
    };
    const r = (await analyzeUpgradeImpact(
      { package: "request", ecosystem: "npm", from_version: "2.88.2" },
      { net: createUpgradeNet(null, fetch), projectRoot: null, installed: [], offline: false, held: null },
    )) as Record<string, any>;
    expect(r.up_to_date).toBe(true);
    expect(r.summary).toBe(
      "request 2.88.2 is already at or past the newest stable release (2.88.2); nothing to upgrade. This is about newer releases only: it says nothing about advisories on 2.88.2, or a deprecation of it, which were not looked up here; vulnerability_scan, or dependency_check on request 2.88.2, answers that.",
    );
    // Wording only: the registry's version list, as before, and no advisory lookup.
    expect(calls).toEqual(["https://registry.npmjs.org/request"]);
  });
});
