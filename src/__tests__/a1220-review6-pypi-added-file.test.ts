// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-5: a PyPI release is not immutable. Before the fix: 1.0.0 answered proceed
 * ("published 400 days ago") with its newest file half a day old.
 *
 * A PyPI release is not immutable. A publish token can upload a NEW file
 * (a wheel for a platform or Python tag the release did not have, which pip prefers over the sdist)
 * to a release published long ago. live/pypi-releases.ts dates a release by its EARLIEST file
 * (`times[0]`), so the release, and the new file in it, reads as 400 days old: the 3-day hold never
 * sees the file a compromised token just added, and the answer is proceed. The hold exists for
 * exactly that file.
 *
 * Correct behaviour asserted: a release whose newest file is under 3 days old is held (or at least not
 * proceed), and is not named as a settled stand-in for a young release either.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, onlineForTests, stubNet } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];

describe("R6-5 PyPI: a file added today to a release published 400 days ago", () => {
  it("is not proceed", async () => {
    const net = emptyNet();
    net.pypi.oldpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }, { upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [] },
    };
    stubNet(net);
    const r = await check({ ecosystem: "PyPI", package: "oldpy", to: "1.0.0" });
    const age = (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age")!;
    expect(age.effect, age.evidence).not.toBe("proceed");
    expect(r.verdict, r.reason).not.toBe("proceed");
  });
});
