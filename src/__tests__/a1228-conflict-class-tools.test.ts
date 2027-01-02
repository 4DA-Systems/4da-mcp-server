// SPDX-License-Identifier: Apache-2.0
/**
 * The table of a1228-conflict-class.test.ts through the tools themselves: with each file in a conflict, the private side
 * first and last, no request of a scan, of dependency_check or of what_should_i_know names the private package. The network
 * is a stub that records every address.
 */
import * as fs from "node:fs";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { resetPrivateGuard } from "../live/private-guard.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { INPUTS, merged } from "./helpers/a1228-conflict-inputs.js";

describe("through the tools, no request names the private package", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
  });
  afterEach(() => {
    h.dispose();
    resetPrivateGuard();
  });
  it.each(INPUTS.map((row) => [row.id, row] as const))("%s", async (_id, row) => {
    const name = row.name ?? "zq-lib";
    for (const [ours, theirs] of [[row.priv, row.pub[0]], [row.pub[0], row.priv]]) {
      fs.rmSync(h.dir, { recursive: true, force: true });
      for (const [f, body] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...row.beside, [row.file]: merged(row.text(row.pub[1]), row.text(ours), row.text(theirs)) })) h.write(f, body);
      resetPrivateGuard();
      const live = await h.live();
      h.requests.length = 0;
      await executeVulnerabilityScan(null, { project_path: h.dir }, live);
      await executeDependencyCheck(null, { items: [{ ecosystem: row.eco, package: name, to: "1.0.0" }] }, live);
      await executeWhatShouldIKnow(null as never, { task: `add ${name} to the project`, packages: [name] } as never, live);
      const asked = name.replace(/^@/, "");
      expect(h.requests.filter((url) => decodeURIComponent(url).includes(asked)), ours).toEqual([]);
    }
  });
});
