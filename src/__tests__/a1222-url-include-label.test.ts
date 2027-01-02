// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, F4: a URL a requirements file includes is named as the URL it is, not as an unsafe directory.
 *
 * `-c https://raw.githubusercontent.com/apache/airflow/constraints-2.9.2/constraints-3.12.txt` (Airflow's documented
 * install) is refused (this server never fetches a requirements file), and vulnerability_scan listed it under
 * coverage.refused_includes as "[unsafe directory name, escaped: https\u003A//raw.githubusercontent.com/...]": the
 * URL's folder went into the set of directories an answer names only escaped. A URL with anything a shell reads as
 * code in it stays escaped.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { isPlainUrlFile, liveUnsafeDirs } from "../live/shell-safe.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";

describe("isPlainUrlFile", () => {
  it.each([
    "https://raw.githubusercontent.com/apache/airflow/constraints-2.9.2/constraints-3.12.txt",
    "https://example.com/c.txt",
    "http://mirror.example:8080/reqs/base.txt",
  ])("%s is a plain URL", (u) => expect(isPlainUrlFile(u)).toBe(true));
  it.each([
    "https://x.example/$(id)/c.txt",
    "https://x.example/a;b/c.txt",
    "https://x.example/`id`/c.txt",
    "https://us$er@x.example/c.txt",
    "C:/projects/app/constraints.txt",
    "/home/u/app/constraints.txt",
    "constraints.txt",
  ])("%s is not", (u) => expect(isPlainUrlFile(u)).toBe(false));
});

describe("the live layer's directories to escape (dependency_health, upgrade_planner, upgrade_impact)", () => {
  it("a plain URL include's folder is not one; a URL with shell code in it, and a real unsafe folder, are", () => {
    const root = "C:/proj";
    const dirs = liveUnsafeDirs({
      getProjectRoot: () => root,
      getLockfileProblems: () => [
        { file: "https://raw.githubusercontent.com/apache/airflow/constraints-2.9.2/constraints-3.12.txt", error: "x" },
        { file: "https://x.example/$(id)/c.txt", error: "x" },
        { file: "C:/proj/a$(x)/requirements.txt", error: "x" },
      ],
    } as never);
    expect([...dirs].some((d) => d.includes("raw.githubusercontent.com"))).toBe(false);
    expect([...dirs].some((d) => d.includes("$(id)"))).toBe(true);
    expect([...dirs]).toContain("a$(x)");
  });
});

describe("vulnerability_scan names a URL include as its URL", () => {
  let root: string;
  let priorOffline: string | undefined;
  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-urlinc-")));
    priorOffline = process.env.FOURDA_OFFLINE;
    delete process.env.FOURDA_OFFLINE;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      if (String(input).endsWith("/v1/querybatch")) {
        const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return new Response(JSON.stringify({ results: queries.map(() => ({})) }), { status: 200 });
      }
      throw new TypeError(`fetch failed (${String(input)})`);
    });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
    else process.env.FOURDA_OFFLINE = priorOffline;
    fs.rmSync(root, { recursive: true, force: true });
  });

  it("refused_includes and the note show the URL, never an escaped directory", async () => {
    const url = "https://raw.githubusercontent.com/apache/airflow/constraints-2.9.2/constraints-3.12.txt";
    fs.writeFileSync(path.join(root, "requirements.txt"), `-c ${url}\nrequests==2.19.0\n`);
    const result = (await executeVulnerabilityScan(null, { project_path: root }, new LiveIntelligence(new Database(":memory:")))) as Record<string, any>;
    expect(result.coverage.refused_includes).toEqual([{ path: url, reason: expect.stringMatching(/is a URL, and this server never fetches a requirements file/) }]);
    expect(JSON.stringify(result)).not.toContain("unsafe directory name");
  });
});
