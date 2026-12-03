// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane cargo round 2 (blind set). Two Python re-locks failed as planned:
 *
 * - aider v0.40.0: `pip-compile requirements.in --output-file requirements.txt` with 18
 *   `--upgrade-package "x==v"` pins failed ("conflicting dependencies"). pip-compile keeps every pin
 *   it is not told to upgrade, and litellm 1.100.4 requires openai>=2.20.0 and tiktoken>=0.8.0 (the
 *   file holds 1.35.3 and 0.7.0). Freed, pip reported the next one: streamlit 1.36.0 requires
 *   pillow<11, and the plan pins pillow 13.0.0; streamlit 1.68.0 admits it but requires
 *   protobuf>=5.26.1, which google-generativeai 0.7.0 (google-ai-generativelanguage==0.6.5,
 *   protobuf<5) holds, as does google-generativeai 0.8.6. So pillow 13.0.0 cannot be in this re-lock.
 *   The computed command (pillow left out, 12 packages freed no lower than their locked versions)
 *   ran with exit 0 in the blind set's container, lowered none of the 110 pins, and installed.
 * - mcp-servers 2025.1.14 src/git: uv.lock's `mcp` table says 1.1.0 and lists mcp-1.0.0 files; uv
 *   refuses the file, so its `uv lock` step cannot run.
 *
 * The PyPI documents (requires_dist, newest final release) are PyPI's, read 2026-12-04; the
 * requirements file and the uv.lock files are the projects' own, at those tags (test-fixtures/a1201-py-joint).
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { compiledRequiredBy, compiledRequirements } from "../live/lockfile-parsers-pygo.js";
import { parseRequiresDist } from "../live/pypi-releases.js";
import { pythonJointPins, uvLockContradiction, type PyReaders } from "../tools/upgrade-plan-py-joint.js";
import { parseCommand, sequencePlan, stepCrossings, type SequencedRow } from "../tools/upgrade-plan-sequence.js";

const DIR = path.join(__dirname, "..", "..", "test-fixtures", "a1201-py-joint");
const PYPI = JSON.parse(fs.readFileSync(path.join(DIR, "aider-v0.40.0-pypi.json"), "utf8")) as Record<string, string[] | string | null>;
const REQS = fs.readFileSync(path.join(DIR, "aider-v0.40.0-requirements.txt"), "utf8");

const readers: PyReaders = {
  requires: async (n, v) => (`requires ${n} ${v}` in PYPI ? parseRequiresDist(PYPI[`requires ${n} ${v}`]).requirements : null),
  newest: async (n) => (typeof PYPI[`newest ${n}`] === "string" ? (PYPI[`newest ${n}`] as string) : null),
};
const locked = new Map([...REQS.matchAll(/^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)/gm)].map((m) => [m[1].toLowerCase().replace(/[-_.]+/g, "-"), m[2]]));
const compiled = compiledRequirements(REQS)!;
const parents = (n: string) => compiledRequiredBy(compiled, n);

const AIDER_PINS: Record<string, string> = {
  gitpython: "3.2.1", litellm: "1.100.4", pillow: "13.0.0", anyio: "4.14.2", certifi: "2026.10.18", fsspec: "2026.6.0", httpcore: "1.0.9", h11: "0.16.0", httplib2: "0.32.0",
  jinja2: "3.1.6", pyarrow: "23.0.1", pyasn1: "0.6.5", soupsieve: "4.0", tornado: "6.6.1", urllib3: "2.8.0", filelock: "4.2.1", idna: "3.15", pygments: "2.20.0",
};

describe("a1201: a re-compile's pins checked together", () => {
  it("aider v0.40.0: litellm's newer requirements are freed, never below the locked versions, and pillow 13.0.0 is held with the chain that holds it", async () => {
    const out = await pythonJointPins({ pins: new Map(Object.entries(AIDER_PINS)), locked, parents }, readers);
    expect(out.incomplete).toBe(false);
    expect([...out.held.keys()]).toEqual(["pillow"]);
    expect(out.held.get("pillow")).toMatch(/^pillow 13\.0\.0 needs .* moved .*google-generativeai 0\.7\.0 requires google-ai-generativelanguage==0\.6\.5.*newest release 0\.8\.6 does not admit it either/);
    expect([...out.free.keys()].sort()).toEqual(["aiohttp", "aiosignal", "httpx", "importlib-metadata", "openai", "pydantic", "pydantic-core", "tiktoken", "tokenizers", "typing-extensions", "yarl", "zipp"]);
    for (const [n, f] of out.free) expect(f.at).toBe(locked.get(n));
    expect(out.free.get("openai")?.why).toBe("litellm 1.100.4 requires openai<3.0.0,>=2.20.0, and the lock holds 1.35.3");
  });

  it("a kept package that holds a pin is freed when its newest release admits the pin", async () => {
    const out = await pythonJointPins({ pins: new Map([["pillow", "13.0.0"]]), locked, parents: (n) => (n === "pillow" ? ["streamlit"] : []) }, readers);
    expect(out.held.size).toBe(0);
    expect(out.free.get("streamlit")).toEqual({ at: "1.36.0", why: "streamlit 1.36.0 requires pillow<11,>=7.1.0, which excludes pillow 13.0.0; streamlit 1.68.0 admits it" });
    expect(out.free.get("protobuf")?.at).toBe("4.25.3");
  });

  it("a requirement that could not be read is said, never assumed to resolve", async () => {
    const out = await pythonJointPins({ pins: new Map([["litellm", "1.100.4"]]), locked, parents }, { ...readers, requires: async () => null });
    expect(out.incomplete).toBe(true);
    expect(out.unread).toEqual(["what litellm 1.100.4 requires"]);
  });

  it("the plan's re-compile frees what litellm needs, leaves pillow out, and the pillow row says why", async () => {
    const head = "pip-compile requirements.in --output-file aider-v0.40.0-requirements.txt";
    const row = (pkg: string, to: string): SequencedRow => ({ package: pkg, ecosystem: "PyPI", currentVersion: locked.get(pkg) ?? "0", targetVersion: to, action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run: `${head} --upgrade-package "${pkg}==${to}"` }] });
    const rows = [row("litellm", "1.100.4"), row("pillow", "13.0.0")];
    const source = {
      getRequirements: async (n: string, v: string) => (`requires ${n} ${v}` in PYPI ? { status: "ok" as const, data: parseRequiresDist(PYPI[`requires ${n} ${v}`]) } : { status: "not_found" as const, detail: "no" }),
      getReleases: async (n: string) => {
        const v = PYPI[`newest ${n}`];
        return typeof v === "string" ? { status: "ok" as const, data: { ecosystem: "PyPI" as const, name: n, createdAt: null, releases: { [v]: { version: v, publishedAt: null, trust: "unknown", trustEvidence: "", installScripts: null, deprecated: null, withdrawn: null } } } } : { status: "not_found" as const, detail: "no" };
      },
    };
    const out = await sequencePlan(rows, { totalRows: 2, heldUnclean: () => false, pypiSource: source, root: DIR, budgetMs: 20_000 } as unknown as Parameters<typeof sequencePlan>[1]);
    expect(out.run_order).toHaveLength(1);
    const run = out.run_order[0].run;
    expect(run.startsWith(`${head} --upgrade-package "litellm==1.100.4" `)).toBe(true);
    expect(run).toContain('--upgrade-package "openai>=1.35.3"');
    expect(run).toContain('--upgrade-package "tiktoken>=0.7.0"');
    expect(run).not.toContain("pillow");
    expect(out.run_order[0].fixes).toEqual(["PyPI:litellm"]);
    // The step is still read as a re-compile with the frees in it: litellm 1.40.21 -> 1.100.4 is not a major, so nothing is marked.
    expect(parseCommand(run)).toMatchObject({ kind: "compile", head });
    expect(rows[1].reasons.join(" ")).toMatch(/not in the project root's re-lock and not counted as fixed: pillow 13\.0\.0 needs/);
    expect(out.run_order_note).toMatch(/openai is freed in the project root's re-compile, no lower than its locked 1\.35\.3: litellm 1\.100\.4 requires openai<3\.0\.0,>=2\.20\.0/);
  });
});

describe("a1201: a re-compile with frees still says the major it crosses", () => {
  it("aider dev-requirements: pytest 8.2.1 -> 9.0.3 is marked although the step frees other packages (the blind-set gate found it unmarked)", () => {
    const head = "pip-compile dev-requirements.in --output-file dev-requirements.txt";
    const pytest: SequencedRow = { package: "pytest", ecosystem: "PyPI", currentVersion: "8.2.1", targetVersion: "9.0.3", action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run: `${head} --upgrade-package "pytest==9.0.3"` }] };
    const run = `${head} --upgrade-package "pytest==9.0.3" --upgrade-package "packaging>=24.0"`;
    expect(stepCrossings({ dir: ".", run, fixes: ["PyPI:pytest"] }, [pytest])).toEqual([{ package: "pytest", from: "8.2.1", to: "9.0.3" }]);
  });
});

describe("a1201: a uv.lock that contradicts itself", () => {
  it("mcp-servers src/git: the mcp table says 1.1.0 and lists mcp 1.0.0's files", () => {
    expect(uvLockContradiction(fs.readFileSync(path.join(DIR, "mcp-servers-git", "uv.lock"), "utf8"))).toBe("mcp 1.1.0 lists the file mcp-1.0.0.tar.gz, of mcp 1.0.0");
  });

  it("a consistent uv.lock from the same repository is not flagged", () => {
    expect(uvLockContradiction(fs.readFileSync(path.join(DIR, "mcp-servers-sqlite", "uv.lock"), "utf8"))).toBeNull();
  });

  it("its uv lock step is left out, and the row says the lockfile must be regenerated first", async () => {
    const row: SequencedRow = { package: "mcp", ecosystem: "PyPI", currentVersion: "1.1.0", targetVersion: "1.30.0", action: "upgrade_direct", reasons: [], commands: [{ dir: "mcp-servers-git", run: "uv lock --upgrade-package mcp==1.30.0" }] };
    const out = await sequencePlan([row], { totalRows: 1, heldUnclean: () => false, root: DIR, budgetMs: 5_000 } as unknown as Parameters<typeof sequencePlan>[1]);
    expect(out.run_order).toEqual([]);
    expect(row.reasons.join(" ")).toMatch(/uv\.lock contradicts itself \(mcp 1\.1\.0 lists the file mcp-1\.0\.0\.tar\.gz, of mcp 1\.0\.0\): uv refuses to read it/);
    expect(out.run_order_note).toMatch(/cannot be re-locked as planned/);
  });
});
