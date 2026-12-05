// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane cargo round 2 (blind set, frp v0.48.0): the plan named each Go module at its
 * own smallest safe version in one `go get`, and Go refused it: "golang.org/x/crypto@v0.59.0 indirectly
 * requires golang.org/x/mod@v0.42.0, not golang.org/x/mod@v0.40.0" (61 rows stayed). Go resolves the
 * named versions together, through every target's module graph: x/crypto v0.59.0 requires x/text
 * v0.44.0, whose go.mod requires x/mod v0.42.0.
 *
 * The go.mod files below are the Go proxy's, read 2026-12-04 for the modules in those graphs
 * (test-fixtures/a1201-go-joint). With x/mod named at v0.42.0 the command ran with exit 0 and `go mod
 * tidy` after it too (frp v0.48.0 in the blind set's container).
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { parseGoRequires } from "../live/go-releases.js";
import { goJointTargets } from "../tools/upgrade-plan-go-joint.js";
import { sequencePlan, type SequencedRow } from "../tools/upgrade-plan-sequence.js";

const GOMODS = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "test-fixtures", "a1201-go-joint", "frp-v0.48.0-gomods.json"), "utf8")) as Record<string, string>;
const reqs = (text: string) => new Map(parseGoRequires(text).requirements.map((q) => [q.name, q.spec.startsWith("v") ? q.spec : `v${q.spec}`]));
const read = async (m: string, v: string) => (GOMODS[`${m}@${v}`] !== undefined ? reqs(GOMODS[`${m}@${v}`]) : null);

const FRP_TARGETS: Array<[string, string]> = [
  ["github.com/Azure/go-ntlmssp", "v0.1.1"],
  ["github.com/quic-go/quic-go", "v0.59.1"],
  ["golang.org/x/crypto", "v0.59.0"],
  ["golang.org/x/mod", "v0.40.0"],
  ["golang.org/x/oauth2", "v0.27.0"],
  ["google.golang.org/protobuf", "v1.33.0"],
];

describe("a1201: Go targets computed together", () => {
  it("frp v0.48.0: x/mod is raised to v0.42.0, which x/crypto v0.59.0's graph requires (through x/text v0.44.0)", async () => {
    const out = await goJointTargets(new Map([[".", new Map(FRP_TARGETS)]]), read);
    expect(out.get(".")).toEqual({ raised: new Map([["golang.org/x/mod", { version: "v0.42.0", by: "golang.org/x/crypto@v0.59.0" }]]), incomplete: false });
  });

  it("a go.mod that cannot be read leaves the directory unchecked, never assumed to resolve", async () => {
    const out = await goJointTargets(new Map([[".", new Map(FRP_TARGETS)]]), async (m, v) => (m === "golang.org/x/text" ? null : read(m, v)));
    expect(out.get(".")?.incomplete).toBe(true);
  });

  it("the plan's go get names x/mod at v0.42.0 and says why", async () => {
    const row = (pkg: string, to: string): SequencedRow => ({
      package: pkg, ecosystem: "Go", currentVersion: "v0.0.1", targetVersion: to, action: "lockfile_refresh", reasons: [],
      commands: [{ dir: ".", run: `go get ${pkg}@${to}` }, { dir: ".", run: "go mod tidy" }],
      refreshCommands: [{ dir: ".", command: `go get ${pkg}@${to}` }, { dir: ".", command: "go mod tidy" }],
    });
    const source = { getRequirements: async (m: string, v: string) => (GOMODS[`${m}@${v}`] !== undefined ? { status: "ok" as const, data: parseGoRequires(GOMODS[`${m}@${v}`]) } : { status: "not_found" as const, detail: "no" }) };
    const out = await sequencePlan(FRP_TARGETS.map(([m, v]) => row(m, v)), { totalRows: 6, heldUnclean: () => false, goSource: source, budgetMs: 20_000 } as Parameters<typeof sequencePlan>[1]);
    expect(out.run_order[0].run).toBe("go get github.com/Azure/go-ntlmssp@v0.1.1 github.com/quic-go/quic-go@v0.59.1 golang.org/x/crypto@v0.59.0 golang.org/x/mod@v0.42.0 golang.org/x/oauth2@v0.27.0 google.golang.org/protobuf@v1.33.0");
    expect(out.run_order_note).toMatch(/golang\.org\/x\/mod is named at v0\.42\.0 in the project root's go get, above its target v0\.40\.0: golang\.org\/x\/crypto@v0\.59\.0's module graph requires v0\.42\.0/);
  });
});
