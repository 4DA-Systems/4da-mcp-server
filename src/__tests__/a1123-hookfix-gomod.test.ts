// SPDX-License-Identifier: Apache-2.0
/**
 * go.mod: `exclude` and `retract`, one-line and block form, never count as versions being
 * introduced. The block form was read as a requirement, so excluding a version dependency_check had
 * answered avoid for was denied with "Write a version it answers proceed for". Round 37 (item 2):
 * `retract` stays inert, while an `exclude` line an edit adds, changes or removes is held as not read
 * (go then picks another, unjudged release).
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const GOMOD = "module example.com/demo\n\ngo 1.22\n\nrequire (\n\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/text v0.19.0 // indirect\n)\n";

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

describe("retract introduces no version; exclude is held (round 37)", () => {
  it.each([
    ["retract, one line", "retract v1.0.1\n"],
    ["retract, a range", "retract [v1.0.0, v1.0.5] // broken release\n"],
    ["retract block", "retract (\n\tv1.0.1\n\t[v1.1.0, v1.1.3]\n)\n"],
  ])("%s, with an empty ledger", (_label, directive) => {
    const file = s.file("go.mod", GOMOD);
    const run = s.edit(file, "go 1.22\n", `go 1.22\n\n${directive}`);
    expect(run.decision, run.text).toBe("allow");
  });

  // Round 37 (item 2) changed these: an `exclude` line makes the go command pick another, unjudged
  // release of the module (since Go 1.16), so an edit that adds one is held as not read; they were
  // "goes ahead".
  it.each([
    ["exclude, one line", "exclude golang.org/x/net v0.17.0\n"],
    ["exclude block", "exclude (\n\tgolang.org/x/net v0.17.0\n\tgolang.org/x/net v0.18.0\n)\n"],
    ["exclude block with a comment", "exclude ( // known bad\n\tgolang.org/x/net v0.17.0 // GO-2024-3333\n)\n"],
  ])("%s, with an empty ledger: held (round 37)", (_label, directive) => {
    const file = s.file("go.mod", GOMOD);
    const run = s.edit(file, "go 1.22\n", `go 1.22\n\n${directive}`);
    expect(run.decision, run.text).toBe("deny");
    expect(run.text).toContain("`exclude` directive");
  });

  it("excluding a version dependency_check answered avoid for is held too: the release go picks instead is unjudged (round 37)", () => {
    s.ledger([{ ecosystem: "Go", package: "golang.org/x/net", version: "v0.17.0", verdict: "avoid", reason: "advisories" }]);
    const file = s.file("go.mod", GOMOD);
    expect(s.edit(file, "go 1.22\n", "go 1.22\n\nexclude (\n\tgolang.org/x/net v0.17.0\n)\n").decision).toBe("deny");
    expect(s.edit(file, "go 1.22\n", "go 1.22\n\nexclude golang.org/x/net v0.17.0\n").decision).toBe("deny");
  });

  it("a line added inside an exclude block on disk is not a requirement, and is held as an exclude (round 37)", () => {
    const file = s.file("go.mod", GOMOD + "\nexclude (\n\tgolang.org/x/net v0.17.0\n)\n");
    const run = s.edit(file, "\tgolang.org/x/net v0.17.0\n", "\tgolang.org/x/net v0.17.0\n\tgolang.org/x/net v0.18.0\n");
    expect(run.decision).toBe("deny");
    expect(run.items).toBeNull();
  });

  it("after the edit (FOURDA_GUARD=advise), a snippet inside an exclude block says nothing", () => {
    const after = GOMOD + "\nexclude (\n\tgolang.org/x/net v0.17.0\n\tgolang.org/x/net v0.18.0\n)\n";
    const file = s.file("go.mod", after);
    expect(s.post(file, "\tgolang.org/x/net v0.17.0\n", "\tgolang.org/x/net v0.17.0\n\tgolang.org/x/net v0.18.0\n").decision).toBe("allow");
  });
});

describe("requirements are still held", () => {
  it("a require after an exclude block", () => {
    // Round 37 (item 2): the exclude block stands on disk (an edit adding one is held); the require
    // the edit adds after it is read and judged.
    const file = s.file("go.mod", GOMOD + "\nexclude (\n\tgolang.org/x/net v0.17.0\n)\n");
    const run = s.edit(file, "\tgolang.org/x/net v0.17.0\n)\n", "\tgolang.org/x/net v0.17.0\n)\n\nrequire github.com/pkg/errors v0.9.1\n");
    expect(run.items).toEqual([{ ecosystem: "Go", package: "github.com/pkg/errors", to: "v0.9.1" }]);
  });

  it("a require block line and a bump", () => {
    const file = s.file("go.mod", GOMOD);
    expect(s.edit(file, "\tgithub.com/google/uuid v1.6.0\n", "\tgithub.com/google/uuid v1.6.0\n\tgithub.com/pkg/errors v0.9.1\n").items).toEqual([{ ecosystem: "Go", package: "github.com/pkg/errors", to: "v0.9.1" }]);
    expect(s.edit(file, "golang.org/x/text v0.19.0", "golang.org/x/text v0.20.0").items).toEqual([{ ecosystem: "Go", package: "golang.org/x/text", to: "v0.20.0", from: "v0.19.0" }]);
  });
});
