// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, B2: Go module deprecation was not read. github.com/golang/protobuf's go.mod says
 * "Deprecated: Use the "google.golang.org/protobuf" module instead." above its module directive (as
 * gofiber/fiber/v2's does), `go list -m -u` reports it, and dependency_check answered proceed with
 * "neither yanked nor deprecated". It is now read from the newest release's go.mod (the file the
 * retractions are read from) the way the go command reads it, and reported as npm's notice about a
 * whole line is: review, the message quoted.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { parseModuleDeprecation } from "../live/go-releases.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

describe("parseModuleDeprecation reads a go.mod as the go command does", () => {
  it.each([
    ["a comment above the module directive", '// Deprecated: Use the "example.com/new" module instead.\nmodule example.com/old\n\ngo 1.21\n', 'Use the "example.com/new" module instead.'],
    ["a comment after it on the same line", "module example.com/old // Deprecated: use v2\n", "use v2"],
    ["a later paragraph of the comment above (an empty // line separates them)", "// Package old does things.\n//\n// Deprecated: moved to example.com/new.\nmodule example.com/old\n", "moved to example.com/new."],
    ["a message over two lines, to the end of its paragraph", "// Deprecated: the API is frozen\n// and moved to example.com/new.\n//\n// More text.\nmodule example.com/old\n", "the API is frozen and moved to example.com/new."],
    ["CRLF line endings", "// Deprecated: use example.com/new\r\nmodule example.com/old\r\n", "use example.com/new"],
  ])("%s", (_why, goMod, message) => {
    expect(parseModuleDeprecation(goMod)).toBe(message);
  });

  it.each([
    ["no comment", "module example.com/m\n\ngo 1.21\n"],
    ["a comment separated from the directive by a blank line", "// Deprecated: not this one\n\nmodule example.com/m\n"],
    ["Deprecated: not at the start of a paragraph", "// This module is not Deprecated: really\nmodule example.com/m\n"],
    ["an empty message", "// Deprecated:\nmodule example.com/m\n"],
    ["a deprecation on a require line", "module example.com/m\n\nrequire example.com/x v1.0.0 // Deprecated: no\n"],
    ["no module directive", "go 1.21\n"],
  ])("none for %s", (_why, goMod) => {
    expect(parseModuleDeprecation(goMod)).toBeNull();
  });
});

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  const info = { "v1.4.0": daysAgo(900), "v1.5.4": daysAgo(400) };
  net.go["example.com/oldproto"] = {
    info,
    mods: { "v1.4.0": "module example.com/oldproto\n", "v1.5.4": '// Deprecated: Use the "example.com/newproto" module instead.\nmodule example.com/oldproto\n\ngo 1.21\n' },
  };
  net.go["example.com/current"] = { info, mods: { "*": "// Package current.\nmodule example.com/current\n\ngo 1.21\n" } };
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

const check = async (items: unknown[]) =>
  executeDependencyCheck(noDb, { items }, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Array<Record<string, any>> }>;
const signal = (r: Record<string, any>) => r.signals.find((s: { id: string }) => s.id === "yanked_or_deprecated");

describe("B2: dependency_check reports a deprecated Go module", () => {
  it.each(["latest", "v1.5.4", "v1.4.0", "v1"])("{to: %s}: review, the message quoted, never 'neither yanked nor deprecated'", async (to) => {
    const [r] = (await check([{ ecosystem: "Go", package: "example.com/oldproto", to }])).results;
    expect(r.verdict).toBe("review");
    const s = signal(r);
    expect(s).toMatchObject({ effect: "review", value: { module_deprecated: true } });
    expect(s.evidence).toContain("the go.mod of its newest release, v1.5.4");
    expect(s.evidence).not.toContain('example.com/newproto');
    expect(s.quoted_from_registry).toContain('Use the "example.com/newproto" module instead.');
    expect(r.reason).not.toContain("neither yanked nor deprecated");
  });

  it("a module whose go.mod declares no deprecation is unchanged", async () => {
    const [r] = (await check([{ ecosystem: "Go", package: "example.com/current", to: "latest" }])).results;
    expect(r.verdict).toBe("proceed");
    expect(signal(r)).toMatchObject({ effect: "proceed", value: null });
  });

  it("the constraint's picks stay named: the notice is about every release, none is withdrawn", async () => {
    const [r] = (await check([{ ecosystem: "Go", package: "example.com/oldproto", to: "v1" }])).results;
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: "v1.4.0", newest_safe_in_range: "v1.5.4" });
  });
});
