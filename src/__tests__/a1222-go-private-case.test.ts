// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F4: a GOPRIVATE class whose meaning depends on case.
 *
 * goPrivateMatch lowercased the pattern and the module path before matching. That is wider than Go
 * for letters, and narrower for two kinds of class: a range that runs from a capital to a lowercase
 * letter (`[A-z]` holds `_`, `[a-z]` does not), and a negated class (`[^a-z]` takes `P`, not `p`).
 * Go's own module.MatchPrefixPatterns calls each module below private; this server called it
 * public and sent its name to OSV.dev and proxy.golang.org. Expected answers are Go 1.27's.
 */
import { describe, expect, it } from "vitest";
import { goPrivateMatch } from "../live/private-packages.js";

describe("a GOPRIVATE class whose meaning depends on case", () => {
  it.each([
    ["git.zq.example/[^a-z]*", "git.zq.example/Payments/api"],
    ["git.zq.example/team[A-z]core", "git.zq.example/team_core"],
    ["git.zq.example/[A-z]*", "git.zq.example/_infra/billing"],
    ["github.com/zq-corp/[^t]*", "github.com/zq-corp/Tools"],
    ["zq.example/[Z-a]lib", "zq.example/_lib/v2"],
    ["zq.example/[^a]1", "zq.example/A1"],
    ["public.example/x,git.zq.example/[^a-z]*", "git.zq.example/Payments"],
  ])("%s names %s private, as Go does", (patterns, modulePath) => {
    expect(goPrivateMatch(patterns, modulePath)).not.toBeNull();
  });

  it.each([
    ["github.com/zqxcorp", "github.com/Zqxcorp/Other"],
    ["github.com/ZqxCorp/*", "github.com/zqxcorp/other"],
    ["git.zq.example/[A-Z]*", "git.zq.example/payments"],
    ["git.zq.example/[a-z]*", "git.zq.example/Payments"],
  ])("%s still names %s private: a difference of case alone never made a module public", (patterns, modulePath) => {
    expect(goPrivateMatch(patterns, modulePath)).not.toBeNull();
  });

  it.each([
    ["git.zq.example/[^a-z]*", "git.other.example/Payments"],
    ["git.zq.example/team[A-z]core", "git.zq.example/team-core"],
    ["git.zq.example/[^a-z]*", "git.zq.example"],
    ["zq.example/[z-a]lib", "zq.example/_lib"],
  ])("%s does not name %s private", (patterns, modulePath) => {
    expect(goPrivateMatch(patterns, modulePath)).toBeNull();
  });
});
