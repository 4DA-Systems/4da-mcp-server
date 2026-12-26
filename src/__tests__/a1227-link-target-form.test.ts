// SPDX-License-Identifier: Apache-2.0
/**
 * The form a link's target is resolved in (review B of 2026-12-22, O1), tested on every system.
 *
 * On Windows readlink gives a link to `\\?\Volume{GUID}\x` back as `\??\Volume{GUID}\x`. Resolved as written, that is
 * a folder named `??` on the current drive, so what lay past the link was judged there, and a link to a share on that
 * volume was followed. The rule was one expression inside the link walk, keyed on the host's platform: its only test
 * needs a real Windows volume link, and its mutant (NC04) survived on Linux, where the mutation job runs
 * (run 51988433793, 2026-12-27). It is a function of the platform now.
 */
import { describe, expect, it } from "vitest";

import { linkTargetForm } from "../path-links.js";

const VOLUME = "Volume{4fddf2b0-170e-01da-58b1-e427870bed00}";

describe("linkTargetForm", () => {
  it.each([
    [`\\??\\${VOLUME}\\x`, `\\\\?\\${VOLUME}\\x`],
    [`/??/${VOLUME}/x`, `\\\\?/${VOLUME}/x`],
    ["\\??\\C:\\work\\x", "\\\\?\\C:\\work\\x"],
    ["\\??\\UNC\\192.0.2.77\\share\\x", "\\\\?\\UNC\\192.0.2.77\\share\\x"],
  ])("on Windows %s is the \\\\?\\ form it names", (target, want) => {
    expect(linkTargetForm(target, "win32")).toBe(want);
  });

  it.each([["C:\\work\\x"], ["..\\x"], ["\\\\?\\C:\\work\\x"], ["\\??x\\y"], ["x\\??\\y"], ["\\???\\y"]])("on Windows %s is left as it is", (target) => {
    expect(linkTargetForm(target, "win32")).toBe(target);
  });

  it.each([["linux"], ["darwin"]] as Array<[NodeJS.Platform]>)("on %s the text is the target: `\\??\\x` is an ordinary name there", (platform) => {
    expect(linkTargetForm(`\\??\\${VOLUME}\\x`, platform)).toBe(`\\??\\${VOLUME}\\x`);
    expect(linkTargetForm("/??/x", platform)).toBe("/??/x");
  });

  it("with no platform given it is the host's", () => {
    const target = `\\??\\${VOLUME}\\x`;
    expect(linkTargetForm(target)).toBe(linkTargetForm(target, process.platform));
  });
});
