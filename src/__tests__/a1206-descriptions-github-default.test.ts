// SPDX-License-Identifier: Apache-2.0
/**
 * A description that says where data goes must say what the server does by default.
 *
 * From 6.7.0 `upgrade_impact` reads the public GitHub repository a package's registry names
 * without being asked to (`FOURDA_GITHUB_CHANGELOG` unset; `false` turns it off). 6.7.0's
 * plugin and Gemini extension descriptions still said "GitHub only if you opt in to release
 * notes", which had been true up to 6.6.0. The README, the changelog and the server's own
 * instructions were right; these two short descriptions are what an installer reads first.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { githubMode } from "../env-flags.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const description = (file: string) => JSON.parse(readFileSync(join(root, file), "utf8")).description as string;

/** Every shipped description that names the hosts package names go to. */
const FILES = ["plugin/.claude-plugin/plugin.json", "gemini-extension.json"];

describe("install-surface descriptions and GitHub", () => {
  it("the default they describe is the default the server has: GitHub is read unless turned off", () => {
    expect(githubMode({})).toBe("anonymous");
    expect(githubMode({ FOURDA_GITHUB_CHANGELOG: "false" })).toBe("off");
  });

  for (const file of FILES) {
    it(`${file} does not call GitHub opt-in, and says how to turn it off`, () => {
      const text = description(file);
      expect(text).toMatch(/OSV\.dev/);
      expect(text).not.toMatch(/only if you opt in|opt-in|opt in to/i);
      expect(text).toMatch(/GitHub/);
      expect(text).toMatch(/FOURDA_GITHUB_CHANGELOG=false/);
    });
  }
});
