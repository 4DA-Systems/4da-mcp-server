// SPDX-License-Identifier: Apache-2.0
/**
 * Every manifest that names this package's version must name the same one.
 *
 * Six files carry it: package.json (npm), server.json (MCP Registry, twice),
 * plugin/.claude-plugin/plugin.json (the plugin), plugin/launch.mjs (which pins the
 * release npx starts, for the plugin and the Gemini extension),
 * .claude-plugin/marketplace.json and gemini-extension.json. 4.6.0 and 6.0.0 both shipped with one of them stale; `scripts/release.mjs`
 * bumps them together and this test keeps them together.
 *
 * The docs carry it as well, as the pin in every command (README.md,
 * SECURITY.md). A pin there that names another release, a tag such as
 * `@latest`, or no version at all is a command that runs something other than
 * what the page says, so those are held to the version and bumped with it.
 */
import { describe, it, expect } from "vitest";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { launcherSource, launcherVersion } from "../launcher.js";
import { VERSION_FILES, bumpVersionFiles, releaseTag } from "../../scripts/release.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const text = (file: string) => readFileSync(join(root, file), "utf8");
const read = (file: string) => JSON.parse(text(file));
const PACKAGE = "@4da/mcp-server";

describe("manifest versions", () => {
  const version = read("package.json").version as string;

  it("server.json declares the package version, for itself and its npm package", () => {
    const server = read("server.json");
    expect(server.version).toBe(version);
    expect(server.packages[0].version).toBe(version);
  });

  it("the Claude Code plugin and its marketplace entry declare it, and the launcher pins it", () => {
    const plugin = read("plugin/.claude-plugin/plugin.json");
    expect(plugin.version).toBe(version);
    expect(plugin.mcpServers["4da"].args).toEqual(["${CLAUDE_PLUGIN_ROOT}/launch.mjs"]);
    expect(launcherVersion(text("plugin/launch.mjs"))).toBe(version);
    expect(read(".claude-plugin/marketplace.json").plugins[0].version).toBe(version);
  });

  // Claude Code copies the plugin's whole source folder into its cache and, when that folder holds a
  // package.json beside a lockfile, tries to install its packages. With the repository root as the
  // source (until 6.6.0) every install copied 1,369 files (25.6 MB) and printed "The packages it
  // lists were not installed, because it uses a yarn or pnpm lockfile ... parts of it may not work"
  // (Claude Code 2.1.333, 2026-12-01). The plugin needs none of them: it is a manifest and one hook file.
  // Fix round a1201: a relative "./plugin" source installed the plugin from the head of the default
  // branch, so a new install could be newer than the published server its plugin.json pins. The entry
  // is a git-subdir source pinned to this version's release tag (Claude Code's marketplace reference:
  // `git-subdir` takes `url`, `path`, `ref`). The URL is https: the `owner/repo` shorthand cloned over
  // SSH and failed with "Permission denied (publickey)" for anyone without a GitHub SSH key
  // (Claude Code 2.1.334, 2026-12-04, fix/d/plugin-proof).
  it("the marketplace entry installs the plugin folder from this version's release tag, over https", () => {
    expect(read(".claude-plugin/marketplace.json").plugins[0].source).toEqual({
      source: "git-subdir",
      url: "https://github.com/4DA-Systems/4da-mcp-server.git",
      path: "plugin",
      ref: `mcp-v${version}`,
    });
    expect(releaseTag(version)).toBe(`mcp-v${version}`);
    // release.yml publishes on exactly these tags.
    expect(text(".github/workflows/release.yml")).toMatch(/tags:\n\s+- "mcp-v\*"/);
  });

  it("the plugin is a folder of its own that holds only the plugin", () => {
    expect(read(".claude-plugin/marketplace.json").plugins[0].source.path).toBe("plugin");
    const walk = (dir: string): string[] =>
      readdirSync(join(root, dir), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));
    expect(walk("plugin").sort()).toEqual([
      "plugin/.claude-plugin/plugin.json",
      "plugin/hooks/hooks.json",
      "plugin/hooks/manifest-edit.d.mts",
      "plugin/hooks/manifest-edit.mjs",
      "plugin/launch.mjs",
    ]);
    // The hook is started from the plugin's own root, wherever Claude Code copied it.
    for (const entry of Object.values(read("plugin/hooks/hooks.json").hooks).flat() as Array<{ hooks: Array<{ command: string }> }>) {
      for (const hook of entry.hooks) expect(hook.command).toBe('node "${CLAUDE_PLUGIN_ROOT}/hooks/manifest-edit.mjs"');
    }
    expect(existsSync(join(root, ".claude-plugin", "plugin.json"))).toBe(false);
    expect(existsSync(join(root, "hooks"))).toBe(false);
  });

  it("the Gemini CLI extension declares it, and starts the launcher that pins it", () => {
    const gemini = read("gemini-extension.json");
    expect(gemini.version).toBe(version);
    expect(gemini.mcpServers["4da"].args).toEqual(["${extensionPath}${/}plugin${/}launch.mjs"]);
  });

  it.each([
    ["README.md", 10],
    ["SECURITY.md", 0],
  ])("every install and run command in %s pins it", (file, moreThan) => {
    // A command (`npx ...`, `claude mcp add ... -- npx ...`) or a config's `args` entry, with npx's
    // own `-y` / `--prefer-offline` / `--prefix ~/` before the package or not.
    const uses = [...text(file).matchAll(/(?:npx (?:(?:-y|--prefer-offline|--prefix ~\/) )*|"args": \["(?:(?:-y|--prefer-offline|--prefix|~\/)", ")*)@4da\/mcp-server(@[^\s"`]+)?/g)];
    expect(uses.length).toBeGreaterThan(moreThan);
    for (const use of uses) expect(use[1], use[0]).toBe(`@${version}`);
  });

  // The files whose text is shown to users as commands to copy, and the launcher.
  describe.each(["README.md", "SECURITY.md", "plugin/launch.mjs"])("%s", (file) => {
    it("every pin of the package names this version, never another release or a tag such as @latest", () => {
      const pins = [...text(file).matchAll(/@4da\/mcp-server@([^\s"'`),;]+)/g)].map((m) => m[1]);
      expect(pins.length).toBeGreaterThan(0);
      for (const pin of pins) expect(pin, `${file}: ${PACKAGE}@${pin}`).toBe(version);
    });

    it("no bare version literal names another release", () => {
      // "`@6.2.7`" in prose; not `lodash@4.17.20` or a URL, which belong to something else.
      const bare = [...text(file).matchAll(/(?<![\w/.-])@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)].map((m) => m[1]);
      for (const literal of bare) expect(literal, `${file}: @${literal}`).toBe(version);
    });
  });

  it("the changelog has an entry for it", () => {
    expect(readFileSync(join(root, "CHANGELOG.md"), "utf8")).toMatch(new RegExp(`^## ${version.replaceAll(".", "\.")} `, "m"));
  });

  describe("scripts/release.mjs bumps every file that names the version", () => {
    const next = "97.98.99";
    const before: Record<string, string> = Object.fromEntries((VERSION_FILES as string[]).map((file) => [file, text(file)]));
    const after: Record<string, string> = bumpVersionFiles(before, version, next);
    const count = (haystack: string, needle: string) => haystack.split(needle).length - 1;

    it("covers the five manifests, the launcher, the README and SECURITY.md", () => {
      expect([...(VERSION_FILES as string[])].sort()).toEqual(
        [".claude-plugin/marketplace.json", "plugin/.claude-plugin/plugin.json", "plugin/launch.mjs", "README.md", "SECURITY.md", "gemini-extension.json", "package.json", "server.json"].sort(),
      );
      expect(Object.keys(after).sort()).toEqual(Object.keys(before).sort());
    });

    it("sets every declared version", () => {
      const json = (file: string) => JSON.parse(after[file]);
      expect(json("package.json").version).toBe(next);
      expect(json("server.json").version).toBe(next);
      expect(json("server.json").packages[0].version).toBe(next);
      expect(json("plugin/.claude-plugin/plugin.json").version).toBe(next);
      expect(json(".claude-plugin/marketplace.json").plugins[0].version).toBe(next);
      expect(json("gemini-extension.json").version).toBe(next);
    });

    it("moves the plugin's marketplace pin to the new release tag, and nothing else in its source", () => {
      const source = JSON.parse(after[".claude-plugin/marketplace.json"]).plugins[0].source;
      expect(source).toEqual({ ...JSON.parse(before[".claude-plugin/marketplace.json"]).plugins[0].source, ref: `mcp-v${next}` });
    });

    it("moves every pin, in the manifests and the docs, and leaves none on the old version", () => {
      let pins = 0;
      for (const file of VERSION_FILES as string[]) {
        expect(after[file], file).not.toContain(`${PACKAGE}@${version}`);
        expect(count(after[file], `${PACKAGE}@${next}`), file).toBe(count(before[file], `${PACKAGE}@${version}`));
        pins += count(after[file], `${PACKAGE}@${next}`);
      }
      expect(pins).toBeGreaterThan(15);
      for (const file of ["README.md", "SECURITY.md", "plugin/launch.mjs"]) {
        expect(count(after[file], `${PACKAGE}@${next}`), file).toBeGreaterThan(0);
      }
    });

    it("changes nothing in the docs but the pins: a release named as history keeps its number", () => {
      for (const file of ["README.md", "SECURITY.md"]) {
        expect(after[file].replaceAll(`${PACKAGE}@${next}`, `${PACKAGE}@${version}`), file).toBe(before[file]);
      }
    });

    it("gives the launcher setup and the plugin of the next release start, whole", () => {
      expect(after["plugin/launch.mjs"]).toBe(launcherSource(next));
      for (const file of ["plugin/.claude-plugin/plugin.json", "gemini-extension.json"]) expect(JSON.parse(after[file]).mcpServers, file).toEqual(JSON.parse(before[file]).mcpServers);
    });

    it("refuses a file set that is missing one of them", () => {
      const { "SECURITY.md": _dropped, ...missing } = before;
      expect(() => bumpVersionFiles(missing, version, next)).toThrow(/SECURITY\.md/);
    });
  });
});
