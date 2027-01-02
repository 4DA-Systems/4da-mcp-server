// SPDX-License-Identifier: Apache-2.0
/**
 * What 6.7.2 withholds of a settings file with a slip in it stays withheld (line-readers.ts, 2026-12-30).
 *
 * test-fixtures/line-readers-672.json holds the answers of the published 6.7.2 itself: 40 layouts that make a package, an
 * index or a scope private, each with one character taken out or put in at every place, one bit a text. The candidate of
 * that morning sent the name in 663 of the 20,514 it withholds; with the readers of 6.7.2 asked beside its own, in none.
 *
 * Nothing is sent: no request is made here. Made-up names carry `zz`.
 */
import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as path from "node:path";
import { pipfileByLines, pyprojectByLines, sourceByLines } from "../live/line-readers.js";
import { pipfilePrivate, pythonTomlSettings } from "../live/private-configs.js";
import { bunfigRegistries, pyprojectManifestPrivate } from "../live/private-packages.js";
import { tomlPaths } from "../live/registry-spellings.js";

interface Layout {
  what: string;
  /** "Pipfile names": asked for the package's name, not for the source. */
  kind: "pyproject" | "uv.toml" | "Pipfile" | "Pipfile names" | "bun";
  above: string;
  block: string;
  withheld: string;
}
const recorded = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, "..", "..", "test-fixtures", "line-readers-672.json"), "utf8")) as { slips: string[]; layouts: Layout[] };

/** Every text of a layout, with what 6.7.2 said of it. */
function* texts(layout: Layout): Generator<{ text: string; was: boolean }> {
  const bits = Buffer.from(layout.withheld, "base64");
  let i = 0;
  for (let at = 0; at <= layout.block.length; at++) {
    for (const c of recorded.slips) {
      yield { text: layout.above + layout.block.slice(0, at) + c + layout.block.slice(c === "" ? at + 1 : at), was: ((bits[i >> 3] >> (7 - (i & 7))) & 1) === 1 };
      i++;
    }
  }
}
/** `zz.-new` is `zz-new` to PyPI. */
const isNew = (one: { name: string }) => one.name.toLowerCase().replace(/[-_.]+/g, "-") === "zz-new";

function withheld(text: string, kind: Layout["kind"]): boolean {
  if (kind === "bun") {
    const read = bunfigRegistries(text, {});
    return Boolean(read.unread) || (read.registry !== null && !read.registry.includes("registry.npmjs.org")) || read.scopes.includes("@zz");
  }
  if (kind === "Pipfile names") {
    const read = pipfilePrivate(text);
    return read.unread !== null || read.names.some((name) => isNew({ name }));
  }
  if (kind === "Pipfile") {
    const read = pipfilePrivate(text);
    return read.unread !== null || read.indexes.length + read.net.length > 0;
  }
  const settings = pythonTomlSettings(text, kind);
  if (settings.unread !== null || settings.settings.length > 0) return true;
  if (kind === "uv.toml") return false;
  try {
    return pyprojectManifestPrivate(text).some(isNew);
  } catch {
    return true; // Not read: the whole ecosystem is withheld.
  }
}

describe("what 6.7.2 withholds of a file with a slip in it is withheld", () => {
  it.each(recorded.layouts.map((l) => [l.what, l] as const))("%s", (_what, layout) => {
    const sent: string[] = [];
    let asked = 0;
    for (const { text, was } of texts(layout)) {
      if (!was) continue;
      asked++;
      if (!withheld(text, layout.kind)) sent.push(text.slice(layout.above.length));
    }
    expect(sent).toEqual([]);
    expect(asked).toBeGreaterThan(90);
  });

  it("the readers kept from 6.7.2 say what it said, no less and hardly more", () => {
    const less: string[] = [];
    let more = 0;
    for (const layout of recorded.layouts) {
      // An address among the dependencies is the other reader's (pep508DirectReferences, which is the one of 6.7.2).
      if (layout.what.includes("among the dependencies")) continue;
      for (const { text, was } of texts(layout)) {
        const now = layout.kind === "Pipfile names" ? pipfileByLines(text).names.some((name) => isNew({ name })) : sourceByLines(text, layout.kind === "bun" ? "bun" : "python") || (layout.kind === "pyproject" && pyprojectByLines(text).some(isNew));
        if (was && !now) less.push(text.slice(layout.above.length));
        // A scope whose name the slip changed is a scope all the same.
        if (now && !was && layout.kind !== "bun") more++;
      }
    }
    expect(less).toEqual([]);
    expect(more).toBe(2);
  });
});

describe("the second lock withholds no public package", () => {
  const HEAD = '[project]\nname = "x"\nversion = "1"\n';
  const names = (text: string) => pyprojectManifestPrivate(text).map((one) => one.name);

  it("a package in the project's own folder withholds its own name alone, below a broken header too", () => {
    for (const header of ["[tool.uv.sources]", '"[tool.uv.sources]', "[[tool.uv.sources]", "[tool.uv.sources"]) {
      const text = `${HEAD}${header}\nrequests = { index = "pypi" }\nzz-new = { path = "." } # ours\n\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n`;
      expect(tomlPaths(text, "python").unread, header).toBeNull();
      expect(names(text), header).not.toContain("requests");
    }
    expect(names(`${HEAD}"[tool.uv.sources]\nproject = { path = "." }\n`)).toEqual([]);
    expect(names(`${HEAD}[tool.uv.sources]\nproject = { path = "." }\nx x\n`)).toEqual(["project"]);
    expect(pyprojectByLines('[tool.uv.sources]\nzz-new = { git = "https://github.com/a/b" }\n')).toEqual([expect.objectContaining({ name: "zz-new", local: true })]);
  });

  it("a template that installs itself from its own folder is read, and withholds none of its neighbours", () => {
    for (const line of ['"{{ slug }}" = {editable = true, extras = ["redis"], path = "."}', "{{ slug }} = [\n  { path = \".\", develop = true },\n]", 'app {path = "."}', '# requests = {path = "."}', '"<%= name %>" = { path = "./" }']) {
      const text = `${HEAD}{% if a %}\n[tool.poetry.dependencies]\nrequests = "*"\nredis = "*"\n${line}\n`;
      expect(tomlPaths(text, "python").unread, line).toBeNull();
      expect(names(text).filter((name) => ["requests", "redis"].includes(name)), line).toEqual([]);
    }
  });

  it("a Pipfile's packages: those its own source serves, and no public one", () => {
    const pipfile = (first: string, body: string) => pipfilePrivate(`[[source]]\nurl = "${first}"\nname = "one"\n\n[[source]]\nurl = "https://pypi.zz.invalid/simple"\nname = "two"\n\n${body}`).names;
    expect(pipfile("https://pypi.org/simple", '[packages]\nidna = {version = "*", index = "one"}\nzz.new = "*"\n')).toEqual(["zz", "zz.new"]);
    expect(pipfile("https://pypi.org/simple", '[pack.ages]\nzz-new = "*"\n[requires]\npython_version = "3"\n')).toContain("zz-new");
    expect(pipfilePrivate('[[source]]\nurl = "https://pypi.org/simple"\n\n[packages]\nzz.new = "*"\n').names).toEqual([]);
  });

  it("uv's settings below a header whose dots stand in quotes, as 6.7.2 took them", () => {
    for (const text of ['["tool.uv"]\nno-index = true\n', '[tool."uv.pip"]\nfind-links = ["vendor"]\n', '[["tool.uv.index"]]\nurl = "https://pypi.zz.invalid/simple"\n']) expect(pythonTomlSettings(`${HEAD}${text}`, "pyproject").settings.length, text).toBe(1);
    expect(pythonTomlSettings('"pip.no-index" = true\n', "uv.toml").settings.length).toBe(1);
  });

  it("an index is asked of a broken file alone: of one that is TOML its paths say what it is", () => {
    // A table inside a string is no table, and going line by line takes it for one.
    const text = `${HEAD}description = """\n[[tool.uv.index]]\nurl = "https://pypi.zz.invalid/simple"\n"""\n`;
    expect(sourceByLines(text, "python")).toBe(true);
    expect(pythonTomlSettings(text, "pyproject")).toEqual({ settings: [], unread: null });
  });

  it("a broken file past half a megabyte is not looked through, and not read", () => {
    const long = `${HEAD}{% if a %}\n${"k = 1\n".repeat(90_000)}`;
    expect(tomlPaths(long, "python").unread).not.toBeNull();
    expect(tomlPaths(long.slice(0, 500_000), "python").unread).toBeNull();
  });
});
