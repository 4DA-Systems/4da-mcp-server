// SPDX-License-Identifier: Apache-2.0
/**
 * Third review of the file readers (2026-12-28), H1 to H6, and the rules it found no test for.
 *
 * One rule decides them: a file that is there and that this server cannot read withholds exactly the names it could make
 * private in a way a tool would act on and this server does not see. Both sides of a merge conflict are read, each as a
 * file of its own; raw bytes are looked at in five readings; a file that can hide nothing withholds nothing.
 *
 * `zq-*` is a made-up private name, `idna`, `serde` and the like are public ones. "Looked up" is `null` from
 * lookupPrivateReason, the question every tool asks before it sends a name; the rows through dependency_check count the
 * requests themselves, at a network that is a stub.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { requirementIndexOptions, resolvePython } from "../live/lockfile-parsers-pygo.js";
import { resolveVersionSource } from "../live/lockfile-parsers.js";
import { npmCatalogsFor } from "../live/npm-catalog.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { holdsPlainTextBesideUtf16, PAST_RULES_READING, readRuleFile, readTextFile, RULES_READING, TWO_ENCODINGS_FILE } from "../live/text-file.js";
import { conflictSides } from "../live/conflict-sides.js";
import { mayHoldOptions, mayNameIndex, unreadPart } from "../live/unread-file.js";
import { looseJson } from "../live/loose-json.js";
import { groupIsStale, resolveGroup } from "../live/resolution.js";
import { readPackageDeclarations, readPackageManifests } from "../live/unread-package.js";
import { unreadPyprojectSources } from "../live/unread-pyproject.js";
import { lockfileProblemNotes, scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import Database from "./helpers/sqlite-database.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let dir: string;
const bound = { ...RULES_READING };
const cap = process.env.FOURDA_MAX_LOCKFILE_BYTES;
beforeEach(() => {
  resetPrivateGuard();
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1228-unread-")));
  fs.mkdirSync(path.join(dir, ".git"));
});
afterEach(() => {
  Object.assign(RULES_READING, bound);
  if (cap === undefined) delete process.env.FOURDA_MAX_LOCKFILE_BYTES;
  else process.env.FOURDA_MAX_LOCKFILE_BYTES = cap;
  fs.rmSync(dir, { recursive: true, force: true });
  resetPrivateGuard();
});
const at = (rel: string) => path.join(dir, rel);
const put = (rel: string, body: string | Buffer) => {
  fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
  fs.writeFileSync(at(rel), body);
};
const project = () => {
  // Names found private are remembered for the process: each reading here is one of its own.
  resetPrivateGuard();
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(dir);
  live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return { live, discovery };
};
/** Why the project withholds each name, null for one that is looked up. */
const whys = (ecosystem: string, ...names: string[]) => {
  const { live } = project();
  return names.map((name) => live.lookupPrivateReason(ecosystem, name));
};
const held = (ecosystem: string, ...names: string[]) => whys(ecosystem, ...names).map((why) => why !== null);
const pins = () => resolvePython(dir).instances.map((i) => `${i.name}==${i.version}`).sort();

const PRIVATE_INDEX = "https://pypi.zq-priv.invalid/simple";
const conflict = (ours: string, theirs: string) => `<<<<<<< HEAD\n${ours}=======\n${theirs}>>>>>>> feature\n`;
const le = (text: string) => Buffer.from(`\ufeff${text}`, "utf16le");
const bare = (text: string) => Buffer.from(text, "utf16le");
const utf32 = (text: string, bigEndian = false) => {
  const out = Buffer.alloc((text.length + 1) * 4);
  [0xfeff, ...[...text].map((c) => c.codePointAt(0)!)].forEach((c, i) => (bigEndian ? out.writeUInt32BE(c, i * 4) : out.writeUInt32LE(c, i * 4)));
  return out;
};
const plain = (text: string) => Buffer.from(text, "utf8");
/** A comment of 80 Chinese characters whose bytes in UTF-16 hold a run that looks like plain text. */
const CHINESE = "本文件由基础设施小组维护，用于指定工作区内为所有服务安装依赖时使用的镜像。如需升级或新增依赖，请先联系负责人并在测试环境中验证通过后再提交。";
const TWO = (text: string) => Buffer.concat([bare("# the packages of this project, pinned\r\n# a second line of the comment\r\n".repeat(4)), plain(text)]);

describe("the two sides of a merge conflict", () => {
  it("are the text with every block replaced by its first part, and by its last", () => {
    expect(conflictSides(`a\n${conflict("b\n", "c\n")}d\n${conflict("e\n", "")}f`)).toEqual(["a\nb\nd\ne\nf", "a\nc\nd\nf"]);
    // The part between ||||||| and ======= (what both began from) is on neither side.
    expect(conflictSides("<<<<<<< ours\nb\n||||||| base\nold\n=======\nc\n>>>>>>> theirs\n")).toEqual(["b\n", "c\n"]);
    expect(conflictSides("<<<<<<< ours\r\nb\r\n=======\r\nc\r\n>>>>>>> theirs\r\n")).toEqual(["b\r\n", "c\r\n"]);
    // A conflict inside the base of another has longer markers, and goes with the base.
    expect(conflictSides("<<<<<<<\nb\n|||||||\n<<<<<<<<< x\n1\n=========\n2\n>>>>>>>>> y\n=======\nc\n>>>>>>>\n")).toEqual(["b\n", "c\n"]);
  });

  it("are not known where a block is not closed, or a marker stands where none belongs", () => {
    for (const text of ["", "a\n", "<<<<<<< a\nb\n=======\nc\n", "<<<<<<< a\nb\n>>>>>>> c\n", "b\n=======\nc\n>>>>>>> d\n", "=======\n<<<<<<< a\nb\n=======\nc\n>>>>>>> d\n", "<<<<<<< a\n<<<<<<< b\n=======\nc\n>>>>>>> d\n", "<<<<<<< a\nb\n=======\nc\n=======\nd\n>>>>>>> e\n"]) expect(conflictSides(text), JSON.stringify(text)).toBeNull();
  });
});

describe("raw bytes, looked at in the five readings", () => {
  const OPTION = "zq-lib==1.0.0\n  --index-url https://pypi.zq-priv.invalid/simple\n";
  const forms = (text: string): Array<[string, Buffer]> => [
    ["plain text", plain(text)],
    ["plain text with a UTF-8 mark", plain(`\ufeff${text}`)],
    ["UTF-16, little end first", bare(text)],
    ["UTF-16, big end first", bare(text).swap16()],
    ["UTF-32, little end first", utf32(text)],
    ["UTF-32, big end first", utf32(text, true)],
  ];
  it("a requirements file may name an index when a line of one of them begins with `-`", () => {
    for (const [name, bytes] of forms(OPTION)) expect(mayHoldOptions(bytes), name).toBe(true);
    for (const [name, bytes] of forms("--index-url x")) expect(mayHoldOptions(bytes), name).toBe(true);
    // pip's own line ends, and a carriage return alone.
    for (const end of ["\r", "\v", "\f", "\u2028"]) expect(mayHoldOptions(utf32(`a==1${end}-r x`)), JSON.stringify(end)).toBe(true);
    for (const [name, bytes] of forms(`# ${CHINESE}\n# - a list - of packages\nzq-lib==1.0.0 # --index-url in a comment\npython-dateutil==2.9.0\n`)) expect(mayHoldOptions(bytes), name).toBe(false);
  });
  it("a pyproject.toml may name an index when one of them holds a word one is named by, in any case", () => {
    for (const word of ["[[tool.uv.index]]", "INDEX_URL", "[[tool.poetry.source]]", "find-links = 1", "registry", "repositories"]) for (const [name, bytes] of forms(`[project]\n${word}\n`)) expect(mayNameIndex(bytes), `${word}, ${name}`).toBe(true);
    for (const [name, bytes] of forms('[project]\nname = "x"\ndependencies = ["idna>=3"]\n')) expect(mayNameIndex(bytes), name).toBe(false);
  });
});

describe("H1: a requirements file in UTF-16 with its mark, and Chinese text", () => {
  const text = `# ${CHINESE}\r\nidna==3.0\r\nurllib3==2.0.0\r\n`;
  it("is read, its pins with it, and names are looked up", () => {
    // The row stands for something: the look for plain text beside UTF-16 finds a run in it by chance.
    expect(holdsPlainTextBesideUtf16(le(text))).toBe(true);
    put("requirements.txt", le(text));
    expect(readTextFile(at("requirements.txt"))).toBe(text);
    expect(pins()).toEqual(["idna==3.0", "urllib3==2.0.0"]);
    expect(resolvePython(dir).problems).toBeUndefined();
    expect(held("PyPI", "requests")).toEqual([false]);
  });
  it("a file with a mark and a plain part is read as its mark says, and a settings file in that state is still not", () => {
    const mixed = Buffer.concat([le("fund=false\r\n"), plain("registry=https://npm.zq-priv.invalid/\n")]);
    put("requirements.txt", mixed);
    expect(readTextFile(at("requirements.txt")).startsWith("fund=false\r\n")).toBe(true);
    expect(readRuleFile(at("requirements.txt"))).toMatchObject({ state: "unreadable", reason: TWO_ENCODINGS_FILE });
    // Without a mark it is not read.
    put("requirements.txt", TWO("idna==3.0\n"));
    expect(() => readTextFile(at("requirements.txt"))).toThrow(TWO_ENCODINGS_FILE);
  });
});

describe("H2: a requirements file that was not read withholds only what it may hide", () => {
  const CONFLICT = `idna==3.0\n${conflict("urllib3==2.0.0\n", "urllib3==2.1.0\n")}`;

  it("a merge conflict: the pins both sides agree on are the file's, the rest is said, and nothing is withheld", () => {
    put("requirements.txt", CONFLICT);
    const read = resolvePython(dir);
    expect(pins()).toEqual(["idna==3.0"]);
    expect(read.registryWide).toBeUndefined();
    expect(read.problems).toEqual([expect.objectContaining({ file: at("requirements.txt"), mergeConflict: true, agreed: 1, error: expect.stringContaining("they differ on urllib3") })]);
    expect(resolveVersionSource(dir, "PyPI").problems).toHaveLength(1);
    expect(lockfileProblemNotes(read.problems!)).toEqual([expect.stringMatching(/^NOT CHECKED \(merge conflict\): .*requirements\.txt \(it holds git merge-conflict markers, so only what both sides pin alike was checked/)]);
    expect(held("PyPI", "idna", "urllib3", "requests")).toEqual([false, false, false]);
  });

  it("sides that agree on nothing give no pin, and the answer says neither was read", () => {
    put("requirements.txt", conflict("idna==3.0\n", "idna==3.1\n"));
    const read = resolveVersionSource(dir, "PyPI");
    expect(read.source).toBeNull();
    expect(read.problems).toEqual([expect.objectContaining({ mergeConflict: true, error: expect.stringContaining("neither side was read") })]);
    expect(read.problems![0].agreed).toBeUndefined();
    expect(held("PyPI", "idna")).toEqual([false]);
  });

  it("beside a good file, also one that begins with `-r` of it: the good file's pins are checked", () => {
    put("requirements.txt", "idna==3.0\n");
    for (const dev of [CONFLICT, `-r requirements.txt\n${conflict("pytest==8.0.0\n", "pytest==8.1.0\n")}`]) {
      put("requirements-dev.txt", dev);
      expect(pins()).toEqual(["idna==3.0"]);
      expect(resolvePython(dir).registryWide).toBeUndefined();
      expect(held("PyPI", "idna", "requests")).toEqual([false, false]);
    }
  });

  it("in a folder of its own, a folder of that name and a binary file: the names of the project are looked up", () => {
    put("svc/requirements.txt", "idna==3.0\n");
    put("docs/requirements.txt", CONFLICT);
    put("svc/requirements-test-data.txt", Buffer.from([0, 1, 2, 3, 0, 0, 5]));
    fs.mkdirSync(at("svc/requirements-old.txt"));
    fs.mkdirSync(at("requirements.txt"));
    put("requirements-dev.txt", "urllib3==2.0.0\n");
    expect(held("PyPI", "idna", "urllib3", "requests")).toEqual([false, false, false]);
    // The binary file is said to be unread all the same.
    expect(resolvePython(at("svc")).problems?.map((p) => path.basename(p.file)).sort()).toEqual(["requirements-old.txt", "requirements-test-data.txt"]);
  });

  it("a private index on either side is in force, and a public one is not", () => {
    for (const text of [conflict(`--index-url ${PRIVATE_INDEX}\n`, ""), conflict("", `--extra-index-url ${PRIVATE_INDEX}\n`), conflict("--index-url https://pypi.org/simple\n", `-i ${PRIVATE_INDEX}\n`)]) {
      put("requirements.txt", `${text}idna==3.0\n`);
      const [why] = whys("PyPI", "zq-lib");
      expect(why, text).toContain("pypi.zq-priv.invalid");
      expect(why).toContain("requirements.txt sets --");
    }
    put("requirements.txt", `--index-url https://pypi.org/simple\n${CONFLICT}`);
    expect(held("PyPI", "zq-lib", "idna")).toEqual([false, false]);
    // A direct reference one side takes from a private host is private by its name.
    put("requirements.txt", conflict("zq-lib @ https://files.zq-priv.invalid/zq_lib-1.0.0.tar.gz\n", "idna==3.0\n"));
    expect(held("PyPI", "zq-lib", "idna")).toEqual([true, false]);
  });

  it("an extra index both sides name is listed once", () => {
    put("requirements.txt", `--extra-index-url ${PRIVATE_INDEX}\n${CONFLICT}`);
    expect(resolvePython(dir).extraIndexes).toHaveLength(1);
  });

  it("a file only one side includes is read again where another line includes it", () => {
    put("base.txt", "idna==3.0\n");
    put("mixed.txt", conflict("-r base.txt\n", "flask==3.0.0\n"));
    put("requirements.txt", "-r mixed.txt\n-r base.txt\n");
    expect(pins()).toEqual(["idna==3.0"]);
  });

  it("a development.txt in conflict is a requirements file when a side of it is one", () => {
    put("requirements.txt", "idna==3.0\n");
    put("development.txt", `-r requirements.txt\n${conflict(`--index-url ${PRIVATE_INDEX}\npytest==8.0.0\n`, "pytest==8.1.0\n")}`);
    expect(held("PyPI", "zq-lib")).toEqual([true]);
  });

  it("a conflict that is not whole: held when a line of it is an option, and the way out is the conflict", () => {
    const open = "idna==3.0\n<<<<<<< HEAD\nurllib3==2.0.0\n=======\nurllib3==2.1.0\n>>>>>>> a\n<<<<<<< HEAD\nflask==3.0.0\n";
    put("requirements.txt", open);
    expect(held("PyPI", "zq-lib", "idna")).toEqual([false, false]);
    put("requirements.txt", `-c constraints.txt\n${open}`);
    const [why] = whys("PyPI", "zq-lib");
    expect(why).toContain("is not known: resolve the conflict in requirements.txt, then ask again");
    expect(why).not.toContain("make the file readable");
  });

  it.each([
    ["two encodings and no mark", TWO],
    ["UTF-32 with its mark", (text: string) => utf32(text)],
    ["UTF-32, big end first", (text: string) => utf32(text, true)],
  ])("%s: held with an option, not without one", (_name, form) => {
    put("requirements.txt", form("zq-lib==1.0.0\n"));
    expect(held("PyPI", "zq-lib", "requests")).toEqual([false, false]);
    put("requirements.txt", form(`--index-url ${PRIVATE_INDEX}\nzq-lib==1.0.0\n`));
    const [why] = whys("PyPI", "zq-lib");
    expect(why).toContain("save requirements.txt as UTF-8, then ask again");
  });

  it("an include that was not read is said to hide an index only when it may name one", () => {
    put("requirements.txt", "-r base.txt\nidna==3.0\n");
    const unread = () => requirementIndexOptions(at("requirements.txt"), dir).unread;
    for (const quiet of [CONFLICT, utf32("urllib3==2.0.0\n"), Buffer.from([0, 1, 0, 0])]) {
      put("base.txt", quiet);
      expect(unread()).toEqual([]);
      expect(held("PyPI", "zq-lib", "idna")).toEqual([false, false]);
    }
    put("base.txt", utf32(`--index-url ${PRIVATE_INDEX}\n`));
    expect(unread()).toEqual([expect.objectContaining({ include: "-r base.txt", remedy: "save base.txt as UTF-8" })]);
    put("base.txt", "-c x\n<<<<<<< a\n=======\n>>>>>>> b\n<<<<<<< c\n");
    expect(unread()).toEqual([expect.objectContaining({ remedy: "resolve the conflict in base.txt" })]);
    // A whole conflict: what either side of the include names is in force.
    put("base.txt", conflict("urllib3==2.0.0\n", `--index-url ${PRIVATE_INDEX}\n`));
    expect(unread()).toEqual([]);
    expect(whys("PyPI", "zq-lib")[0]).toContain("pypi.zq-priv.invalid");
    // One that is not there is said, as before.
    fs.rmSync(at("base.txt"));
    expect(unread()).toEqual([expect.objectContaining({ why: "was not found" })]);
    // A folder of that name holds nothing.
    fs.mkdirSync(at("base.txt"));
    expect(unread()).toEqual([]);
  });

  it("after a file that was not read the others are read, and the reason is that file's own", () => {
    // In the order they are read: an include refused, a file that hides nothing, one that may, and a good one.
    put("requirements-a.txt", "-r ../outside.txt\nidna==3.0\n");
    put("requirements-b.txt", TWO("# nothing here\n"));
    put("requirements-c.txt", utf32(`-i ${PRIVATE_INDEX}\n`));
    put("requirements-d.txt", "flask==3.0.0\n");
    const read = resolvePython(dir);
    expect(pins()).toEqual(["flask==3.0.0", "idna==3.0"]);
    const own = read.registryWide!.filter((w) => w.setting === "requirements-c.txt");
    expect(own).toEqual([expect.objectContaining({ indexUnknown: expect.stringContaining("requirements-c.txt is not text this server can decode") })]);
    expect(own[0].indexUnknown).not.toContain("two encodings");
    expect(read.registryWide!.some((w) => w.setting === "requirements-b.txt")).toBe(false);
  });

  it("a file this server does not have the bytes of keeps the reason", () => {
    expect(unreadPart(Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" }))).toEqual({ kind: "unknown" });
    expect(unreadPart(Object.assign(new Error("EISDIR"), { code: "EISDIR" }))).toEqual({ kind: "nothing" });
  });

  it("through dependency_check: a name is asked of pypi.org beside a conflict, and not where a side names a private index", async () => {
    const h: Harness = createHarness();
    try {
      h.write(".git/HEAD", "ref: refs/heads/main\n");
      const asked = async (text: string) => {
        resetPrivateGuard();
        h.write("requirements.txt", text);
        const live = new LiveIntelligence(new Database(":memory:"));
        const { entries, discovery } = scanProjectTree(h.dir);
        live.initFromProjectTree(h.dir, treeResolutionGroups(entries), discovery);
        h.requests.length = 0;
        await executeDependencyCheck(null, { items: [{ ecosystem: "PyPI", package: "zq-lib", to: "1.0.0" }] }, live);
        return h.requests.filter((url) => url.includes("zq-lib")).length;
      };
      expect(await asked(CONFLICT)).toBeGreaterThan(0);
      expect(await asked(`${conflict(`-i ${PRIVATE_INDEX}\n`, "")}idna==3.0\n`)).toBe(0);
    } finally {
      h.dispose();
    }
  });
});

describe("H5: a file past the size cap", () => {
  it("a requirements file withholds the project's names, with the way out; a lockfile of the four likewise", () => {
    // (Above the 4 KB a folder itself has on Linux: a cap below it takes the folder for a file past it.)
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "20480";
    const filler = "# a line that says nothing\n".repeat(900);
    put("requirements.txt", `--index-url ${PRIVATE_INDEX}\nzq-lib==1.0.0\n${filler}`);
    const [why] = whys("PyPI", "zq-lib");
    expect(why).toContain("over the 20 KB this server reads");
    expect(why).toContain("split requirements.txt into files within that size, then ask again");
    fs.rmSync(at("requirements.txt"));
    put("uv.lock", filler);
    expect(whys("PyPI", "zq-lib")[0]).toContain("uv.lock is 24 KB, over the 20 KB");
    put("svc/Cargo.lock", filler);
    expect(whys("crates.io", "zq-lib")[0]).toContain("Cargo.lock is 24 KB, over the 20 KB");
    expect(held("npm", "zq-lib")).toEqual([false]);
    // An include past the cap, too.
    fs.rmSync(at("uv.lock"));
    put("requirements.txt", "-r base.txt\n");
    put("base.txt", filler);
    expect(whys("PyPI", "zq-lib")[0]).toContain("split base.txt into files within that size");
  });
});

describe("H3: a pyproject.toml of a subfolder with no lockfile, that was not read", () => {
  const PLAIN = '[project]\nname = "zq-own"\nversion = "0.1.0"\ndependencies = ["idna>=3"]\n';
  const INDEX = `[[tool.uv.index]]\nname = "corp"\nurl = "${PRIVATE_INDEX}"\ndefault = true\n`;
  const listed = () => (project().discovery?.unlockedManifests ?? []).filter((m) => m.unreadable).map((m) => m.path);
  beforeEach(() => put("package.json", '{"name":"r"}'));

  it.each([
    ["UTF-32", (text: string) => utf32(text)],
    ["two encodings", TWO],
  ])("%s: named in the answer, and the names withheld only when it may name an index", (_name, form) => {
    put("sub/pyproject.toml", form(`${PLAIN}${INDEX}`));
    expect(listed()).toEqual(["sub/pyproject.toml"]);
    const { live } = project();
    const why = live.lookupPrivateReason("PyPI", "zq-lib");
    expect(why).toContain(`${at("sub/pyproject.toml")} `);
    expect(live.withheldUnreadableFile(why!)).toBe(at("sub/pyproject.toml"));
    expect(live.lookupPrivateReason("npm", "zq-lib")).toBeNull();
    put("sub/pyproject.toml", form(PLAIN));
    expect(listed()).toEqual(["sub/pyproject.toml"]);
    expect(held("PyPI", "zq-lib")).toEqual([false]);
  });

  it("the walk gives one to be read for its sources, as one that was not read", () => {
    for (const text of [`${PLAIN}[broken\n`, `${PLAIN}\0\0`]) {
      put("sub/pyproject.toml", text);
      expect(scanProjectTree(dir).discovery.unlockedForSources).toContainEqual(expect.objectContaining({ path: "sub/pyproject.toml", ecosystem: "PyPI", unread: true }));
    }
  });

  it("a whole conflict is read as two manifests, and what either names is in force", () => {
    put("sub/pyproject.toml", `${PLAIN}${conflict(INDEX, "")}`);
    expect(listed()).toEqual(["sub/pyproject.toml"]);
    expect(whys("PyPI", "zq-lib")[0]).toContain("one of its sides names https://pypi.zq-priv.invalid");
    // No private index on either side, though the text holds the word: nothing but the project's own name.
    put("sub/pyproject.toml", `${PLAIN}${conflict('[[tool.uv.index]]\nname = "p"\nurl = "https://pypi.org/simple"\ndefault = true\n', "")}`);
    expect(held("PyPI", "zq-lib", "idna", "zq-own")).toEqual([false, false, true]);
    // A package only one side takes from an index of its own.
    put("sub/pyproject.toml", `${PLAIN}${conflict("", `[tool.uv.sources]\nzq-lib = { index = "corp" }\n[[tool.uv.index]]\nname = "corp"\nurl = "${PRIVATE_INDEX}"\nexplicit = true\n`)}`);
    expect(held("PyPI", "zq-lib", "idna")).toEqual([true, false]);
    // No such word at all: named, nothing withheld.
    put("sub/pyproject.toml", conflict(PLAIN, PLAIN.replace("0.1.0", "0.2.0")));
    expect(listed()).toEqual(["sub/pyproject.toml"]);
    expect(held("PyPI", "zq-lib", "idna")).toEqual([false, false]);
  });

  it("a conflict that is not whole, or a side that is not TOML: every name is unknown, a direct reference in it is seen by nobody", () => {
    const ref = PLAIN.replace("idna>=3", "zq-lib @ git+https://git.zq-priv.invalid/l.git");
    for (const body of [`<<<<<<< a\n=======\n>>>>>>> b\n<<<<<<< c\n${ref}`, `${ref}${conflict("[tool.x\n", "")}`]) {
      put("sub/pyproject.toml", body);
      expect(listed()).toEqual(["sub/pyproject.toml"]);
      expect(whys("PyPI", "zq-any")[0]).toContain("could not be read as two whole files, so what it takes from where is not known (resolve the conflict in pyproject.toml)");
      expect(held("PyPI", "zq-lib")).toEqual([true]);
    }
  });

  it("one that reads by the time it is looked at (edited after the walk) is judged by its text", () => {
    put("sub/pyproject.toml", `${PLAIN}${INDEX}`);
    expect(unreadPyprojectSources(at("sub/pyproject.toml")).unread?.unread).toBe("names https://pypi.zq-priv.invalid");
    put("sub/pyproject.toml", PLAIN);
    expect(unreadPyprojectSources(at("sub/pyproject.toml"))).toEqual({ entries: [expect.objectContaining({ name: "zq-own", local: true })], unread: null, says: true });
    fs.rmSync(at("sub/pyproject.toml"));
    expect(unreadPyprojectSources(at("sub/pyproject.toml"))).toEqual({ entries: [], unread: null });
  });

  it("one whose bytes are not had withholds, a folder of that name does not and is not named", () => {
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "20480";
    put("sub/pyproject.toml", `${PLAIN}${"# nothing\n".repeat(2_500)}`);
    expect(held("PyPI", "zq-lib")).toEqual([true]);
    fs.rmSync(at("sub/pyproject.toml"));
    fs.mkdirSync(at("sub/pyproject.toml"));
    expect(listed()).toEqual([]);
    expect(held("PyPI", "zq-lib")).toEqual([false]);
  });
});

it("a pyproject.toml at the root in a whole conflict: what either side names is in force, and nothing else is withheld", () => {
  const head = '[project]\nname = "x"\ndependencies = ["idna>=3"]\n';
  put("pyproject.toml", `${head}${conflict('version = "1"\n', 'version = "2"\n')}`);
  expect(held("PyPI", "zq-lib", "idna")).toEqual([false, false]);
  for (const [ours, theirs] of [[`[[tool.uv.index]]\nurl = "${PRIVATE_INDEX}"\n`, ""], ["", `[[tool.uv.index]]\nurl = "${PRIVATE_INDEX}"\n`]]) {
    put("pyproject.toml", `${head}${conflict(ours, theirs)}`);
    expect(held("PyPI", "zq-lib")).toEqual([true]);
  }
  const own = `[tool.uv.sources]\nzq-lib = { index = "corp" }\n[[tool.uv.index]]\nname = "corp"\nurl = "${PRIVATE_INDEX}"\nexplicit = true\n`;
  for (const [ours, theirs] of [[own, ""], ["", own]]) {
    put("pyproject.toml", `${head}${conflict(ours, theirs)}`);
    expect(held("PyPI", "zq-lib", "idna")).toEqual([true, false]);
  }
});

describe("H4: a lockfile that was not read, in a merge under way", () => {
  const CRATES = "registry+https://github.com/rust-lang/crates.io-index";
  const CORP = "sparse+https://cargo.zq-priv.invalid/index/";
  const crate = (name: string, version: string, source: string | null) => `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${source}"\nchecksum = "aa"\n` : ""}\n`;
  const uv = (name: string, version: string, source: string) => `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { ${source} }\n\n`;
  const PUBLIC = 'registry = "https://pypi.org/simple"';
  const poetry = (name: string, version: string, url: string | null) => `[[package]]\nname = "${name}"\nversion = "${version}"\noptional = false\npython-versions = "*"\nfiles = []\n\n${url ? `[package.source]\ntype = "legacy"\nurl = "${url}"\nreference = "corp"\n\n` : ""}`;
  const pip = (entries: string) => `{\n "_meta": {"hash": {"sha256": "a"}, "pipfile-spec": 6, "requires": {}, "sources": [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true}, {"name": "corp", "url": "${PRIVATE_INDEX}", "verify_ssl": true}]},\n "default": {\n${entries}\n },\n "develop": {}\n}\n`;
  const pipEntry = (name: string, version: string, index: string) => `  "${name}": {"version": "==${version}", "index": "${index}"}`;

  /** A lockfile kind: its ecosystem and file, other files, a public package at a version, the private `zq-dep`, and the text around them. */
  const KINDS: Array<{ kind: string; eco: string; file: string; beside: Record<string, string>; pub: string; around: (x: string) => string; open: (v: string) => string; priv: string }> = [
    { kind: "Cargo.lock", eco: "crates.io", file: "Cargo.lock", beside: { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\n' }, pub: "serde", around: (x) => `version = 3\n\n${crate("x", "0.1.0", null)}${x}`, open: (v) => crate("serde", v, CRATES), priv: crate("zq-dep", "1.0.0", CORP) },
    { kind: "uv.lock", eco: "PyPI", file: "uv.lock", beside: { "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["idna"]\n' }, pub: "idna", around: (x) => `version = 1\n\n${uv("x", "0.1.0", 'virtual = "."')}${x}`, open: (v) => uv("idna", v, PUBLIC), priv: uv("zq-dep", "1.0.0", `registry = "${PRIVATE_INDEX}"`) },
    { kind: "poetry.lock", eco: "PyPI", file: "poetry.lock", beside: { "pyproject.toml": '[tool.poetry]\nname = "x"\nversion = "0.1.0"\n[tool.poetry.dependencies]\npython = "*"\nidna = "3"\n' }, pub: "idna", around: (x) => `${x}[metadata]\nlock-version = "2.0"\npython-versions = "*"\ncontent-hash = "a"\n`, open: (v) => poetry("idna", v, null), priv: poetry("zq-dep", "1.0.0", PRIVATE_INDEX) },
    { kind: "Pipfile.lock", eco: "PyPI", file: "Pipfile.lock", beside: { Pipfile: '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n[packages]\nidna = "*"\n' }, pub: "idna", around: pip, open: (v) => `${pipEntry("idna", v, "pypi")},\n`, priv: `${pipEntry("zq-dep", "1.0.0", "corp")}\n` },
  ];

  describe.each(KINDS)("$kind", ({ eco, file, beside, pub, around, open, priv }) => {
    beforeEach(() => {
      for (const [f, t] of Object.entries(beside)) put(f, t);
    });
    const last = file === "Pipfile.lock" ? `${pipEntry("certifi", "2024.1.1", "pypi")}\n` : "";

    it("merged: the private name is withheld, a public one is looked up", () => {
      put(file, around(open("1.0.1") + priv));
      expect(held(eco, "zq-dep", pub, "zq-other")).toEqual([true, false, false]);
    });

    it("a conflict on another package: what the sides take from a private source is withheld, and no other name", () => {
      put(file, around(conflict(open("1.0.1"), open("1.0.2")) + priv));
      const [why, ...rest] = whys(eco, "zq-dep", pub, "zq-other");
      expect(why).toContain("zq-priv.invalid");
      expect(rest).toEqual([null, null]);
      // The answer still says that nothing it pins was checked.
      expect(resolveVersionSource(dir, eco as "PyPI").problems).toEqual(expect.arrayContaining([expect.objectContaining({ file: at(file), mergeConflict: true })]));
    });

    it("the private package on one side only, either one", () => {
      const other = file === "Pipfile.lock" ? last : "";
      for (const [ours, theirs] of [[priv, other], [other, priv]]) {
        put(file, around(open("1.0.1") + conflict(ours, theirs)));
        expect(held(eco, "zq-dep", pub)).toEqual([true, false]);
      }
    });

    it("a whole conflict with public sources only withholds nothing", () => {
      put(file, around(conflict(open("1.0.1"), open("1.0.2")) + last).replace(PRIVATE_INDEX, "https://pypi.org/simple"));
      expect(held(eco, "zq-dep", pub)).toEqual([false, false]);
    });

    it("a side that does not parse, a conflict that is not whole, UTF-32 and two encodings: every name is unknown", () => {
      const forms: Array<[string, string | Buffer, string]> = [
        ["a side that does not parse", around(conflict(open("1.0.1"), 'name = "\n') + (priv || last)), "its two sides could not each be read as a whole lockfile"],
        ["not whole", `${around(conflict(open("1.0.1"), open("1.0.2")) + priv)}<<<<<<< HEAD\n`, eco === "PyPI" ? `resolve the conflict in ${file}` : "its two sides could not each be read as a whole lockfile"],
        ["UTF-32", utf32(around(open("1.0.1") + priv)), "it holds NUL characters"],
        ["two encodings", TWO(around(open("1.0.1") + priv)), "is written in two encodings"],
        // With a mark the text reads as UTF-16 whole, and gives no package: the tables are in the part it does not show.
        ["two encodings, begun with a mark", Buffer.concat([le("# a note that some editor left at the top\n"), plain(`\n${around(open("1.0.1") + priv)}`)]), file === "Pipfile.lock" ? "is not valid JSON" : "is written in two encodings"],
      ];
      for (const [name, body, says] of forms) {
        put(file, body);
        const { live } = project();
        const why = live.lookupPrivateReason(eco, "zq-dep");
        expect(why, name).toContain(`${at(file)} `);
        expect(why, name).toContain(says);
        expect(live.withheldUnreadableFile(why!), name).toBe(at(file));
        // Of its own ecosystem only.
        expect(live.lookupPrivateReason("npm", "zq-other"), name).toBeNull();
      }
    });
  });

  it("a public crate stays looked up in a whole conflict where a side installs it beside its own fork; one a side takes from git alone is withheld", () => {
    const git = "git+https://github.com/serde-rs/serde?branch=x#abc";
    const lock = (x: string) => `version = 3\n\n${crate("x", "0.1.0", null)}${x}${crate("zq-dep", "1.0.0", CORP)}`;
    put("Cargo.lock", lock(conflict(crate("serde", "1.0.1", CRATES) + crate("serde", "1.0.9", git), crate("serde", "1.0.2", CRATES))));
    expect(held("crates.io", "serde", "zq-dep")).toEqual([false, true]);
    // What either side takes from somewhere other than the registry is in force (the fourth review's rule for the class).
    put("Cargo.lock", lock(conflict(crate("serde", "1.0.9", git), crate("serde", "1.0.2", CRATES))));
    expect(held("crates.io", "serde", "zq-dep")).toEqual([true, true]);
    // Beside its fork on the one side that has it at all: the lockfile installs the public one too.
    put("Cargo.lock", lock(conflict(crate("serde", "1.0.1", CRATES) + crate("serde", "1.0.9", git), "")));
    expect(held("crates.io", "serde", "zq-dep")).toEqual([false, true]);
    // Both sides from git, or one from a private registry: withheld, as the merged file does.
    put("Cargo.lock", lock(conflict(crate("serde", "1.0.9", git), crate("serde", "1.0.8", git))));
    expect(held("crates.io", "serde")).toEqual([true]);
    put("Cargo.lock", lock(conflict(crate("zq-lib", "1.0.0", CORP), crate("zq-lib", "1.0.0", CRATES))));
    expect(held("crates.io", "zq-lib")).toEqual([true]);
  });

  it("a patch cargo did not use, on a side, is withheld; an empty Cargo.lock hides nothing, and one of no table that names a source is unknown", () => {
    put("Cargo.lock", `version = 3\n\n${crate("x", "0.1.0", null)}${conflict('[[patch.unused]]\nname = "zq-patch"\nversion = "1.0.0"\n', "")}`);
    expect(held("crates.io", "zq-patch", "serde")).toEqual([true, false]);
    put("Cargo.lock", "");
    expect(held("crates.io", "zq-dep")).toEqual([false]);
    put("Cargo.lock", `version = 3\npackage = [{ name = "zq-dep", version = "1.0.0", source = "${CORP}" }]\n`);
    expect(whys("crates.io", "zq-dep")[0]).toContain("holds no [[package]] table this server reads");
  });

  it("a Pipfile.lock that is not JSON is unknown, an empty one hides nothing; what a side of one lists counts with no Pipfile beside it", () => {
    put("Pipfile.lock", "{ not JSON");
    expect(whys("PyPI", "zq-dep")[0]).toContain("Pipfile.lock is not valid JSON");
    put("Pipfile.lock", "\n");
    expect(held("PyPI", "zq-dep")).toEqual([false]);
    put("Pipfile.lock", pip(`${conflict(`${pipEntry("idna", "3.0", "pypi")},\n`, `${pipEntry("idna", "3.1", "pypi")},\n`)}${pipEntry("certifi", "2024.1.1", "pypi")}`));
    expect(whys("PyPI", "zq-new")[0]).toContain("lists https://pypi.zq-priv.invalid/simple as a source");
    put("Pipfile", '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n');
    expect(held("PyPI", "zq-new")).toEqual([false]);
  });

  it("a folder of a lockfile's name hides nothing", () => {
    put("requirements.txt", "idna==3.0\n");
    fs.mkdirSync(at("poetry.lock"));
    expect(held("PyPI", "zq-dep", "idna")).toEqual([false, false]);
  });
});

describe("H6: a double-quoted key or value of a pnpm catalog, with escapes", () => {
  const read = (yaml: string) => {
    put("pnpm-workspace.yaml", `packages:\n  - "p"\n${yaml}`);
    return npmCatalogsFor(dir);
  };
  it("is read with the escapes YAML allows", () => {
    for (const key of ["zq\\x2da", "zq\\u002da", "zq\\U0000002da", "\\x7a\\u0071-a"]) expect(read(`catalog:\n  "${key}": git+https://git.zq-priv.invalid/l.git\n`).lookup("default", "zq-a"), key).toBe("git+https://git.zq-priv.invalid/l.git");
    expect(read('catalog:\n  "a\\"b\\\\c\\/d\\te": 1.0.0 # a comment\n').lookup("default", 'a"b\\c/d\te')).toBe("1.0.0");
    expect(read('catalog: { "zq\\x2da": "git+https:\\/\\/git.zq-priv.invalid/l.git" }\n').lookup("default", "zq-a")).toBe("git+https://git.zq-priv.invalid/l.git");
    expect(read('"cata\\x6cog":\n  zq-a: "1.0.\\x30"\n').lookup("default", "zq-a")).toBe("1.0.0");
    // In single quotes a backslash is a backslash.
    expect(read("catalog:\n  'zq\\x2da': 1.0.0\n").lookup("default", "zq\\x2da")).toBe("1.0.0");
  });
  it("makes the catalogs unread with an escape YAML does not have", () => {
    for (const bad of ["zq\\qa", "zq\\x2", "zq\\u00zz", "zq\\U00110000", "zq\\"]) {
      const got = read(`catalog:\n  "${bad}": 1.0.0\n`);
      expect(got.error, bad).toContain("could not be parsed (line 4)");
    }
    expect(read('catalog:\n  zq-a: "1.0.\\q"\n').error).toContain("could not be parsed (line 4)");
  });
});

describe("P7b: a package.json that was not read as JSON", () => {
  const GIT = "git+https://git.zq-priv.invalid/l.git";
  const pkg = (deps: Record<string, string>, more: Record<string, unknown> = {}) => `${JSON.stringify({ name: "x", version: "1.0.0", dependencies: deps, ...more }, null, 2)}\n`;
  /** The two manifests with their conflict around the lines that differ, as git writes it for two whole files. */
  const sides = (ours: string, theirs: string) => conflict(ours, theirs);
  const listed = () => (project().discovery?.unlockedManifests ?? []).filter((m) => m.unreadable).map((m) => m.path);
  const NPM = (packages: Record<string, unknown>) => JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, ...packages } });

  describe.each([["at the root", ""], ["in a subfolder", "sub/"]])("%s", (_where, at) => {
    beforeEach(() => {
      if (at) put("package.json", '{"name":"r"}');
    });
    it("a whole conflict: what either side takes from elsewhere is withheld, in every spelling, and nothing else", () => {
      for (const spec of [GIT, "github:zq-org/zq-lib", "zq-org/zq-lib", "file:../zq-lib", "link:../zq-lib", "workspace:*", "https://files.zq-priv.invalid/zq-lib-1.0.0.tgz", "../zq-lib"]) {
        for (const [ours, theirs] of [[pkg({ "zq-lib": spec, ms: "^2.0.0" }), pkg({ ms: "^2.1.0" })], [pkg({ ms: "^2.0.0" }), pkg({ "zq-lib": spec, ms: "^2.1.0" })], [pkg({ "zq-lib": "^1.0.0" }), pkg({ "zq-lib": spec })]]) {
          put(`${at}package.json`, sides(ours, theirs));
          expect(held("npm", "zq-lib", "ms", "zq-other"), spec).toEqual([true, false, false]);
        }
      }
      put(`${at}package.json`, sides(pkg({ "zq-lib": GIT }), pkg({})));
      expect(whys("npm", "zq-lib")[0]).toContain(`package.json installs it from git (${GIT}): not a registry release`);
      if (at) expect(listed()).toEqual(["sub/package.json"]);
      else expect(resolveVersionSource(dir, "npm").problems).toEqual([expect.objectContaining({ file: path.join(dir, "package.json"), mergeConflict: true })]);
    });
    it("an override either side has counts, and a source both sides have from the registry does not", () => {
      put(`${at}package.json`, sides(pkg({ ms: "^2.0.0" }), pkg({ ms: "^2.0.0" }, { overrides: { "zq-deep": GIT } })));
      expect(held("npm", "zq-deep", "ms")).toEqual([true, false]);
    });
    it("a member of a workspace a side lists is the project's own, by the name either side gives it", () => {
      put(`${at}package.json`, sides(pkg({}), pkg({}, { workspaces: ["packages/*"] })));
      put(`${at}packages/a/package.json`, sides('{"name":"zq-a"}\n', '{"name":"zq-b"}\n'));
      expect(held("npm", "zq-a", "zq-b", "ms")).toEqual([true, true, false]);
    });
    it("what Bun alone reads is taken as Bun takes it", () => {
      const text = pkg({ "zq-lib": GIT, ms: "^2.0.0" });
      const forms: Array<[string, string]> = [
        ["a comment", `// a comment\n${text}`],
        ["a comma before the bracket", text.replace(/"\^2.0.0"/, '"^2.0.0",')],
        ["NUL characters after the end", `${text}\0\0`],
        ["a NUL character in a comment", `/* a\0b */${text}`],
      ];
      for (const [name, body] of forms) {
        put(`${at}package.json`, body);
        expect(held("npm", "zq-lib", "ms"), name).toEqual([true, false]);
        if (at) expect(listed(), name).toEqual(["sub/package.json"]);
      }
    });
    it("what no package manager reads hides nothing", () => {
      const text = pkg({ "zq-lib": GIT });
      const forms: Array<[string, Buffer]> = [
        ["UTF-32", utf32(text)],
        ["two encodings", Buffer.concat([bare("// a note about this file, with some words\n".repeat(14)), plain(`\n${text}`)])],
        ["cut short", plain(text.slice(0, -6))],
      ];
      for (const [name, body] of forms) {
        put(`${at}package.json`, body);
        expect(held("npm", "zq-lib"), name).toEqual([false]);
        if (at) expect(listed(), name).toEqual(["sub/package.json"]);
        else expect(resolveVersionSource(dir, "npm").problems, name).toHaveLength(1);
      }
    });
    it("one past the size cap, or nested past what is followed, withholds every npm name with the reason", () => {
      put(`${at}package.json`, `// x\n{ "a": ${"[".repeat(1_100)}`);
      expect(whys("npm", "zq-any")[0]).toContain("package.json is not valid JSON and nests deeper than this server follows");
      process.env.FOURDA_MAX_LOCKFILE_BYTES = "20480";
      put(`${at}package.json`, pkg({ "zq-lib": GIT }, { x: "a".repeat(25_000) }));
      const { live } = project();
      const why = live.lookupPrivateReason("npm", "zq-any");
      expect(why).toContain("package.json is 25 KB, over the 20 KB this server reads");
      expect(live.withheldUnreadableFile(why!)).toBe(path.join(dir, `${at}package.json`));
      expect(live.lookupPrivateReason("PyPI", "zq-any")).toBeNull();
    });
  });

  it("beside a lockfile that reads what a side takes from elsewhere is in force too, and what the lockfile installs from the registry is looked up", () => {
    put("package-lock.json", NPM({ "node_modules/ms": { version: "2.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz" }, "node_modules/zq-dep": { version: "1.0.0", resolved: "git+ssh://git@git.zq-priv.invalid/d.git#abc" } }));
    // zq-lib is in no lockfile yet: one side added it. debug is on both sides, from the registry, and not locked either.
    for (const body of [sides(pkg({ ms: "^2.0.0", debug: "^4.0.0" }), pkg({ ms: "^2.0.0", debug: "^4.1.0", "zq-lib": GIT })), sides(pkg({ "zq-lib": GIT, debug: "^4.0.0" }), pkg({ ms: "github:zq-org/ms", debug: "^4.0.0" })), `// a comment\n${pkg({ "zq-lib": GIT, debug: "^4.0.0" })}`]) {
      put("package.json", body);
      expect(held("npm", "ms", "debug", "zq-dep", "zq-lib")).toEqual([false, false, true, true]);
    }
    // One that is no JSON at all says nothing beside a lockfile, as in 6.7.2.
    put("package.json", `// x\n{ "a": ${"[".repeat(1_100)}`);
    expect(held("npm", "zq-other")).toEqual([false]);
  });

  // 6.7.2 read a package.json of any size up to its one cap, and withheld a git dependency the lockfile did not hold yet.
  // With the bound of its kind (2 MB) the file is not read, and beside a lockfile nothing was said for it: the name was
  // looked up when asked about (the documents review of 2026-12-29; every kind of npm lockfile).
  it.each([
    ["package-lock.json", NPM({ "node_modules/ms": { version: "2.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz" } })],
    ["npm-shrinkwrap.json", NPM({ "node_modules/ms": { version: "2.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz" } })],
    ["yarn.lock", '# yarn lockfile v1\n\n\nms@^2.0.0:\n  version "2.0.0"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.0.0.tgz#5608aeadfc00be6c2901df5f9861788de0d597c8"\n'],
    ["pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.0.0\n        version: 2.0.0\n\npackages:\n\n  ms@2.0.0:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  ms@2.0.0: {}\n"],
    ["bun.lock", '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "x", "dependencies": { "ms": "^2.0.0" } } },\n  "packages": { "ms": ["ms@2.0.0", "", {}, "sha512-x"] }\n}\n'],
  ])("one past the size cap beside %s withholds every npm name with the file named, and reads again once it is within the cap", (lock, body) => {
    put(lock, body);
    put("package.json", pkg({ ms: "^2.0.0", "zq-lib": GIT }));
    expect(held("npm", "zq-lib", "zq-other", "ms"), "read").toEqual([true, false, false]);
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "20480";
    put("package.json", pkg({ ms: "^2.0.0", "zq-lib": GIT }, { x: "a".repeat(25_000) }));
    const { live } = project();
    const why = live.lookupPrivateReason("npm", "zq-lib");
    expect(why).toContain("package.json is 25 KB, over the 20 KB this server reads");
    expect(live.withheldUnreadableFile(why!)).toBe(path.join(dir, "package.json"));
    expect(held("npm", "zq-lib", "zq-other")).toEqual([true, true]);
    // Another ecosystem's names are not this file's to say.
    expect(live.lookupPrivateReason("PyPI", "zq-any")).toBeNull();
    put("package.json", pkg({ ms: "^2.0.0", "zq-lib": GIT }));
    expect(held("npm", "zq-lib", "zq-other", "ms"), "read again").toEqual([true, false, false]);
  });

  it("conflict markers that make no two whole manifests: every npm name of the folder is unknown, and the way out is the conflict", () => {
    const text = pkg({ ms: "^2.0.0" });
    const forms: Array<[string, string]> = [
      ["a start alone", `<<<<<<< HEAD\n${text}`], ["an end alone", `${text}>>>>>>> feature\n`], ["a divider alone", text.replace("{\n", "{\n=======\r\n")],
      ["a whole block and an open one", `${sides(text, text)}<<<<<<< HEAD\n`], ["a side that is no manifest", sides(text, "{ cut\n")], ["NUL characters after it", `<<<<<<< HEAD\n${text}\0`],
    ];
    for (const folder of ["", "sub/"]) {
      if (folder) put("package.json", '{"name":"r"}');
      for (const [name, body] of forms) {
        put(`${folder}package.json`, body);
        const { live } = project();
        const why = live.lookupPrivateReason("npm", "zq-any");
        expect(why, name).toContain("package.json holds git merge-conflict markers and could not be read as two whole files");
        expect(why, name).toContain("(resolve the conflict in package.json)");
        expect(live.withheldUnreadableFile(why!), name).toBe(at(`${folder}package.json`));
        expect(live.lookupPrivateReason("PyPI", "zq-any"), name).toBeNull();
      }
    }
    // Seven signs inside a line are no marker, and neither are eight; an empty side is a side that says nothing.
    for (const body of ['{ "a": "x =======", // <<<<<<< HEAD\n "b": 1,\n }', "// a\n//=======\n{}\n========\n", sides(text, "")]) {
      put("sub/package.json", body);
      expect(held("npm", "zq-any"), body).toEqual([false]);
    }
  });

  it("a workspace member in conflict below a root that reads, and a catalog of Bun's in a root that does not", () => {
    put("package.json", pkg({}, { workspaces: ["packages/*"] }));
    put("packages/a/package.json", sides(pkg({ "zq-lib": GIT }), pkg({ ms: "^2.0.0" })));
    expect(held("npm", "zq-lib", "ms")).toEqual([true, false]);
    // By the group of the root itself, as for a member that reads.
    expect(resolveGroup({ dir, language: "javascript", deps: [], devDeps: [], targets: {} }).notRegistry?.map((d) => d.name)).toEqual(["zq-lib", "x"]);
    put("package.json", '{"name":"r"}');
    const root = (entry: string) => pkg({}, { catalog: { "zq-cat": entry, ms: "^2.0.0" } });
    put("mono/package.json", sides(root("^1.0.0"), root(GIT)));
    put("mono/packages/a/package.json", pkg({ "zq-cat": "catalog:", ms: "catalog:" }));
    expect(held("npm", "zq-cat", "ms")).toEqual([true, false]);
    expect(npmCatalogsFor(path.join(dir, "mono")).error).toContain("not one JSON text");
  });

  it("an edit to a side is seen: the group is resolved again", () => {
    put("package.json", sides(pkg({ ms: "^2.0.0" }), pkg({})));
    const group = resolveGroup({ dir, language: "javascript", deps: [], devDeps: [], targets: {} });
    expect(groupIsStale(group)).toBe(false);
    put("package.json", sides(pkg({ "zq-lib": GIT }), pkg({})));
    expect(groupIsStale(group)).toBe(true);
  });

  it("a constraints file in conflict is named, and what both sides hold alike is used", () => {
    put("requirements.txt", "-c c.txt\nidna\nflask\n");
    put("c.txt", `idna==3.0\n${conflict("flask==3.0.0\n", "flask==3.1.0\n")}`);
    expect(pins()).toEqual(["idna==3.0"]);
    expect(resolvePython(dir).problems).toEqual([expect.objectContaining({ file: at("c.txt"), mergeConflict: true })]);
    // The answer says what was used, never that neither side was read (it said so while it used the pin).
    expect(lockfileProblemNotes(resolvePython(dir).problems!)).toEqual([expect.stringMatching(/^NOT CHECKED \(merge conflict\): .*c\.txt \(it holds git merge-conflict markers, so only what both sides constrain alike was used/)]);
    // Where the sides hold nothing alike, nothing of the file was used, and the answer says that.
    put("c.txt", conflict("flask==3.0.0\n", "flask==3.1.0\n"));
    expect(pins()).toEqual([]);
    expect(lockfileProblemNotes(resolvePython(dir).problems!)).toEqual([expect.stringMatching(/c\.txt\), so neither side was read and nothing it pins or declares was checked/)]);
    put("c.txt", "idna==3.0\n<<<<<<< a\n=======\n>>>>>>> b\n<<<<<<< c\n");
    expect(pins()).toEqual([]);
    expect(resolvePython(dir).problems).toHaveLength(1);
  });

  // Each as Bun 1.3.14 answered with no network (the audit's fix-p7/w/pkgforms.txt and pkgforms2.txt); the other five stopped at all of them.
  it("the loose reading takes what Bun took, and stops where Bun stopped", () => {
    const of = (body: string) => looseJson(`{${body}}`);
    const took: Array<[string, unknown]> = [
      ['"a": 1, /* c */ // d\r "b": "x",', { a: null, b: "x" }], ["'a': 'it', 1: true", { a: "it", 1: null }], ['"zq\\x2da": "\\u0041\\v"', { "zq-a": "A\v" }],
      ['"a": [1, .5, 5., 0x10, 1_000, - 1, 1e5, null,]', { a: [null, null, null, null, null, null, null, null] }], ['\u00a0"a"\u3000:\ufeff{}', { a: {} }],
      ['"a": { "x": "1" }, "a": { "x": "2", "y": "3" }', { a: { x: "1", y: "3" } }],
    ];
    for (const [body, want] of took) expect(JSON.parse(JSON.stringify(of(body) ?? null)), body).toEqual(want);
    expect(looseJson("/***/ {} trailing")).toEqual({});
    for (const body of [", \"a\": 1", '"a": 1,,', '"a": [1,,2]', '"a" 1', '"a": "x\ty"', '"a": "\\q"', '"a": "\\55"', '"a": `x`', '"a": undefined', '"a": NaN', '"a": +1', '"a": \u0085 1', '"a": 1 # c', '\0"a": 1']) expect(of(body), JSON.stringify(body)).toBeUndefined();
    for (const text of ["", "# c\n{}", "{} /* c".slice(3), "/* c", '{"a": "x', '{"a": 1']) expect(looseJson(text), text).toBeUndefined();
  });
});

/*
 * The floor of the settings bound: each reader counts its file for the ecosystem its settings are for. The bound itself
 * is 0 here, so that a file is read only inside its ecosystem's floor, and the floor leaves room for some KB of the
 * machine's own settings files (GitHub's Ubuntu runners hold an /etc/pip.conf, read first and counted).
 */
describe("the floor of the settings bound counts each kind of file for its own ecosystem", () => {
  const HOME = () => ({ HOME: at("home"), USERPROFILE: at("home") });
  const filler = (bytes: number) => "# a line that says nothing\n".repeat(Math.ceil(bytes / 27));
  const size = (rel: string) => fs.statSync(at(rel)).size;
  const wide = (ecosystem: string, folder: string, floor: number) => {
    Object.assign(RULES_READING, { bytes: 0, floor });
    return PrivatePackageRules.read([at("app")], HOME(), []).ecosystemWide(ecosystem, at(folder), false);
  };

  it("a Pipfile for PyPI: uv's settings before it take the room", () => {
    put("app/uv.toml", filler(4_000));
    put("app/Pipfile", `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n${filler(8_000)}`);
    const both = size("app/uv.toml") + size("app/Pipfile");
    expect(wide("PyPI", "app", both - 1)).toContain(`${at("app/Pipfile")} ${PAST_RULES_READING}`);
    expect(wide("PyPI", "app", both + 8_000)).toBeNull();
  });

  it("a dotenv file for the tool that loads it: pipenv's for PyPI, Bun's for npm", () => {
    put("app/Pipfile", `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n${filler(4_000)}`);
    put("app/.env", `GREETING=hello\n${filler(8_000)}`);
    const pipenv = size("app/Pipfile") + size("app/.env");
    expect(wide("PyPI", "app", pipenv - 1)).toContain(`${at("app/.env")}, which pipenv loads and may take a registry from, ${PAST_RULES_READING}`);
    expect(wide("PyPI", "app", pipenv + 8_000)).toBeNull();
    fs.rmSync(at("app/Pipfile"));
    put("app/package.json", "{}");
    put("app/.npmrc", `registry=https://registry.npmjs.org/\n${filler(4_000)}`);
    const bun = size("app/.npmrc") + size("app/.env");
    expect(wide("npm", "app", bun - 1)).toContain(PAST_RULES_READING);
    expect(wide("npm", "app", bun + 8_000)).toBeNull();
  });

  it("Cargo's configuration for crates.io, also past the first megabytes of it", () => {
    put("app/Cargo.toml", '[package]\nname = "x"\nversion = "0.1.0"\n');
    // Cargo's reader has a bound of its own for the files after 2 MB: the second of the two is read under it.
    put("app/.cargo/config.toml", filler(2_300_000));
    put(".cargo/config.toml", filler(8_000));
    const both = size("app/.cargo/config.toml") + size(".cargo/config.toml");
    expect(wide("crates.io", "app", both - 1)).toContain(PAST_RULES_READING);
    expect(wide("crates.io", "app", both + 8_000)).toBeNull();
  });
});

/**
 * The readers by themselves, outside a reading by sides (bothSides): what a caller gets that asks one file once (the
 * catalogs a plan looks up, the rebuild of the set). A conflicted file is then both its sides together.
 */
describe("a conflicted file read once, by no reading by sides", () => {
  const GIT = "git+https://git.zq-priv.invalid/l.git";
  const J = (x: unknown) => `${JSON.stringify(x)}\n`;
  it("a package.json gives the names, workspaces and dependencies of both", () => {
    put("package.json", conflict(J({ name: "zq-a", workspaces: ["a"], dependencies: { "zq-x": GIT } }), J({ name: "zq-b", workspaces: ["b"], dependencies: { "zq-y": GIT } })));
    const read = readPackageDeclarations(at("package.json"));
    expect([read?.names, read?.workspaces, read?.declared.map((d) => d.name)]).toEqual([["zq-a", "zq-b"], ["a", "b"], ["zq-x", "zq-y"]]);
  });
  it("a side that is empty says nothing, and one that is no manifest makes the file unknown", () => {
    put("package.json", conflict("", J({ name: "zq-b" })));
    expect(readPackageManifests(at("package.json"))).toEqual({ manifests: [{ name: "zq-b" }], notJson: true, part: true });
    put("package.json", conflict("{\n", J({ name: "zq-b" })));
    expect(readPackageManifests(at("package.json")).unknown).toContain("could not be read as two whole files");
  });
  it("a pyproject.toml gives what either names, and withholds no other name", () => {
    put("sub/pyproject.toml", conflict('[project]\nname = "x"\ndependencies = ["idna"]\n', `[project]\nname = "x"\ndependencies = ["zq-lib @ ${GIT}"]\n`));
    const read = unreadPyprojectSources(at("sub/pyproject.toml"));
    expect(read.unread).toBeNull();
    expect(read.entries.map((e) => e.name)).toContain("zq-lib");
  });
  it("a Bun catalog gives an entry of either side that is no release, and says of no release that it is the one installed", () => {
    const at2 = (ms: string, lib: string) => J({ name: "r", workspaces: { packages: [], catalog: { ms, "zq-lib": lib } } });
    put("package.json", conflict(at2("1.0.0", "^1.0.0"), at2("2.0.0", GIT)));
    const catalogs = npmCatalogsFor(dir);
    expect([catalogs.lookup("default", "zq-lib"), catalogs.lookup("default", "ms")]).toEqual([GIT, undefined]);
  });
});

describe("a workspace beside its lockfile", () => {
  const GIT = "git+https://git.zq-priv.invalid/l.git";
  const J = (x: unknown) => `${JSON.stringify(x)}\n`;
  it("takes what a member that only Bun reads declares for the group's own", () => {
    put("package.json", J({ name: "r", workspaces: ["m"] }));
    put("package-lock.json", J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" } } }));
    put("m/package.json", `{"name":"zq-m","dependencies":{"zq-lib":"${GIT}",},}`);
    const group = resolveGroup({ dir, language: "npm", deps: [], devDeps: [], targets: {} });
    expect(group.notRegistry?.map((d) => d.name).sort()).toEqual(["zq-lib", "zq-m"]);
  });
  it("a pnpm-workspace.yaml with a block left open still shows its members and overrides", () => {
    put("package.json", J({ name: "r" }));
    put("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .: {}\n");
    put("p/package.json", J({ name: "zq-p" }));
    put("pnpm-workspace.yaml", `<<<<<<< HEAD\npackages:\n  - "p"\noverrides:\n  zq-over: ${GIT}\n`);
    const { live } = project();
    const from = (name: string) => live.lookupPrivateReason("npm", name);
    expect(from("zq-p")).toContain("a workspace member (p)");
    expect(from("zq-over")).toContain("git+https://git.zq-priv.invalid/l.git");
  });
});
