// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, S4: an include read through a `${NAME}` of this server's environment that could not be read is
 * named as its file WRITES it, and the error (whose message names the path it opened, which there holds the
 * variable's value: `ENOTDIR: not a directory, open '/srv/app/base.txt/<value>'`, `<path> is 2 KB, over the ...`)
 * by its code, or by what this server's own error says after the file's name.
 *
 * The class test (a1222-env-values.test.ts) reaches the system's message on POSIX only (a path under a file is
 * ENOTDIR there, ENOENT on Windows). These reach both readers (pins, index options) on every platform: a folder
 * where the file would be (EISDIR everywhere), and a file past the size bound (this server's own error).
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { requirementIndexOptions, resolvePython } from "../live/lockfile-parsers-pygo.js";

const CANARY = `zqv${randomBytes(6).toString("hex")}`;
const VAR = "ZQ_S4_UNREAD";

let scratch: string;
const saved = { value: process.env[VAR], max: process.env.FOURDA_MAX_LOCKFILE_BYTES };
const restore = (key: string, value: string | undefined) => {
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-unread-")));
});
afterEach(() => {
  restore(VAR, saved.value);
  restore("FOURDA_MAX_LOCKFILE_BYTES", saved.max);
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});
afterAll(() => {
  restore(VAR, saved.value);
  restore("FOURDA_MAX_LOCKFILE_BYTES", saved.max);
});

/** What the readers give that is shown: all of it but `inputs`, the files watched for a change (each a file to open, never shown). */
const asText = (v: unknown) => JSON.stringify(v, (k, x: unknown) => (k === "inputs" ? undefined : x instanceof Map ? [...x.entries()] : x));

describe("S4: an include read through a variable that could not be read is named as written, the error without the path", () => {
  it("a folder where the file would be: EISDIR, by its code, for the pins; for the index options it hides nothing (third review of 2026-12-28, H2)", () => {
    fs.mkdirSync(path.join(scratch, `d-${CANARY}`));
    process.env[VAR] = `d-${CANARY}`;
    fs.writeFileSync(path.join(scratch, "requirements.txt"), `-r \${${VAR}}\nsix==1.16.0\n`);
    const got = resolvePython(scratch);
    const problem = (got.problems ?? []).find((p) => /EISDIR/.test(p.error));
    expect(problem?.error).toBe(`\`-r \${${VAR}}\` in requirements.txt could not be read (EISDIR), so the pins in it were not checked`);
    expect(problem?.file).toBe(path.resolve(scratch, `\${${VAR}}`));
    expect(requirementIndexOptions(path.join(scratch, "requirements.txt"), scratch).unread).toEqual([]);
  });
  it("a path under a file: not found, to both readers and on every system (ENOTDIR on POSIX, ENOENT on Windows)", () => {
    // CI on Linux, 2026-12-28: since the third review's rule (a file that hides nothing withholds nothing) the include was
    // passed over there as a file that names no index, and said on Windows, where the system says it is not found.
    fs.writeFileSync(path.join(scratch, "base.txt"), "six==1.16.0\n");
    process.env[VAR] = `base.txt/${CANARY}.txt`;
    fs.writeFileSync(path.join(scratch, "requirements.txt"), `-r \${${VAR}}\nsix==1.16.0\n`);
    const got = resolvePython(scratch);
    const options = requirementIndexOptions(path.join(scratch, "requirements.txt"), scratch);
    expect(asText(got)).not.toContain(CANARY);
    expect(asText(options)).not.toContain(CANARY);
    expect((got.problems ?? []).map((p) => p.error)).toContainEqual(`\`-r \${${VAR}}\` in requirements.txt was not found, so the pins in it were not checked`);
    expect(options.unread.map((u) => u.why)).toEqual(["was not found"]);
    // Written with no variable: the same.
    fs.writeFileSync(path.join(scratch, "requirements.txt"), "-r base.txt/more.txt\nsix==1.16.0\n");
    expect(requirementIndexOptions(path.join(scratch, "requirements.txt"), scratch).unread.map((u) => u.why)).toEqual(["was not found"]);
    expect((resolvePython(scratch).problems ?? []).map((p) => p.error)).toContainEqual("`-r base.txt/more.txt` in requirements.txt was not found, so the pins in it were not checked");
  });
  it("a file past the size bound: what this server's error says after the file's name, never the name", () => {
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "64";
    process.env[VAR] = `big-${CANARY}.txt`;
    fs.writeFileSync(path.join(scratch, `big-${CANARY}.txt`), `six==1.16.0\n${"# filler\n".repeat(40)}`);
    fs.writeFileSync(path.join(scratch, "requirements.txt"), `-r \${${VAR}}\n`);
    const got = resolvePython(scratch);
    const options = requirementIndexOptions(path.join(scratch, "requirements.txt"), scratch);
    expect(asText(got)).not.toContain(CANARY);
    expect(asText(options)).not.toContain(CANARY);
    expect((got.problems ?? []).map((p) => p.error)).toContainEqual(expect.stringMatching(/^`-r \$\{ZQ_S4_UNREAD\}` in requirements\.txt could not be read: it is \d+ (?:bytes?|KB), over the \d+ (?:bytes?|KB) this server reads/));
    expect(options.unread.map((u) => u.why)).toEqual([expect.stringMatching(/^could not be read: it is \d+ (?:bytes?|KB), over the \d+ (?:bytes?|KB) this server reads/)]);
  });
  it("control: an include written with no variable keeps the error's own words (the path is the file's own text)", () => {
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "64";
    fs.writeFileSync(path.join(scratch, "big.txt"), "# filler\n".repeat(40));
    fs.writeFileSync(path.join(scratch, "requirements.txt"), "-r big.txt\nsix==1.16.0\n");
    const options = requirementIndexOptions(path.join(scratch, "requirements.txt"), scratch);
    expect(options.unread.map((u) => u.why)).toEqual([expect.stringMatching(/^could not be read \(.*big\.txt is \d+ KB, over the /)]);
  });
});
