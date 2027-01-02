// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F5: a pip configuration file whose keys are indented.
 *
 * pipConfigIndexes read every line that starts with whitespace as the continuation of the key above
 * it, and dropped it when no key was above. Python's configparser, which pip reads its files with,
 * continues a value only on a line indented DEEPER than its key: the first line under a section
 * header is a key however far it is indented, and so is each line after it at the same depth. It
 * also keeps a blank line inside a value. So a pip.conf written like a .gitconfig set a private
 * index that pip used and this server never read, and every name in the project's requirements went
 * to OSV.dev and pypi.org. Expected answers are pip 24.0's own (create_command("install").parse_args).
 */
import { describe, expect, it } from "vitest";
import { pipConfigIndexes } from "../live/private-packages.js";

const P = "https://pypi.zq-private.example/simple";
const F = "https://files.zq-private.example/wheels";

describe("a pip configuration file whose keys are indented", () => {
  it.each([
    ["one indented key", `[global]\n  index-url = ${P}\n`],
    ["every key indented by a tab", `[global]\n\tindex-url = ${P}\n\ttrusted-host = pypi.zq-private.example\n`],
    ["the index second among indented keys", `[global]\n    timeout = 60\n    index-url = ${P}\n`],
    ["an indented header and its keys", `  [global]\n  index-url = ${P}\n`],
    ["an indented [install] after a plain [global]", `[global]\ntimeout = 60\n[install]\n    index-url = ${P}\n`],
    ["an indented key after a blank line", `[global]\n\n  index-url = ${P}\n`],
    ["an indented key after a comment line", `[global]\n# ours\n  index-url = ${P}\n`],
    ["CRLF line ends", `[global]\r\n\tindex-url = ${P}\r\n`],
  ])("%s: the index is read", (_name, content) => {
    expect(pipConfigIndexes(content).index).toBe(P);
  });

  it.each([
    ["an indented extra index", `[global]\n  timeout = 60\n  extra-index-url = ${P}\n`],
    ["an indented key with its value on a deeper line", `[global]\n  extra-index-url =\n      ${P}\n`],
    ["a second value under a blank line", `[global]\nextra-index-url =\n    https://pypi.org/simple\n\n    ${P}\n`],
    ["an indented find-links", `[global]\n\tfind-links = ${F}\n`],
  ])("%s: the location is read", (_name, content) => {
    expect(pipConfigIndexes(content).extra.join(" ")).toContain("zq-private.example");
  });

  it("indented no-index is read", () => {
    expect(pipConfigIndexes(`[global]\n\tno-index = true\n\tfind-links = ${F}\n`).noIndex).toBe(true);
  });

  it("an index whose value sits on a line under a blank one is read", () => {
    expect(pipConfigIndexes(`[global]\nindex-url =\n\n    ${P}\n`).index).toBe(P);
  });

  it.each([
    ["a value continued on a deeper line", `[global]\nextra-index-url = https://pypi.org/simple\n    ${P}\n`, "extra"],
    ["a value on the line after its key", `[global]\nindex-url =\n    ${P}\n`, "index"],
    ["plain keys", `[global]\ntimeout = 60\nindex-url = ${P}\n`, "index"],
  ])("still read as before: %s", (_name, content, where) => {
    const read = pipConfigIndexes(content);
    expect(where === "index" ? read.index : read.extra.join(" ")).toContain("zq-private.example");
  });

  it("a file that names no private place still names none", () => {
    const read = pipConfigIndexes(`[global]\n\ttimeout = 60\n\tretries = 2\n\n[list]\n  format = columns\n`);
    expect(read.index).toBeNull();
    expect(read.extra).toEqual([]);
    expect(read.noIndex).toBe(false);
  });
});
