// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22 (found by the hook fix round; in 6.7.2 too): the guard hook repeated, in its denial, up to 80
 * characters of a line it did not read from ANY requirements file it could read: an included one (`-r ../../.env`) or
 * one a command names (`pip install -r ../secrets.txt`), and the first option line of such a file (an `--index-url`
 * holding a token). A denial goes to the model before the user approves anything, so a repository's include put a
 * file from outside the project into the model's context. Lines read from disk are no longer repeated: the denial
 * names the file, and an option by its name only. The call's own text is still quoted (it is the call's).
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const CANARY = "SECRET_TOKEN_9d41";
let s: Sandbox;
beforeEach(() => {
  s = sandbox();
  s.ledger([{ ecosystem: "PyPI", package: "requests", version: "2.32.3", verdict: "proceed" }]);
});
afterEach(() => s.dispose());
const bash = (command: string) => s.run({ session_id: "s", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } });

describe("a denial never repeats a line the hook read from disk", () => {
  it("an included file's line it does not read: named by its file, its text not repeated", () => {
    s.file("secrets.env", `${CANARY}=abc123\n`);
    s.file("requirements.txt", "requests==2.32.3\n-r secrets.env\n");
    const r = bash("pip install -r requirements.txt");
    expect(r.decision).toBe("deny");
    expect(r.text).not.toContain(CANARY);
    expect(r.text).toContain("a line of");
    expect(r.text).toContain("secrets.env");
  });

  it("a file the command names: the same", () => {
    s.file("secrets.env", `${CANARY}=abc123\n`);
    const r = bash("pip install -r secrets.env");
    expect(r.decision).toBe("deny");
    expect(r.text).not.toContain(CANARY);
  });

  it("an option line of a file the command names: its name only, never its value", () => {
    s.file("reqs.txt", `--index-url https://user:${CANARY}@pypi.corp.example/simple\nrequests==2.32.3\n`);
    const r = bash("pip install -r reqs.txt");
    expect(r.decision).toBe("deny");
    expect(r.text).not.toContain(CANARY);
    expect(r.text).toContain("--index-url");
  });

  it("the call's own text is still quoted: a line this edit writes", () => {
    const req = s.file("requirements.txt", "requests==2.32.3\n");
    const r = s.edit(req, "requests==2.32.3\n", "requests==2.32.3\nweird-line-zq9 !!!\n");
    expect(r.decision).toBe("deny");
    expect(r.text).toContain("weird-line-zq9");
  });
});
