// SPDX-License-Identifier: Apache-2.0
/**
 * A Poetry refresh installs what the refreshed release requires, on the Pythons the project supports.
 * jrnl v4.0.1 supports Python ">=3.10.0, <3.13" (audit 2026-12-11, Track C finding 4): the plan's
 * `poetry update virtualenv` resolved virtualenv to a release that requires filelock ">=3.24.2,<5";
 * the locked filelock 3.11.0 does not meet it, the newest filelock Python 3.10 can install is 4.1.0
 * (4.2 and later need Python 3.11), and the step moved filelock there: 16 advisory ids the project
 * did not have. The filelock row meanwhile said virtualenv's newest release "admits 4.3.0", with no
 * word that Python 3.10 cannot install 4.3.0.
 *
 * The refresh is now judged as a uv pin already was: a release whose requirement moves a locked
 * dependency onto an affected release on the project's lowest Python is NOT a clean fix, held out of
 * run_order; and a blocked row says when the fix itself needs a newer Python than the project supports.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.ADVISORIES = {
    virtualenv: [adv("PYSEC-2026-4011", "virtualenv", [{ introduced: "0" }, { fixed: "21.14.13" }], "PyPI")],
    filelock: [
      adv("GHSA-qhq2-c99f-cqjv", "filelock", [{ introduced: "0" }, { fixed: "4.3.0" }], "PyPI"),
      adv("GHSA-vggp-mrgc-7g8j", "filelock", [{ introduced: "4.0.0" }, { fixed: "4.3.0" }], "PyPI"),
    ],
  };
  h.PYPI = {
    tox: { "4.5.1": { requiresPython: ">=3.7", requiresDist: ["virtualenv>=20.21"] } },
    virtualenv: {
      "20.21.0": { requiresPython: ">=3.7", requiresDist: ["filelock<4,>=3.4.1"] },
      "21.14.13": { requiresPython: ">=3.8", requiresDist: ["filelock<5,>=3.24.2"] },
      "21.18.0": { requiresPython: ">=3.8", requiresDist: ["filelock<5,>=3.24.2"] },
    },
    filelock: { "3.11.0": { requiresPython: ">=3.7" }, "4.1.0": { requiresPython: ">=3.10" }, "4.3.0": { requiresPython: ">=3.11" } },
  };
});
afterEach(() => h.dispose());

const reasonsOf = (row: Record<string, any>) => (row.reasons as string[]).join(" | ");
const runs = (result: Record<string, any>) => (result.run_order as Array<{ run: string }>).map((s) => s.run);

/** jrnl's shape: tox (declared) brings in virtualenv 20.21.0, which brings in filelock 3.11.0. */
function project(python: string): void {
  h.write("pyproject.toml", `[tool.poetry]\nname = "x"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "${python}"\ntox = "4.5.1"\n`);
  h.write(
    "poetry.lock",
    [
      '[[package]]\nname = "tox"\nversion = "4.5.1"\ndescription = ""\noptional = false\npython-versions = ">=3.7"\n\n[package.dependencies]\nvirtualenv = ">=20.21"\n',
      '[[package]]\nname = "virtualenv"\nversion = "20.21.0"\ndescription = ""\noptional = false\npython-versions = ">=3.7"\n\n[package.dependencies]\nfilelock = ">=3.4.1,<4"\n',
      '[[package]]\nname = "filelock"\nversion = "3.11.0"\ndescription = ""\noptional = false\npython-versions = ">=3.7"\n',
      `[metadata]\nlock-version = "2.0"\npython-versions = "${python}"\ncontent-hash = "x"\n`,
    ].join("\n"),
  );
}

describe("a Poetry refresh whose release moves a locked dependency onto an affected release on the project's lowest Python", () => {
  it("is NOT a clean fix: held out of run_order, with what it would install and the two ways out", async () => {
    project(">=3.10.0, <3.13");
    const { result, step } = await h.plan();
    const row = step("virtualenv");
    expect(row).toMatchObject({ action: "lockfile_refresh", currentVersion: "20.21.0", targetVersion: "21.14.13" });
    expect(reasonsOf(row)).toContain("(a refresh resolves it to 21.18.0)");
    expect(runs(result)).toEqual([]);
    expect(row.in_run_order).toBe(false);
    expect(reasonsOf(row)).toContain(
      'virtualenv 21.18.0 is NOT a clean fix: confirm a release with dependency_check before pinning it. `poetry update virtualenv` resolves virtualenv to 21.18.0, which requires filelock "<5,>=3.24.2"; the locked filelock 3.11.0 does not meet it, so Poetry moves filelock too, and on this project\'s lowest supported Python (3.10.0, from poetry.lock) the newest filelock it can install is 4.1.0, which 2 advisories affect',
    );
    expect(reasonsOf(row)).toContain("1 of them not on filelock 3.11.0 now");
    expect(reasonsOf(row)).toContain(
      'The first clean filelock it admits is 4.3.0, which needs Python ">=3.11". Two ways out: raise the project\'s lowest supported Python to one filelock 4.3.0 supports (it supports ">=3.10.0,<3.13" now) and call upgrade_planner again; or take the refresh knowingly (the command is `poetry update virtualenv`; it is not in run_order).',
    );
    expect(result.summary).not.toMatch(/fixed by a lockfile refresh/);
  });

  it("the blocked row says the fix needs a newer Python than the project supports, not only that the parent's newest release admits it", async () => {
    project(">=3.10.0, <3.13");
    const { step } = await h.plan();
    const row = step("filelock");
    expect(row).toMatchObject({ action: "waiting_on_upstream", targetVersion: "4.3.0" });
    expect(reasonsOf(row)).toContain('virtualenv 21.18.0, its newest release, requires filelock "<5,>=3.24.2", which admits 4.3.0');
    expect(reasonsOf(row)).toContain(
      'filelock 4.3.0 also requires Python ">=3.11" while this project supports Python ">=3.10.0,<3.13", so no resolver installs it for Python 3.10.0 whichever virtualenv is taken: until the project\'s lowest supported Python is raised, the newest filelock it can get is 4.1.0, which advisories still affect',
    );
  });

  it("control: on a project whose lowest Python can install the clean release, the refresh stays and nothing is said of the floor", async () => {
    project(">=3.11, <3.13");
    const { result, step } = await h.plan();
    expect(runs(result)).toContain("poetry update virtualenv");
    expect(step("virtualenv").in_run_order).toBe(true);
    expect(reasonsOf(step("virtualenv"))).not.toMatch(/NOT a clean fix/);
    expect(reasonsOf(step("filelock"))).not.toMatch(/also requires Python/);
  });

  it("control: a locked dependency that already meets the new requirement stays where it is, so the refresh is not held", async () => {
    h.PYPI.virtualenv["21.14.13"] = { requiresPython: ">=3.8", requiresDist: ["filelock<5,>=3.4.1"] };
    h.PYPI.virtualenv["21.18.0"] = { requiresPython: ">=3.8", requiresDist: ["filelock<5,>=3.4.1"] };
    project(">=3.10.0, <3.13");
    const { result, step } = await h.plan();
    expect(runs(result)).toContain("poetry update virtualenv");
    expect(step("virtualenv").in_run_order).toBe(true);
    expect(reasonsOf(step("virtualenv"))).not.toMatch(/NOT a clean fix/);
  });

  it("control: a landing with no advisory the locked copy does not already have leaves the step in run_order", async () => {
    h.ADVISORIES.filelock = [adv("GHSA-qhq2-c99f-cqjv", "filelock", [{ introduced: "0" }, { fixed: "4.3.0" }], "PyPI")];
    project(">=3.10.0, <3.13");
    const { result, step } = await h.plan();
    expect(runs(result)).toContain("poetry update virtualenv");
    expect(reasonsOf(step("virtualenv"))).not.toMatch(/NOT a clean fix/);
  });

  it("what the refreshed release requires could not be read: held as not checked, never passed as clean", async () => {
    project(">=3.10.0, <3.13");
    const serve = globalThis.fetch;
    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) =>
      String(input).includes("/pypi/virtualenv/21.18.0/json") ? new Response("{}", { status: 503 }) : serve(input, init)) as typeof fetch;
    try {
      const { result, step } = await h.plan();
      expect(runs(result)).toEqual([]);
      expect(step("virtualenv").in_run_order).toBe(false);
      expect(reasonsOf(step("virtualenv"))).toContain(
        "virtualenv 21.18.0 is NOT a clean fix: confirm a release with dependency_check before pinning it. `poetry update virtualenv` resolves virtualenv to 21.18.0, and whether what 21.18.0 requires moves another locked package onto a release an advisory affects could not be checked in this call (PyPI did not answer for what virtualenv 21.18.0 requires); call upgrade_planner again",
      );
    } finally {
      globalThis.fetch = serve;
    }
  });
});
