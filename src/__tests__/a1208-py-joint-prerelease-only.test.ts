// SPDX-License-Identifier: Apache-2.0
/**
 * A package that publishes only pre-releases, in a re-lock's joint check (plan-exec run
 * 48223307064, crewAI 0.86.0).
 *
 * `uv lock --upgrade-package fastapi==0.162.5` needs opentelemetry-api moved, and the locked
 * opentelemetry-semantic-conventions 0.48b0 requires opentelemetry-api==1.27.0. Whether a later
 * release of it admits the move was asked of its "newest final release", and every release of that
 * package is a beta (0.48b0 ... 0.67b1), so the answer was "not read", the pin was left out of the
 * re-lock, and starlette 0.41.0 stayed with its 7 advisories. uv ran the same command with exit 0
 * (0.6.8, locally) and moved opentelemetry-semantic-conventions to 0.67b1: pip and uv take a
 * pre-release when a package has nothing else.
 */
import { describe, expect, it } from "vitest";
import { newestRelease, pythonJointPins, type PyReaders } from "../tools/upgrade-plan-py-joint.js";

const rel = (version: string, withdrawn: string | null = null) => ({ version, withdrawn });

describe("newestRelease", () => {
  it("is the newest final release when there is one", () => {
    expect(newestRelease([rel("1.2.0"), rel("2.0.0rc1"), rel("1.10.0"), rel("1.11.0", "yanked")])).toBe("1.10.0");
  });
  it("is the newest pre-release when the package publishes nothing else", () => {
    expect(newestRelease([rel("0.48b0"), rel("0.67b1"), rel("0.9b0"), rel("0.68b0", "yanked")])).toBe("0.67b1");
  });
  it("is null with no release left", () => {
    expect(newestRelease([])).toBeNull();
    expect(newestRelease([rel("1.0.0", "yanked")])).toBeNull();
  });
});

describe("a pin whose way is held by a package with only pre-releases", () => {
  const REQUIRES: Record<string, Array<{ name: string; spec: string }>> = {
    "fastapi 0.162.5": [{ name: "starlette", spec: ">=0.46.0" }, { name: "opentelemetry-api", spec: ">=1.44.0" }],
    "opentelemetry-semantic-conventions 0.48b0": [{ name: "opentelemetry-api", spec: "==1.27.0" }],
    "opentelemetry-semantic-conventions 0.67b1": [{ name: "opentelemetry-api", spec: "==1.46.1" }],
  };
  const input = {
    pins: new Map([["fastapi", "0.162.5"]]),
    locked: new Map([["fastapi", "0.115.3"], ["starlette", "0.41.0"], ["opentelemetry-api", "1.27.0"], ["opentelemetry-semantic-conventions", "0.48b0"]]),
    parents: (n: string) => (n === "opentelemetry-api" ? ["opentelemetry-semantic-conventions"] : n === "starlette" ? ["fastapi"] : []),
  };
  const readers = (newest: PyReaders["newest"]): PyReaders => ({ requires: async (n, v) => REQUIRES[`${n} ${v}`] ?? [], newest });

  it("is kept in the re-lock when that package's newest pre-release admits the move", async () => {
    const out = await pythonJointPins(input, readers(async (n) => (n === "opentelemetry-semantic-conventions" ? "0.67b1" : n === "opentelemetry-api" ? "1.46.1" : null)));
    expect([...out.held]).toEqual([]);
    expect(out.free.get("opentelemetry-semantic-conventions")?.at).toBe("0.48b0");
  });

  it("control: with no newest release read, it is held and the gap is said (as before)", async () => {
    const out = await pythonJointPins(input, readers(async (n) => (n === "opentelemetry-api" ? "1.46.1" : null)));
    expect(out.held.get("fastapi")).toMatch(/whether a later opentelemetry-semantic-conventions admits it was not read$/);
    expect(out.incomplete).toBe(true);
  });
});
