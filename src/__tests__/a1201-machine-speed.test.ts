// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201: the cost tests' limits are scaled to the machine's speed at the moment of the assertion
 * (helpers/machine-speed.ts), between 1x and MAX_FACTOR. A planted blow-up still fails; a slow runner does not.
 */
import { describe, expect, it } from "vitest";

import { calibrationMs, expectUnderScaled, MAX_FACTOR, REFERENCE_MS, scaledLimit, speedFactor } from "./helpers/machine-speed.js";

describe("machine-speed", () => {
  it("the factor is the calibration against the reference, never under 1 and never over the cap", () => {
    const f = speedFactor();
    expect(f).toBeGreaterThanOrEqual(1);
    expect(f).toBeLessThanOrEqual(MAX_FACTOR);
    expect(calibrationMs()).toBeGreaterThan(0);
    expect(REFERENCE_MS).toBeGreaterThan(0);
    const { limit, factor } = scaledLimit(100);
    expect(limit).toBeCloseTo(100 * factor);
  });

  it("a cost under the written limit passes; one over the capped limit fails, with the figures in the message", () => {
    expect(() => expectUnderScaled(10, 100, "small")).not.toThrow();
    expect(() => expectUnderScaled(100 * MAX_FACTOR, 100, "planted")).toThrow(/planted: 800 ms against 100 ms x [\d.]+ \(this machine against the reference, calibrated now; never more than 800 ms\)/);
  });

  it("a quadratic step over the input it is given fails where a linear one passes (the pattern each cost test relies on)", () => {
    const time = (fn: () => void) => {
      const t0 = performance.now();
      fn();
      return performance.now() - t0;
    };
    const n = 6000;
    const text = "a".repeat(n);
    const linear = () => {
      let c = 0;
      for (let i = 0; i < text.length; i++) c += text.charCodeAt(i);
      return c;
    };
    const quadratic = () => {
      let c = 0;
      for (let i = 0; i < text.length; i++) for (let j = 0; j < text.length * 40; j++) c += j & 1;
      return c;
    };
    expectUnderScaled(time(linear), 50, "linear");
    expect(() => expectUnderScaled(time(quadratic), 50, "quadratic")).toThrow(/quadratic/);
  });
});
