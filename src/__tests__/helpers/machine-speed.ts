// SPDX-License-Identifier: Apache-2.0
/**
 * Cost limits that hold on a slow or loaded machine. The cost tests (a hook run, a briefing on a 199 KB task, a parser on
 * a pathological input) guard against super-linear blow-ups: the quadratic versions they caught took 5x to 100x their
 * limits. Written as absolute milliseconds, the limits failed on slow hosted runners and loaded machines for reasons
 * unrelated to the change under test (2026-12-04: a briefing at 1,610 ms of child CPU against 1,500 on Windows CI, the
 * hook's 100 ms budget at 108-232 ms beside a loaded suite, children over their wall timeout on macOS).
 *
 * The pattern of hostile-repository.test.ts (PR #127) measures the same operation on a small input in the same process.
 * Where a test has no small input of its own, the baseline here is a fixed calibration workload (string building,
 * regular expressions, JSON, sorting: the kind of work the measured code does) timed on the same machine, in the same
 * process, at the moment of the assertion. A limit is the limit written in the test (what a fast unloaded machine
 * needs, with the test's own margin) times how much slower this machine runs the calibration than the reference
 * machine, never less than 1x and at most MAX_FACTOR, so a planted quadratic still fails and a hang is still caught.
 */
import { expect } from "vitest";

/**
 * The calibration workload's median wall time on the reference machine, the one most of these limits were written on
 * (a 16-thread Windows desktop, Node 22.16; 2026-12-04, 15 medians of 5 runs at 82% machine load: 32-41 ms), rounded
 * down: a machine as fast gets the written limits, a slower or busier one proportionally more.
 */
export const REFERENCE_MS = 30;
/** The largest slowdown a limit is scaled by: beyond it, a cost is a blow-up or a hang, whatever the machine. */
export const MAX_FACTOR = 8;

let sink = 0;

/** The calibration workload: a fixed amount of string, regular-expression, JSON and array work. */
export function calibrationWork(): void {
  let acc = 0;
  for (let round = 0; round < 6; round++) {
    const lines: string[] = [];
    for (let i = 0; i < 2000; i++) lines.push(`pkg-${i}@${i % 7}.${i % 13}.${i % 3} "dep-${(i * 7919) % 1000}": "^${i % 9}.0.0"`);
    const text = lines.join("\n");
    for (const m of text.matchAll(/"([a-z]+-\d+)": "\^(\d+)\.0\.0"/g)) acc += m[1].length + Number(m[2]);
    const parsed = JSON.parse(JSON.stringify(lines.map((l, i) => ({ l, i, s: l.split("@") }))));
    acc += parsed.length;
    acc += lines.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).length;
    acc += text.replace(/\d+/g, "#").length;
  }
  sink += acc;
}

/** Median wall time of `runs` calibration runs, in ms. */
export function calibrationMs(runs = 5): number {
  const times: number[] = [];
  calibrationWork(); // warm: the first run includes the compile
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    calibrationWork();
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
}

/** How much slower this machine is now than the reference: at least 1, at most MAX_FACTOR. */
export function speedFactor(): number {
  const factor = calibrationMs() / REFERENCE_MS;
  return Math.min(MAX_FACTOR, Math.max(1, factor));
}

/** `limitMs` for this machine now (see the module comment). */
export function scaledLimit(limitMs: number): { limit: number; factor: number } {
  const factor = speedFactor();
  return { limit: limitMs * factor, factor };
}

/**
 * Asserts `measuredMs` is under `limitMs` scaled to this machine. The calibration runs right after the measurement,
 * so both see the same load. The message names the measured cost, the written limit, the factor and the hang guard.
 */
export function expectUnderScaled(measuredMs: number, limitMs: number, what = "cost"): void {
  const { limit, factor } = scaledLimit(limitMs);
  expect(
    measuredMs,
    `${what}: ${measuredMs.toFixed(0)} ms against ${limitMs} ms x ${factor.toFixed(2)} (this machine against the reference, calibrated now; never more than ${limitMs * MAX_FACTOR} ms)`,
  ).toBeLessThan(limit);
}

/** Keeps the calibration's result observable, so it is not optimised away. */
export const _sink = (): number => sink;
