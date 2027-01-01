// SPDX-License-Identifier: Apache-2.0
/**
 * The lists of a Cargo.toml are asked for by several readers of one call, a broken one's too: 18 MB that is not TOML was read
 * anew for each of them, and the server answered no ping for 7 s (2027-01-02). Judged on this worker's CPU time, not the clock.
 */
import { describe, expect, it } from "vitest";
import { cargoMembersByLines, memberLists } from "../live/cargo-members.js";

const cpu = (run: () => void): number => {
  const start = process.cpuUsage();
  run();
  const { user, system } = process.cpuUsage(start);
  return user + system;
};
const broken = (mark: string) => `[workspace]\nmembers = [${",".repeat(3_000_000)}]\n${mark}\n`;
const again = (ask: () => void) => () => {
  for (let i = 0; i < 10; i++) ask();
};

describe("one text of a Cargo.toml is read once, whoever asks", () => {
  it("one that is not TOML: refused each time, read the first", () => {
    const text = broken("x");
    const ask = () => expect(() => memberLists(text)).toThrow("TOML");
    const first = cpu(ask);
    expect(cpu(again(ask))).toBeLessThan(first);
  });

  it("its lines, for both lists", () => {
    const text = `${broken("y")}exclude = ["b"]\n`;
    const first = cpu(() => expect(cargoMembersByLines(text)).toEqual([]));
    expect(cpu(again(() => expect(cargoMembersByLines(text, "exclude")).toEqual(["b"])))).toBeLessThan(first);
  });

  it("another text has its own lists, and nobody changes the next one's", () => {
    const [a, b] = ["a", "b"].map((name) => `[workspace]\nmembers = ["${name}", "both"]\n"exclude" = ["not-${name}"]\nx\n`);
    for (let i = 0; i < 2; i++) {
      for (const [text, name] of [[a, "a"], [b, "b"]] as const) {
        const members = cargoMembersByLines(text);
        expect([members, cargoMembersByLines(text, "exclude")]).toEqual([[name, "both"], [`not-${name}`]]);
        members.push("added");
        expect(cargoMembersByLines(text)).toEqual([name, "both"]);
      }
    }
    expect(() => memberLists(a)).toThrow("TOML");
    expect(memberLists('[workspace]\nmembers = ["c"]\n')).toEqual({ members: ["c"], exclude: [] });
    expect(() => memberLists(b)).toThrow("TOML");
    expect(memberLists("[package]\n")).toEqual({ members: [], exclude: [] });
  });
});
