// SPDX-License-Identifier: Apache-2.0
/**
 * Where cargo is not started, in the layouts the rule of a1227-cargo4-home did not know, and what the scan says of each
 * (reviews F6 and F7 of 2026-12-28). A program is not at stake in the test: the rule is asked, with a disk of its own, so
 * each row holds on every system and in both path grammars.
 */
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { CARGO_HOME_IN_PROJECT, CARGO_HOME_IS_PROJECT, CARGO_PROJECT_IN_HOME, CARGO_REPOSITORY_NOT_KNOWN, cargoPlaceInside, cargoPlaceProblem, MAX_REPOSITORY_FOLDERS } from "../live/cargo-platform.js";

/** `repos`: the folders that hold a `.git`, "" for a folder, else the text of the file. Paths are POSIX; on Windows they are on C:. */
const asked = (platform: NodeJS.Platform, repos: Record<string, string>, at: { project: string; home: string; data?: string; env?: NodeJS.ProcessEnv; links?: Record<string, string> }) => {
  const win = platform === "win32";
  const p = win ? path.win32 : path.posix;
  const own = (file: string) => (win ? `C:${file.replaceAll("/", "\\")}` : file);
  const git = new Map(Object.entries(repos).map(([folder, text]) => [p.join(own(folder), ".git"), text]));
  // No path on another machine is asked about: resolving one would open it.
  const real = (file: string) => {
    if (/^[\\/]{2}/.test(file)) throw new Error(`asked about ${file}`);
    // `links`: a folder, and where it really is.
    for (const [link, to] of Object.entries(at.links ?? {})) if (file === own(link) || file.startsWith(own(link) + p.sep)) return own(to) + file.slice(own(link).length);
    return file;
  };
  const disk = { real, exists: (file: string) => git.has(file), text: (file: string) => git.get(file) || null };
  return cargoPlaceProblem(own(at.project), { HOME: own(at.home), USERPROFILE: own(at.home), ...at.env }, platform, own(at.data ?? `${at.home}/.local/share/4da-mcp/cargo-resolve`), disk);
};
const IN_DATA = cargoPlaceInside("the folder it would run in (in this server's data folder)", "FOURDA_MCP_HOME");

describe.each(["win32", "linux"] as const)("read as on %s", (platform) => {
  const ask = asked.bind(null, platform);

  it("a home inside an outer repository, the project a clone of its own in it", () => {
    expect(ask({ "/r": "", "/r/svc": "" }, { project: "/r/svc", home: "/r/.home" })).toBe(IN_DATA);
    expect(ask({ "/r": "", "/r/svc": "" }, { project: "/r/svc", home: "/r/.home", data: "/out", env: { CARGO_HOME: "/out/c", RUSTUP_HOME: "/out/r" } })).toBeNull();
    // A home kept in git itself is the user's own beside a project that has its own repository.
    expect(ask({ "/h": "", "/h/p": "" }, { project: "/h/p", home: "/h" })).toBeNull();
  });

  it("a linked worktree and a submodule: the main checkout is around them", () => {
    const text = platform === "win32" ? "gitdir: C:/main/.git/worktrees/w\n" : "gitdir: /main/.git/worktrees/w\n";
    expect(ask({ "/wt": text }, { project: "/wt/a", home: "/h", data: "/main/.data" })).toBe(IN_DATA);
    expect(ask({ "/wt": text }, { project: "/wt/a", home: "/h" })).toBeNull();
    expect(ask({ "/wt": text }, { project: "/wt/a", home: "/main" })).toBe(CARGO_PROJECT_IN_HOME);
    // By the text alone: the outer repository is not asked for.
    expect(ask({ "/o/sub": "gitdir: ../.git/modules/sub\n" }, { project: "/o/sub", home: "/h", data: "/o/.data" })).toBe(IN_DATA);
    // A repository kept elsewhere has no checkout beside it, and a text that names another machine names nothing.
    expect(ask({ "/wt": "gitdir: /srv/x.git/worktrees/w\n" }, { project: "/wt", home: "/h", data: "/srv/.data" })).toBeNull();
    if (platform === "win32") expect(ask({ "/wt": "gitdir: //192.0.2.96/s/.git/worktrees/w\n" }, { project: "/wt", home: "/h" })).toBeNull();
  });

  it("a worktree whose `.git` names the main checkout through a link (review G5)", () => {
    const text = platform === "win32" ? "gitdir: C:/lnk/.git/worktrees/w\n" : "gitdir: /lnk/.git/worktrees/w\n";
    const at = { project: "/wt/a", home: "/h", links: { "/lnk": "/main" } };
    expect(ask({ "/wt": text }, { ...at, data: "/main/.data" })).toBe(IN_DATA);
    expect(ask({ "/wt": text }, { ...at, data: "/lnk/.data" })).toBe(IN_DATA);
    expect(ask({ "/wt": text }, { ...at, home: "/main" })).toBe(CARGO_PROJECT_IN_HOME);
    expect(ask({ "/wt": text }, at)).toBeNull();
  });

  it("a repository many folders up is found, and past the bound the answer is not known", () => {
    const deep = (folders: number) => `/app${"/a".repeat(folders)}`;
    expect(ask({ "/app": "" }, { project: deep(MAX_REPOSITORY_FOLDERS - 2), home: "/h", data: "/app/.data" })).toBe(IN_DATA);
    expect(ask({ "/app": "" }, { project: deep(MAX_REPOSITORY_FOLDERS - 2), home: "/h" })).toBeNull();
    expect(ask({ "/app": "" }, { project: deep(MAX_REPOSITORY_FOLDERS - 1), home: "/h" })).toBe(CARGO_REPOSITORY_NOT_KNOWN);
    expect(CARGO_REPOSITORY_NOT_KNOWN).toContain("more than 128 folders deep");
  });

  it("a relative CARGO_HOME is taken from the folder cargo runs in", () => {
    const at = { project: "/r/svc", home: "/h", data: "/r-data/x" };
    expect(ask({ "/r": "" }, { ...at, env: { CARGO_HOME: "../../r/c" } })).toBe(cargoPlaceInside("CARGO_HOME", "CARGO_HOME"));
    expect(ask({ "/r": "" }, { ...at, env: { RUSTUP_HOME: "../../r/c" } })).toBe(cargoPlaceInside("RUSTUP_HOME", "RUSTUP_HOME"));
    expect(ask({ "/r": "" }, { ...at, env: { CARGO_HOME: "../c" } })).toBeNull();
  });

  it("each layout of the home has its own reason (F7)", () => {
    expect(ask({ "/r": "" }, { project: "/r", home: "/r" })).toBe(CARGO_HOME_IS_PROJECT);
    expect(ask({ "/r": "" }, { project: "/r", home: "/r/.home" })).toBe(CARGO_HOME_IN_PROJECT);
    expect(ask({ "/r": "" }, { project: "/r/svc", home: "/r" })).toBe(CARGO_PROJECT_IN_HOME);
    const said = [CARGO_HOME_IS_PROJECT, CARGO_HOME_IN_PROJECT, CARGO_PROJECT_IN_HOME].map((why) => /not run: (.*?), /.exec(why)?.[1]);
    expect(said).toEqual(["this project is your home folder", "your home folder is inside this project", "this project is part of the repository your home folder is kept in"]);
  });
});
