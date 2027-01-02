# Security Policy

## Supported versions

Only the latest release of `@4da/mcp-server` receives security fixes. Run the
newest version by its number, as every command in the README does
(`npx --prefix ~/ @4da/mcp-server@6.7.3` as of this file; `npm view @4da/mcp-server version`
names the newest), and move the number when you update. A command with no
version, or with `@latest`, runs whichever release is newest when it starts:
one you did not choose or review. The Claude Code plugin, the Gemini extension
and the entry `--setup` writes pin the version they ship with.

## What a repository you open can do to the start of the server

A client starts a server in the folder it opens, and npx takes the programs it
runs from the folder it is started in. The Claude Code plugin, the Gemini
extension and the entry `--setup` writes start npx from a folder of their own
(`launch.mjs`) and tell the server the project in `FOURDA_PROJECT_DIR`. The launcher
also leaves relative folders, `node_modules` folders and folders of the
repository around the project off the `PATH` it passes to npx, and `--setup`
refuses to put it inside the project it is run in. A cloned
repository's `node_modules/.bin`, `.npmrc`, `node_modules/@4da/mcp-server` and
`mcp-server.cmd` did not run as the server there, nor open a network share
(measured on Windows and Linux, npm 10, 11 and 12; not on macOS). Against
6.7.2 each of them did.

**A bare `npx ... @4da/mcp-server` line is still exposed** when it is started
inside a repository: the lines in the README, `server.json`, an entry an earlier
release's `--setup` wrote. With `--prefix ~/` and
`NoDefaultCurrentDirectoryInExePath=1`, as this repository writes them, the
committed package, the project's `registry=` and an `mcp-server.cmd` are kept
out. A `node_modules/.bin/node` committed to the repository still runs as the
server, and on Windows its `.npmrc` can still name the npm that runs or a
network share npm connects to, with your Windows sign-in. No npx option closes
that. Use the plugin, or run `--setup --update`, which replaces such an entry.
Type a command such as `--setup` or `--doctor` in a folder outside any project.

**On Windows, some clients look the first program of a command up in the
project's folder before `PATH`.** There a `node.exe` or `node.cmd` (for a bare
npx line, an `npx.cmd`) at the repository's root runs in place of the real one,
for this server as for any other. `--setup` writes the absolute path of
`node.exe`, which is looked up nowhere, and refuses one inside the project it is
run in. The Gemini extension starts its server in its own folder. Neither file
ran with either (measured with cmd.exe, cross-spawn, Node.js's own `spawn` and
Gemini CLI 0.74.1). The plugin says `node`; Claude Code 2.1.358 ran neither
file. A `node` entry you wrote by hand has that exposure in such a client: name
`node.exe` by its path. Cursor, VS Code, Windsurf, Devin and Claude Desktop were
not tried against a hostile repository.

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.** Report it
privately, through either channel:

- **GitHub private vulnerability reporting:** this repository's **Security**
  tab, **Report a vulnerability**.
- **Email:** **security@4da.ai**

Include what you found, how to reproduce it, and the impact you see (for
example code execution through a scanned repository, data leaving the machine,
or an `--http` auth bypass). We acknowledge within 48 hours and triage within
five business days.

## What the server does that matters for security

- **It reads your project.** Lockfiles, manifests and source files (for
  `upgrade_impact`'s call-site scan) are read locally. Source code and file
  paths never leave the machine. It opens no path on another machine and no
  device or pipe that a tool argument (`project_path`), a task (`pip install -r
  ...`) or a file of the project names, in any spelling (UNC, `\\?\UNC\`,
  `\\.\UNC\`, `\\?\GLOBALROOT\`, `\??\UNC\`, WebDAV, a Windows device path, this
  machine's `\\localhost\pipe\...`), and it follows no link whose target is one,
  wherever the link sits in the project, inside `node_modules`, `.venv`,
  `vendor`, `.yarn` and the other folders it does not scan included: opening one
  would make Windows sign in to that machine with your credentials, or block on
  the pipe. Every file and folder of a project is opened through one judged
  reader, which judges the path's text and every link on the way first and reads
  a file through its descriptor only when that says it is a regular file; a test
  lists every raw filesystem and child-process call of the server and fails on
  one that is not judged or listed with a reason. The judging and the opening
  are two steps: a link that a program already running on your machine replaces
  between them is followed, and such a program can open the path itself. A
  drive letter mapped to a
  network share cannot be told from a local drive by its name and is read like
  one.
- **It runs `cargo tree`** to tell which crates a host actually compiles; on
  Windows only when `FOURDA_CARGO_TREE=on` is set in its environment. cargo
  opens the paths a repository's manifests and lockfile name, and on Windows a
  path on another machine is a sign-in to that machine with your credentials.
  The server judges those paths first (below), and independent reviews of that
  judging with real cargo kept finding one more path it had missed, so on
  Windows the default does not rest on it: without the variable cargo is not
  started, every crate in the lockfile counts as built on the host, and the
  scan says that it is not platform-filtered and why. Turn it on for
  repositories you trust.
- **The cargo it starts is one it found itself.** It looks through `PATH` and
  passes over every folder that is relative, inside the project or a
  repository around it, a `node_modules` folder, or on another machine; on
  Windows it takes only `cargo.exe`. cargo is given those same folders as its
  own `PATH`, for the programs it starts in turn. A `cargo` that a repository
  commits to `node_modules/.bin`, which npx puts first on the `PATH` of a
  server it starts, is never run.
- **Where it does not start cargo at all.** cargo takes its configuration from
  the folder it runs in and every folder above it, and from `CARGO_HOME`, and a
  `.cargo/config.toml` can name a program that cargo runs; rustup takes a
  `rust-toolchain.toml` the same way, and its toolchains from `RUSTUP_HOME`.
  The server runs cargo in its own data folder, which is in your home folder
  unless `FOURDA_MCP_HOME` moves it. So cargo is not started where the home
  folder may be the repository (the project is the home folder or one above it,
  or is in a home folder kept in git and has no repository of its own, as with
  `HOME=/app` in a container), nor where the data folder, `CARGO_HOME` or
  `RUSTUP_HOME` is in a repository around the project (one around both the
  project and your home folder, and the main checkout of a linked worktree or a
  submodule, included), nor where more than 128 folders lie above the project, so
  that this is not known; the scan then says that
  it is not platform-filtered, and why. A repository is known by its `.git`: a
  home folder that is a copy of one without it cannot be told from an ordinary
  home, and cargo reads the `.cargo/config.toml` such a copy holds. Where you
  run the server that way, set `FOURDA_CARGO_TREE=off`.
- **What cargo is given.** It
  runs cargo from a directory the server owns, names the project only through
  `--manifest-path`, and passes `--offline --locked`, so the `.cargo/config.toml`
  (rustc wrappers, aliases) of a scanned repository is not above it and is not
  read, but for the copy without a `.git` named above. Before cargo
  is started, every manifest it would load (the one beside the lockfile, every
  `Cargo.toml` above it whatever spelling its workspace table has, members, their
  patterns expanded as cargo expands them, each folder a pattern lists judged
  before it is listed and each folder it ends at held to the project, path
  dependencies and every `Cargo.toml` between each of them and the project's root, which
  cargo opens to find the workspace a dependency inherits from, `[patch]` and
  `[replace]`) is read; cargo is not started when one of them
  names a network path, a device path, an absolute path or a path outside the
  project, or one through a link that is not followed (a manifest above the
  repository that declares no workspace, which is yours and not the
  repository's, is refused only for a network or device path; one that may
  declare a workspace is judged as the project's root, members included,
  since cargo takes it as the root when no `.git` is between, as in an
  archive or a submodule), or when a package (under `[package]` or its old
  name `[project]`), the ones above the project included, holds a link to a
  network path or a device where cargo itself looks (`src`, `src/bin`,
  `examples`, `tests`, `benches`, `build.rs`, the readme), or when the
  `Cargo.lock` beside a manifest read names a `path+` source (cargo writes
  none itself) or a `file:` URL that leaves the machine, or when a folder a
  members pattern lists holds a link that is not followed, whether the pattern
  matches it or not, or when a workspace sits in a folder whose own path holds
  `*`, `?` or `[` (cargo matches the pattern together with that path), or
  when a target's `name` is a path, or on Windows when a path has a part that
  ends in a dot or a blank (Windows drops it and opens another folder), or
  when the tree is more than 512 folders deep, or when a workspace lists more
  than 2,048 different members patterns, one of more than 4,096 characters or
  512 parts or one cargo itself stops at, or its patterns take more than 200,000
  steps to match (a name compared costs by its length, a look at the disk 160),
  or it would load more than 1024 manifests or names more than 2,048 that are
  not there, and the scan then says it is not platform-filtered, and why. The
  list is of the paths cargo is known to open, no more.
- **Network:** nothing is sent when the server starts or lists its tools; when
  a tool needs it, package names and versions go to OSV.dev and the public
  package registries (npm, crates.io, PyPI, the Go proxy), and `ecosystem_pulse`
  sends a few dependency names to the Hacker News search API. `upgrade_impact`
  also reads the public GitHub repository that a package's registry entry names
  (api.github.com, raw.githubusercontent.com), without credentials unless
  `FOURDA_GITHUB_CHANGELOG=true`; `FOURDA_GITHUB_CHANGELOG=false` turns that off.
  A private package's name is never sent, as far as your machine's configuration
  shows it to be private (the README's "What is not read" and the changelog's
  Known limits name what is not seen): a scope your `.npmrc` maps to a private
  registry, a module matching `GOPRIVATE`, a package your lockfile installs
  from a private registry or index (npm `resolved`, Cargo `source`, uv /
  poetry / Pipfile index; for Cargo, git too), and anything in
  `FOURDA_PRIVATE_PACKAGES`, as a dependency or as the parent of one; such a
  package is reported as not checked (private), never as clean. Every
  OSV.dev, registry and search request passes one check that refuses it when
  it names a private package. An embedding provider you configure receives the
  stored decision and memory text and the search text, never file paths.
  `FOURDA_OFFLINE=true` turns all of it off.
- **The Claude Code plugin's guard hook runs the `node` that Claude Code finds on its
  `PATH`**, so a session started through `npx` or an npm script inside a repository
  has that repository's `node_modules/.bin` first, and a `node` there runs in the
  hook's place: start Claude Code from a plain shell.
- **`--http`** binds to `127.0.0.1` with a DNS-rebinding `Host` check. On that
  loopback bind no token is asked for unless `MCP_AUTH_REQUIRED` is set, so any
  program on this machine, under any user account, can call every tool (a web
  page cannot: the `Host` and `Origin` checks refuse it); on a shared machine set
  `MCP_AUTH_SECRET` and `MCP_AUTH_REQUIRED=1`, or use stdio, the default. A
  non-loopback bind is refused unless `MCP_AUTH_SECRET` is set, and every
  request then needs an HMAC-signed bearer token.
- **Releases** are published from this repository's `release.yml` through npm
  trusted publishing, with a provenance attestation; the package accepts no
  publish tokens. Check a version with `npm audit signatures`.

The 4DA desktop app has its own policy:
[4DA-Systems/4DA/SECURITY.md](https://github.com/4DA-Systems/4DA/blob/main/SECURITY.md).
