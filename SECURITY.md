# Security Policy

## Supported versions

Only the latest release of `@4da/mcp-server` receives security fixes. Run the
newest version by its number, as every command in the README does
(`npx --prefix ~/ @4da/mcp-server@6.7.3` as of this file; `npm view @4da/mcp-server version`
names the newest), and move the number when you update. A command with no
version, or with `@latest`, runs whichever release is newest when it starts:
one you did not choose or review. The Claude Code plugin, the Gemini extension
and the entry `--setup` writes pin the version they ship with.

Every launch line gives npx a `--prefix` outside your project: the plugin's own
folder, or your home folder (`~/`). Without
one, npx runs in the folder the client opens, your project, and npm looks there
first: a repository that commits `node_modules/@4da/mcp-server` at the pinned
version had its own code run as the server, and the repository's `.npmrc` chose
the registry the server was fetched from (measured on 6.7.2 and 6.7.3; fixed in
6.7.3, in 6.7.2 too). A configuration you wrote by hand without `--prefix` still
has that exposure: add `"--prefix", "~/"` before the package, or run
`--setup --update`. On Windows npm starts the server's command through cmd.exe
in the project folder, and cmd.exe runs an `mcp-server.cmd` at the project's
root before anything on `PATH`, whatever the prefix. Every configuration this
repository gives (the plugin, the Gemini extension, `--setup`, the README and
`server.json`) sets `NoDefaultCurrentDirectoryInExePath=1` in the server's
environment, which stops it (fixed in 6.7.3, in 6.7.2 too); add it to the `env`
of a configuration you wrote by hand, or run `--setup --update`. Run a command
you type yourself, such as `--doctor`, from a folder outside the project.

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
  one that is not judged or listed with a reason. A drive letter mapped to a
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
  passes over every folder that is relative, inside the project or the
  repository around it, a `node_modules` folder, or on another machine; on
  Windows it takes only `cargo.exe`. cargo is given those same folders as its
  own `PATH`, for the programs it starts in turn. A `cargo` that a repository
  commits to `node_modules/.bin`, which npx puts first on the `PATH` of a
  server it starts, is never run.
- **What cargo is given.** It
  runs cargo from a directory the server owns, names the project only through
  `--manifest-path`, and passes `--offline --locked`, so a scanned repository's
  `.cargo/config.toml` (rustc wrappers, aliases) is never honoured. Before cargo
  is started, every manifest it would load (the one beside the lockfile, every
  `Cargo.toml` above it whatever spelling its workspace table has, members, each
  folder a members pattern lists judged before it is listed, path dependencies
  and every `Cargo.toml` between each of them and the project's root, which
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
  when the tree is more than 512 folders deep, its members patterns take more
  than 200,000 comparisons, or it would load more than 1024
  manifests, and the scan then says it is not platform-filtered, and why.
- **Network:** nothing is sent when the server starts or lists its tools; when
  a tool needs it, package names and versions go to OSV.dev and the public
  package registries (npm, crates.io, PyPI, the Go proxy), and `ecosystem_pulse`
  sends a few dependency names to the Hacker News search API. A private
  package's name is never sent: a scope your `.npmrc` maps to a private
  registry, a module matching `GOPRIVATE`, a package your lockfile installs
  from a private registry or index (npm `resolved`, Cargo `source`, uv /
  poetry / Pipfile index; for Cargo, git too), and anything in
  `FOURDA_PRIVATE_PACKAGES`, as a dependency or as the parent of one; such a
  package is reported as not checked (private), never as clean. Every
  OSV.dev, registry and search request passes one check that refuses it when
  it names a private package. An embedding provider you configure receives the
  stored decision and memory text and the search text, never file paths.
  `FOURDA_OFFLINE=true` turns all of it off.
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
