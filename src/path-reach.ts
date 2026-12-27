// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a path, as Windows would open it, leaves this machine or names a device: decided from
 * the TEXT alone, before anything is opened. This module touches nothing.
 *
 * Opening `\\host\share\x` makes Windows connect to that host over SMB (ports 445 and 139) and
 * sign in with the user's NTLM credentials: the host receives the sign-in (hash capture or relay)
 * and the call blocks about 24 s when nothing answers. The server refused `project_path:
 * "\\host\share\x"` from its text, but five other spellings of the same thing passed that check
 * and were opened (audit 2026-12-22, S2), and three other ways in never asked it: a
 * `pip install -r \\host\share\req.txt` in a what_should_i_know task (S1), a directory link in the
 * repository whose target is a share (S6), and a Cargo.toml path dependency on a share, opened by
 * the `cargo tree` child (S3). Every one of those now asks windowsPathReach first.
 *
 * The grammar it decides on (Microsoft, "File path formats on Windows systems" and "Naming Files,
 * Paths, and Namespaces"; ntdll's RtlDetermineDosPathNameType_U). S is "\" or "/": Windows reads
 * "/" as "\" in every form, and two leading separators of any kind (`\\`, `//`, `\/`, `/\`) start
 * a UNC or device path. Each production, and what windowsPathReach answers for it:
 *
 *   P1  drive absolute     X: S rest                        `C:\x`              local
 *   P2  drive relative     X: rest                          `C:x`               local (the drive's current folder)
 *   P3  rooted             S rest  (no second S)            `\x`                local (the current drive's root)
 *   P4  relative           rest                             `x\y`, `.\x`        local
 *   P5  UNC                S S host [S share [S rest]]      `\\h\s`, `//h/s`, `\/h\s`, `\\\h\s`
 *                          A run of separators after the first two is one (Windows collapses it), so
 *                          `\\\h\s` is `\\h\s`. host is a NetBIOS name, a DNS name, an IPv4 address,
 *                          an `ipv6-literal.net` name, or a WebDAV form (`h@SSL`, `h@8443`,
 *                          `h@SSL@8443`, which the WebClient service opens over HTTP(S) and signs in
 *                          to): network, unless host is this machine (THIS_MACHINE below, or
 *                          COMPUTERNAME) with no `@`, and no later component is only dots and blanks
 *                          (`\\localhost\..\h\s`: what normalisation makes of it is not this text).
 *   P6  local device       S S "." S rest | S S "?" S rest  `\\.\x`, `\\?\x`, `//./x`, `//?/x`
 *                          rest, after any further separators (`\\?\\UNC\h` reached `\??\\UNC\h`):
 *                          P6a  X: S rest               `\\?\C:\x`, `\\.\C:\x`           local
 *                          P6b  Volume{GUID} S rest     `\\?\Volume{...}\x`              local
 *                          P6c  UNC S host S ...        `\\?\UNC\h\s`, `\\.\UNC\h\s`     as P5's host
 *                          P6d  anything else: `X:` alone (the volume itself), `Volume{GUID}` alone,
 *                               `GLOBALROOT\Device\Mup\h\s` (the network redirector),
 *                               `pipe\x`, `mailslot\x`, `PhysicalDrive0`, `HarddiskVolume1`, `CON`,
 *                               any other object name                                      device
 *                          A component of only dots and blanks after the prefix: device (Windows
 *                          normalises `\\.\` paths up to the prefix, so `\\.\C:\..\UNC\h\s` is
 *                          `\\.\UNC\h\s`).
 *   P7  device root        S S "." | S S "?"  (nothing after)                                   device
 *   P8  NT object path     S "??" S rest                    `\??\C:\x`, `\??\UNC\h\s`: as `\\?\` rest (P6):
 *                          `\??\` is the object directory `\\?\` names (ntdll passes it to the object manager
 *                          unchanged; Rust's std hands it to CreateFileW as is), so `\??\C:\x` and
 *                          `\??\Volume{GUID}\x` are local, `\??\UNC\h\s` is h's, anything else a device
 *   P9  DOS device name    a component whose name before its first "." or ":", without trailing
 *                          blanks, is CON PRN AUX NUL COM0-9 COM¹²³ LPT0-9 LPT¹²³ CONIN$ CONOUT$ (any
 *                          case), in P1 to P4 and P6a/P6b: `C:\x\con.txt`, `nul`, `C:com1`     device
 *
 * The text is judged as given and with its leading and trailing blanks removed (a caller may trim
 * it): if either form leaves the machine or names a device, the answer says so.
 *
 * This machine: loopback (`localhost`, `127.0.0.1`, `::1`) and WSL's own file server (`wsl$`,
 * `wsl.localhost`) and the computer's own name stay local, as project_path allowed them before, except
 * their `pipe`, `mailslot` and `ipc$` shares, which are devices (`\\localhost\pipe\x` is `\\.\pipe\x`):
 * `\\localhost\c$\src` is served by this machine's own SMB server over loopback, and nothing leaves
 * the machine (systemDirectoryProblem judges an administrative share as the drive path it shares).
 * `?` and `.` are no hosts: `\\?\` and `\\.\` are the device namespace (P6), which reaches the
 * network redirector and every device, and are judged by P6.
 *
 * Not decidable from text: a drive letter mapped to a network share (`Z:\`) is local here. It is
 * the user's own mapping to a server they chose, not a host a repository or an argument names.
 *
 * On POSIX two leading slashes name a local path (pathReach answers local there for every text).
 */

export type PathReach =
  /** Opening it stays on this machine (or on a drive the user mapped: not decidable from text). */
  | { kind: "local" }
  /** It names another machine: opening it connects there and signs in. `host` as written ("" when none is given). */
  | { kind: "network"; host: string }
  /** It names a device, a pipe or an object of the Windows device namespace (which also reaches the network redirector). */
  | { kind: "device"; name: string };

const LOCAL: PathReach = { kind: "local" };

/** UNC hosts that are this machine (P5): loopback and WSL's own file server. COMPUTERNAME is added by the caller. */
const THIS_MACHINE = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "wsl$", "wsl.localhost"]);

/**
 * P9: the legacy DOS device names. COM and LPT from 1 (and the superscript digits): Windows opens `com0` and `lpt0` as
 * ordinary files and folders (measured on Windows 10: `echo > com0.json` writes a file, `com1.json` is the device), and a
 * project in a folder named `com0` was refused whole (review D, D5).
 */
const DOS_DEVICE = /^(?:con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3]|conin\$|conout\$)$/i;

/** P6b: a volume's GUID name. */
const VOLUME_GUID = /^volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/i;

const isSep = (c: string | undefined): boolean => c === "\\" || c === "/";

/*
 * Every expression here reads a component once, however long it is. `[ ]+$` and `[. ]+$` were tried from every blank of
 * a run that does not end the component: 40,000 blanks in one value of a .cargo/config.toml, a go.work or a
 * package.json's workspaces held the server for 11 s (the sweep of long lines, 2026-12-28; not in 6.7.2). The
 * lookbehind lets a run be tried from its first character only.
 */

/** A component Windows may read as `.` or `..` after normalisation (it drops a segment's trailing period and blanks). */
const dotsOnly = (component: string): boolean => component.includes(".") && /^[. ]*$/.test(component);

/** P9 over every component of a path of P1 to P4 or P6a/P6b (`text` without its device prefix). */
function dosDevice(text: string): PathReach | null {
  const components = text.replace(/^[A-Za-z]:/, "").split(/[\\/]+/);
  for (const component of components) {
    const name = component.split(/[.:]/)[0].replace(/(?<! ) +$/, "");
    if (DOS_DEVICE.test(name)) return { kind: "device", name: component };
  }
  return null;
}

/**
 * Shares of this machine that are no folder: `\\localhost\pipe\x` is the named pipe `\\.\pipe\x` (reached through
 * IPC$ over loopback), `mailslot` a mailslot, `ipc$` the pipe share itself. A path stat calls one a regular file of
 * size 0; the descriptor's fstat does not; a read blocks for ever (audit 2026-12-22, review B, B5).
 */
const THIS_MACHINE_DEVICE_SHARES = new Set(["pipe", "mailslot", "ipc$"]);

/** P5 (and P6c): `rest` is what follows the leading separators: `host[\share[\...]]`. */
function uncReach(rest: string, ownHost: string | undefined): PathReach {
  const components = rest.split(/[\\/]+/);
  const host = components[0];
  if (host === "") return { kind: "network", host: "" };
  const lower = host.toLowerCase();
  const own = ownHost !== undefined && ownHost.trim() !== "" && lower === ownHost.trim().toLowerCase();
  // A WebDAV form (`localhost@8443`) is no name of this machine: the WebClient signs in to whatever listens there.
  const thisMachine = THIS_MACHINE.has(lower) || own;
  if (!thisMachine || components.slice(1).some(dotsOnly)) return { kind: "network", host };
  // Windows drops a component's trailing dots and blanks: `\\localhost\pipe.\x` is the pipe share too.
  const share = (components[1] ?? "").replace(/(?<![. ])[. ]+$/, "").toLowerCase();
  if (THIS_MACHINE_DEVICE_SHARES.has(share)) return { kind: "device", name: components[1] };
  return LOCAL;
}

/** P6: `rest` is what follows `\\.\` or `\\?\`. */
function deviceNamespaceReach(rest: string, ownHost: string | undefined): PathReach {
  const text = rest.replace(/^[\\/]+/, "");
  const components = text.split(/[\\/]+/);
  const first = components[0];
  const more = text.length > first.length;
  if (components.some(dotsOnly)) return { kind: "device", name: first };
  if (more && /^[A-Za-z]:$/.test(first)) return dosDevice(text.slice(first.length)) ?? LOCAL;
  if (more && VOLUME_GUID.test(first)) return dosDevice(text.slice(first.length)) ?? LOCAL;
  if (more && first.toUpperCase() === "UNC") return uncReach(text.slice(first.length).replace(/^[\\/]+/, ""), ownHost);
  return { kind: "device", name: first };
}

function reachOf(text: string, ownHost: string | undefined): PathReach {
  // P8: an NT object-manager path. `\??\` is the DOS device directory `\\?\` names, so `\??\C:\x`, `\??\Volume{GUID}\x`
  // and `\??\UNC\h\s` are judged as their `\\?\` forms (P6a, P6b, P6c): readlink gives a link made to
  // `\\?\Volume{GUID}\x` back as `\??\Volume{GUID}\x` (review B, O1: every such link refused a whole project). Any other
  // `\??\` text is a device, as P6d.
  if (/^[\\/]\?\?(?:[\\/]|$)/.test(text)) return text.length <= 4 ? { kind: "device", name: "\\??\\" } : deviceNamespaceReach(text.slice(4), ownHost);
  if (isSep(text[0]) && isSep(text[1])) {
    const c = text[2];
    if (c === "." || c === "?") {
      if (text.length === 3) return { kind: "device", name: text }; // P7
      if (isSep(text[3])) return deviceNamespaceReach(text.slice(4), ownHost); // P6
    }
    return uncReach(text.replace(/^[\\/]+/, ""), ownHost); // P5 (`\\.x` and `\\?x` are hosts named `.x` and `?x`)
  }
  return dosDevice(text) ?? LOCAL; // P1 to P4
}

/**
 * Where `text` leads when Windows opens it, from the text alone (the grammar above). Pure: it runs
 * on every platform, and opens nothing. `ownHost` is this computer's name (COMPUTERNAME).
 */
export function windowsPathReach(text: string, ownHost?: string): PathReach {
  const forms = new Set([text, text.trim()]);
  for (const form of forms) {
    const reach = reachOf(form, ownHost);
    if (reach.kind !== "local") return reach;
  }
  return LOCAL;
}

/** Tests only: judge as on this platform instead of the host's, so Linux and macOS runs exercise the Windows rule too. */
let platformForTests: NodeJS.Platform | null = null;
export function setPathReachPlatformForTests(platform: NodeJS.Platform | null): void {
  platformForTests = platform;
}

/** The platform whose path grammar pathReach judges by: the host's, or the one a test set. */
export function pathReachPlatform(): NodeJS.Platform {
  return platformForTests ?? process.platform;
}

/**
 * windowsPathReach on Windows (this computer's name from `env`, default the server's environment);
 * local everywhere else, where two leading slashes name a local path.
 */
export function pathReach(text: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): PathReach {
  if ((options.platform ?? platformForTests ?? process.platform) !== "win32") return LOCAL;
  return windowsPathReach(text, (options.env ?? process.env).COMPUTERNAME);
}

/** True when opening `text` would leave this machine or open a device (pathReach is not local). */
export function leavesMachine(text: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): boolean {
  return pathReach(text, options).kind !== "local";
}

/**
 * Why a path is not opened, completing a sentence that starts with the path: `"<path>" <this>`.
 * Null for a local path.
 */
export function notOpenedWords(reach: PathReach): string | null {
  if (reach.kind === "network") {
    return "is a network path on another machine, so it is not opened: reading it would sign in to that machine with your Windows credentials";
  }
  if (reach.kind === "device") {
    return "is a Windows device-namespace path (it can name a device, a pipe or another machine), so it is not opened";
  }
  return null;
}
