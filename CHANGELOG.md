# Changelog

## 6.7.3 — 2026-12-31

### Behaviour changes to know before upgrading

- **On a host whose clock is off, `dependency_check` answers for the releases whose age is certain on either clock.** 6.7.2 answers `unknown` for every dated release once the registries' answers put the host's clock more than an hour off. That is safe and stricter than the answers require: on a VM or WSL2 clock that fell 5 hours behind after sleep, a release published 400 days ago was `unknown`, and the guard hook held every install until the clock was set. The answers a call already received prove more than that the clock is off. A `Date` header is never later than the moment its answer was sent, so the host's time minus the smallest "host minus `Date`" is a moment that has certainly passed. When two different hosts agree on that moment within the hour, the earlier of the two is used, and a release whose age counted from it is 3 days and 1 hour or more is past the hold whichever clock is right. `release_age` then answers `proceed`, says which way the clock is off and by about how much, and gives the age as a lower bound counted from the registries' time: "at least 400.2 days", `days_at_least` in the signal's value beside `host_clock` and `host_clock_off_by_days`, and never a `days` counted from the host's clock. A `proceed` reason carries that sentence, so the concise answer says the clock is off too. The releases a constraint answer names follow the same rule: one proven past the hold can be the smallest or newest safe pick and the release to pin, one that is not proven is passed over for one that is and listed in `safe.age_unread`, and the note says which picks are past the hold on either clock. Unchanged from 6.7.2: a release not proven past the hold is `unknown` in the same words, never `wait` and never `proceed` (on a host 10 days ahead, a release 10.6 days old by its clock is 0.6 days old); with one host's answers, or two hosts more than an hour apart, nothing is proven and every dated release is `unknown`; a release dated after the host's clock while nothing calls the clock wrong is `unknown`; the release offered outside a range is withheld whenever the clock is off (`outside_age_unread`), because how far back it is has no such proof; the project's own minimum-release-age gate is NOT CHECKED (`held: null`); a near-miss name's age is not stated or judged, and beside such a name the release's age is not judged from the registries' time either, so that item is `unknown` as before (its name check answers `review` on an age it did not judge, where a right clock answers `avoid` for a name under 30 days old that nobody installs). A right clock answers exactly as 6.7.2.
- **A server that holds no answer from the registries asks them for the time before it judges a release's age, and judges none when they do not answer.** The host's clock is checked against the `Date` header of the answers the registries send, so a server process that answers wholly from its local cache has nothing to check it against, and up to 6.7.2 it then believed the host's clock (see Fixed). Now the first `dependency_check` a server process answers from its cache makes two requests of its own: a `HEAD` that names no package to the registry of the call's ecosystem (`registry.npmjs.org/-/ping`, `pypi.org/stats/`, `crates.io/api/v1/site_metadata` or `proxy.golang.org/`) and one to `api.osv.dev/`. `upgrade_planner` and `vulnerability_scan` do the same before they judge a project's own release-age gate. They are made when a call is answered from the cache and no answer read in the last 15 minutes carries the time (a reading stands that long), or the host's clock was set or the machine woke since; a call whose lookups went to the network has the time from them and asks nothing, and nothing is asked under `FOURDA_OFFLINE`. Such a call lists the two hosts in `_meta.sources` and no longer says "Nothing was sent in this call". It adds about half a second to that one call (measured: 440 ms before, 1.1 s after, six items). When the clock reads off and only one host's answer is held, the second host is asked the same way, since two hosts are what prove a time. When none of the hosts answers (the cache is warm and the network is gone), the clock is `unverified`: every dated release answers `unknown` with `host_clock: "unverified"` and no `host_clock_off_by_days`, a constraint's picks are listed in `safe.age_unread`, a near-miss name's age is not judged, the project's release-age gate is NOT CHECKED, and each says the clock could not be checked and to ask again when the registries answer with their time (never "set the host's clock"). An answer that arrives with no `Date` header this server reads is no reading either: measured on 2026-12-21 behind a proxy that intercepts TLS, with the header removed every dated release answers `unknown` (6.7.2 judged its age from the host's clock), and with the header passed on, or 3 hours stale beside its `Age`, the answers equal a direct connection's. 6.7.2 answered such a call from the host's clock: `proceed` or `wait` by an age nobody could check. A host that had its whole wait (4 seconds) and did not answer is asked again after 30 seconds; a request cut short by a call that was nearly out of time is not counted against it.
- **The guard hook counts `proceed` and `review` only from a server at 6.7.3 or later.** 6.7.2 could write a `proceed` to the check ledger for a release still inside the 3-day hold in three cases this release ends: on a host whose clock runs ahead, from a server process that answered from its cache (see Fixed), for a Go release dated by its commit time, and for a release that fixes an advisory affecting `from` when a release past the hold already carries the fix (both below). The hook lets `proceed` through, so its floor moved from 6.7.2 to 6.7.3, as it moved from 6.6.0 to 6.7.2 for the same reason: a `proceed` or `review` line, and a private record, written by 6.7.2 or an older server no longer releases an install or an edit (`avoid` and `wait` still count from any version), and the denial says once that the server is older than the guard needs. The plugin of this release pins the 6.7.3 server, so its hook and its server agree; a check a 6.7.2 server recorded in the last 24 hours has to be made again.
- **A Go release is dated from when the Go proxy first stored it, not from its commit.** The proxy's `.info` gives a version's `Time`, which is the time of the commit its tag names. The author writes that time, and a tag is often cut on a commit days or months old, so up to 6.7.2 such a release was "that old" the moment it appeared and the 3-day hold never applied to it; a commit can also simply be dated in the past. Read from proxy.golang.org on 2026-12-19: of 122 versions of 16 well-known modules, 29 became available more than 3 days after their commit time (github.com/stretchr/testify v1.12.0: 67.7 days; golang.org/x/sys v0.47.0: 7.8; golang.org/x/text v0.14.0: 24), and of 160 tagged versions the proxy first saw in the two days before, 99 had a commit more than 3 days older. Two of those, asked of the published 6.7.2: github.com/apus-run/gala/plugins/registry/memory v0.18.2 answered `proceed`, "published 11.6 days ago", and github.com/cpalau/chirpy-hugo v1.21.0 `proceed`, "19.3 days"; each had been available for 1.9 days. The proxy says when it first stored a version in the `Last-Modified` of its go.mod; it equalled index.golang.org's first-seen time for every version compared and was never earlier than the commit time in the 122. A version's publish time is now the later of the two: those two answer `wait`, "published 1.9 days ago (2026-12-17T00:56:23.000Z, when the Go proxy first stored it; its commit is dated 2026-12-07T08:04:10Z)", with `committed_at` beside `published_at` in the signal. The go.mod read is the one a judged release's requirements already come from, so the release being judged costs no request more; each other release that is dated (the installed `from`, a constraint's candidates) costs one, asked beside its `.info`. A pseudo-version is dated the same way: an untagged module's `latest` is a pseudo-version, and dated by its commit it was as old as its author said the day it appeared. Read on 2026-12-20, 14 pseudo-versions of well-known modules: the newest of each (golang.org/x/exp, google.golang.org/genproto, k8s.io/utils and three more) was stored within 10 minutes of its commit, so for a module people use nothing changes. What to know: the proxy stores a version when someone first asks for it, so a tag or a commit of a module nobody has fetched through the proxy is "published" when first asked for, by this server included, and answers `wait` for 3 days from then, both times said (pinning an old commit that nobody fetched before is held for those 3 days); when the go.mod read that carries the stored time fails, the version has no publish time in that call and `release_age` is `unknown` ("When the Go proxy first stored v1.1.0 could not be read in this call (its commit is dated ..., a time its author wrote), so its age was not judged"); a go.mod answer with no `Last-Modified` (none in 235 reads) leaves the commit time in place. The stored times read on 2026-12-19 were read again a day later: 99 of 99 unchanged.
- **A release under 3 days old is let through the hold only as the fix an advisory record names, and only when nothing settled can take its place: one rule, with or without `from`, whatever range was asked; on PyPI, never.** The 3-day hold had two ways through. With `from`: "unless `to` fixes an advisory affecting `from`; a security fix is not held back", which asked only whether the young release fixes something, not whether an older release does too. Most upgrades of an old popular package leave a version that some advisory affects, so for most of them a release published an hour ago passed the hold, which is the case the hold is for (a compromised publish is caught and pulled in its first days). Asked of the published 6.7.2 on 2026-12-20: `{npm, webpack, from 5.0.0, to 5.114.1}`, published 1.6 days earlier, answered `proceed`, "it fixes GHSA-4vvj-4cpr-p986, GHSA-hc6q-2mpp-qw7j affecting 5.0.0; a security fix is not held back", while 5.113.0, past the hold, fixes both, and the same with `to: "latest"`; `{PyPI, litellm, from 1.40.0, to 1.114.2}`, 1.2 days old, answered `proceed` the same way beside 1.114.0; and for electron 22.0.0 to 45.8.2, wrangler 3.0.0 to 4.176.0 and uv 0.8.0 to 0.14.0 the age check passed likewise. With a constraint, the releases named above an affected `from` were not held at all. With no `from`: a waiver when every release on `to`'s line past the hold had an advisory, which read that line alone. This release first narrowed the two exceptions case by case, and nine independent review rounds each found the young release let through on something whoever holds the package's publish token controls: a settled release judged on its own advisories rather than against the young one; a prerelease with no stand-in; a constraint's range standing in for the line; an advisory with no fix on record that every new release is "outside"; what a settled release holds (one pinning an affected dependency counted as worse, so a new release that drops the dependency was let through); which releases are withdrawn (deprecated, yanked and retracted releases were left out, and the same token withdraws them); any release at or above a record's fixed release (in the days after a maintainer publishes a fix, every later release a stolen token publishes was let through too); a crates.io release list read in part; on PyPI, a file added to the named fix or to a settled release, and a file whose Python requirement no project meets; a named fix the maintainer never published, appearing long after its record; and on PyPI a file the token holder adds to the maintainer's own fix within minutes of its first, which no time window tells from the maintainer's wheels (honest releases spread their files over up to 10 minutes: cryptography 3.3.2, 14 files over 10 minutes; pillow 12.1.1, 91 files over 3 minutes). On npm, crates.io and Go the way through now rests on what that token cannot produce: the advisory database, when each issue was first published, and the publish times of the releases that stay. On PyPI an API token can add files to any existing release and pip installs the file it prefers, so on PyPI no release inside the hold is let through, not even the fix a record names (below). Elsewhere a young release waits unless all four hold:
  - **It is the named fix.** An advisory record of the package has a readable range whose `fixed` event equals it (equal, not "at or above"; with `from`, the range that holds `from`, and the young release above `from`), and the record's issue was first published no more than 7 days before the young release first was. That date is the earliest `published` of the record and of every record in the package's advisory list that shares an id or an alias with it (a GHSA, its PYSEC and GO twins, two records of one CVE). A maintenance notice with no `fixed` event (RustSec "unmaintained") names no fix, dates no issue and links no records. A record that declares such a class and does carry a `fixed` event is read as an advisory record: it names its fix and dates its issue like any other. An undated record never makes its issue fresher, and an issue with no dated record names nothing. A security fix is announced around when it is released, so a release that appears long after its advisory is held like any other ("The record of GHSA-... names 1.2.10 as fixed, but it was published 99.5 days before 1.2.10 was: a release that appears long after its advisory is held like any other."; "...but its issue was first published, as GHSA-..., 399.5 days before 1.0.4 was..." when the date is another record's). That closes a backport fix the maintainer never publishes (ranges [0, 1.2.10) and [2.0.0, 2.0.5), and 1.2.10 published by whoever holds the token long after, beside the settled 2.0.5), also after a later record of the same issue appears (PYSEC-2026-629 and PYSEC-2026-630, published 2026-07-02 for django "1.0", four years after their GHSA records, would otherwise open the window again), and a fix deleted and uploaded again more than a week after its issue's first record. Measured on 545 real fix releases of 24 packages, each ruled 12 hours after its first upload with the records of that day: npm 27 of 171 rulings and crates.io 41 of 69 are let through; PyPI 0 of 474. No other published release equals it in the ecosystem's order (build metadata). A release above the named fix is never let through as one: `{from 1.0.3, to 1.0.5}` beside a fix 1.0.4 published the day before waits, and the answer names 1.0.4 to check ("1.0.4 is 0.9 days old and itself inside the hold: check 1.0.4 with dependency_check before writing it") when a record whose issue was first published within 7 days before 1.0.4 names it and 1.0.4 is not withdrawn.
  - **The facts are whole.** The package's advisory list is complete, and the release list is every published release (a crates.io list read in part is read whole: below). Otherwise it waits, and the answer says what was not shown.
  - **Nothing settled can take its place, withdrawn releases counted.** Every other release on its line or below it on any line (on every line when its line has no release past the hold yet; from `from` up; a prerelease only for a prerelease; deprecated, yanked, unpublished and retracted releases included) that is past the hold, or of an age not known, is affected by an advisory of the package whose record declares the young release clear: the young release lies past a `fixed` event of the record, and no affected range of the record lies between them. A record with one introduced/fixed pair per long-term line (tokio's RUSTSEC-2025-0023: 0.2.5 to 1.38.2, then 1.39.0 to 1.42.1) declares 1.38.2 clear, so a long-term line's own fix can be let through, where it waited with "names no fixed release at or below 1.38.2". Being only outside what a record lists (a `last_affected` bound, an enumerated list, a range that opens above the young release) declares nothing. What a release holds or requires never makes it worse: the publisher chooses what the young release holds.
  - **With no `from`, at least one release beside it is past the hold** (each then worse). A brand-new package's first releases wait.
  - **A wait names a settled release that can take its place** when one is settled, not withdrawn, has nothing unknown and is within the distance an alternative outside a range is offered from (at most one major back and under about 18 months old; the installed release is always the one to keep): "Settled release to write instead: 1.0.3, on 1.0.5's line (1.x), past the 3-day hold with no advisory or affected dependency that 1.0.5 is known to be free of" (`safe.newest` when it is the newest settled release on the line). Otherwise none is named, and the evidence says how many releases hold it back and why: "2 of them were withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes 1.0.4 can do"; "it is more than a major below 1.38.2 or more than 18 months old, too far back to name" ("Settled release to write instead: 0.1.13" was said for a young 1.38.2); "3 of them hold or require an affected dependency that 1.0.3 does not, and what 1.0.3 holds is its publisher's choice, so that makes them no worse". On PyPI, for a project that declares its Python, a release none of whose files supports it is not named (unless the young release has none either), and one whose Python requirement does not read holds the young release back and is never named ("the Python requirement of it does not read, so whether the project's Python installs it is not known").
  - **A release let through says so, with its age, under every verdict:** "1.0.4 was published 0.9 days ago (...), under the 3-day hold, but the record of GHSA-... names it as the fixed release for 1.0.3, and every other release on its line (1.x) or below it, from 1.0.3 up, that is past the hold (1 of them) is affected by an advisory of fixpkg whose record declares 1.0.4 clear (1.0.4 lies past a fixed release it names); a security fix is not held back." Where every record that names it is informational (it declares a class such as "unmaintained" and still carries a `fixed` event), the release is let through all the same and is not called a security fix: "...; the record is informational (it declares no vulnerability), and the release an advisory record names as fixed is not held back." Where the count leaves releases out it says which: "(2 of them, not counting 1 prerelease)". With no `from`: "so no settled release on its line or below it can take its place", `hold_waived: "no_settled_safe_release"` and "Tell the user this version is N days old". On PyPI the fix a record names waits and says so: "1.0.4 was published 0.5 days ago (...), under the 3-day hold. The record of PYSEC-... names it as the fixed release for 1.0.3, and no settled release on its line or below it, from 1.0.3 up, can take its place, but on PyPI no release inside the hold is let through, not even a fix: an upload token can add a file to any release, pip installs the file it prefers, and nothing tells that file from the maintainer's. It clears the hold at ..."; `hold_waived` and "a security fix is not held back" never appear for PyPI. A named fix given a file more than 10 minutes after its first says it is the named fix too, then why it is held: "... The record of PYSEC-... names it as the fixed release for 1.0.3, but a file added to a release is installed like a new release, so it is held until that file is 3 days old, and never let through as a fix." A record's lead is rounded up to a tenth, so one 7.04 days older reads "7.1 days", never the bound, and records beyond the three said are counted dated and undated apart ("1 more record names it so and is older than 1.0.4 by more than 7 days."; "1 more record names it so with no publish date for its issue.").

  Asked again of this release on 2026-12-21, while each was still inside the hold: the webpack, litellm, electron, wrangler and uv upgrades above answer `wait` and name 5.113.0, 1.114.0, 45.8.1, 4.175.0 and 0.13.17, and say which release each advisory's record does name as fixed ("GHSA-4vvj-4cpr-p986 affects 5.0.0 and not 5.114.1, but the release its record names as fixed for 5.0.0 is 5.94.0, not 5.114.1"). Where `fixed_by_this_change` lists an advisory and the young release is not the fix its record names, the reason says which release the record does name ("GHSA-... affects 1.0.3 and not 1.0.5, but the release its record names as fixed for 1.0.3 is 1.0.4, not 1.0.5"), or that it names none. The sentence names at most three records and counts the rest ("2 more advisories that affect 1.0.3 and not 1.0.6 are listed in fixed_by_this_change; none names 1.0.6 as its fixed release."). A constraint answer no longer says "Pin exactly" for a release that is itself inside the hold. `what_should_i_know` names as `safe` what `dependency_check` names to write. `vulnerability_scan` and `upgrade_planner` follow the same rule for the release a yanked crate moves to. What to know: `upgrade_planner` still names the smallest release clear of advisories and does not apply this hold to it. Known limits, stated plainly. On npm, crates.io and Go, whoever holds a package's publish token and publishes the exact version a record names as fixed, at any time before that record's issue is first published or up to 7 days after it, and before the maintainer does, gets that release through: the rule cannot tell their 1.0.4 from the maintainer's, and a release published before its advisory is always fresh. On PyPI nothing inside the hold is let through, so adding a file to the maintainer's fix, deleting and uploading a named fix again, and deleting the settled releases that would hold a young release back let nothing through; deleting releases can still change which settled release an answer names, or leave it naming none. A release published under another npm dist-tag and moved to `latest` after 3 days is past the hold when it is moved (the hold dates a release, not a tag). A Go version requested from the proxy days before it is announced is dated from that first request.
- **On PyPI no release under 3 days old is let through, not even the fix an advisory record names.** Up to 6.7.2 a PyPI upgrade that fixes an advisory affecting `from` passed the hold like any other (above). PyPI differs from npm, crates.io and Go in one thing the hold depends on: an API token can add files to a release that already exists (it cannot delete them), and pip installs the file it prefers. With the maintainer's own named fix published and a token holder's platform wheel added within 10 minutes of its first file, a candidate of this release still answered `proceed`, with and without `from`, and so it did in 422 of 6,000 random PyPI histories; no time window separates that wheel from the maintainer's own. On PyPI a release inside the hold now waits whatever it fixes, and the answer says that it is the fix a record names, why PyPI lets nothing through, and when it clears; a settled release that can take its place is still named. What to know: a real PyPI security fix now waits up to 3 days. Of 474 rulings of real PyPI fix releases, each made 12 hours after the fix's first upload, a candidate of this release let 195 through; all wait now.
- **A PyPI release given a file after its first upload is as young as that file.** A publish token can add a file to any release (a wheel for a platform or Python the release did not have, which pip prefers over the sdist). Up to 6.7.2 a release was dated by its first file: a wheel uploaded today to a release 400 days old answered `proceed`. Read on 2026-12-20, 232 of 2,467 releases of 18 popular packages gained a file more than 3 days after their first (PyYAML 6.0 335 days later, markupsafe 1.1.1 706 days later). A file uploaded more than 10 minutes after the release's first is read as added to it; an sdist and its wheels, uploaded minutes apart as nearly every release's are, change nothing. Such a release is held until that file is 3 days old, however old its first file: "1.0.4 was published 1 day ago (...), and a file was added to it 11 minutes after its first (...): a file added to a release is installed like a new release, so it is held until that file is 3 days old, and never let through as a fix." Beside a young release, a release whose first file is past the hold and that gained a file inside it is never named in its place ("a file was added to it inside the hold, its first file being past it, and installing it now takes that file"). The publish time an answer states is still the first file's, with the added file beside it (`newest_file_at`, `newest_file_days`). A PyPI release with a file whose upload time does not read is not dated. With a readable file inside the hold it waits ("1.0.4 has a file uploaded 0.5 days ago (...), under the 3-day hold, and the upload time PyPI gives for another of its files does not read, so when that file was added is not known: 1.0.4 is held, and when it clears the hold cannot be said."), and a neighbour like that is not settled; with no readable file inside the hold the answer is `unknown` ("The upload time PyPI gives for one of the files of 1.0.4 does not read, so when that file was added is not known and the age of 1.0.4 was not judged."). A constraint's note says such a release was "published, or given a new file, under 3 days ago". The project's own release-age gate (uv `exclude-newer` and the others) still reads the first file, as those tools do.
- **A PyPI release supports the project's Python when any of its files does.** The `requires_python` of a release's files was joined into one specifier, as if pip had to satisfy all of them, and one that did not read made the whole release unread. A publish token adds a file to any release, so a file requiring ">=3.99" (or one that does not read), added to a settled release, made that release read as one the project's Python cannot install, for every project that declares its Python. Now a release supports a Python when any of its files that are not yanked (every file when all are) admits it; a file with no requirement admits any Python; a file whose requirement does not read is ignored beside files whose requirement does; a release none of whose requirements reads (pip installs it; 0 of 4,579 real releases read on 2026-12-21 have one) is never named as the release to write. Adding a file only ever adds Pythons a release supports. `python_support` reads a release the same way; its `requires_python` joins differing requirements with " or ". What to know: `upgrade_planner`'s own reading of a release's Python still takes the first file that states one.
- **A crates.io release list read in part is read whole for a release inside the hold.** For an exact `to` the crates.io reader stops paging once it has the version and a release below it, so the hold was ruled on the pages read: "=1.0.150" was let through where "1" (the whole list) waited on a settled clean 0.4.0 below the pages, and the answer depended on what another item of the call or an earlier call had cached. A list read in part is now marked so wherever it comes from, and for an exact `to` inside the hold the whole list is read (one request more, `crates.io/api/v1/crates/<name>`, which carries the crate name only); a list still read in part (more than the 2,500 releases the reader pages through) leaves the ruling not shown, and the release waits.
- **A release let through the hold says so, with its age, under every verdict.** Only a `proceed` carried the sentence: `{from 1.0.0, to 2.0.0}`, where 2.0.0 is the first release of a new major, half a day old and the only fix, answered `review` for the major with that finding alone, and the concise answer never said the release was half a day old. The reason now ends with the hold's sentence under `review`, `avoid` and `unknown` too.
- **A constraint's note on a young release says to check it, never what a check of it answers.** "(dependency_check says wait for it)" was said of a long-term line's fresh fix that `dependency_check`, asked with the same `from`, lets through. The note now says the release is inside the hold, passed over or kept because no settled one can take its place, and "check it with dependency_check before writing it".
- **A young release named as the alternative outside a range says it is inside the hold.** With nothing in a range safe and no settled safe release outside it, the answer named the young one ("Newest safe release outside it: 2.0.8") with nothing said of its age, while a check of it alone answered `wait`. It is now listed in `too_new`, and the reason says it is inside the hold and to check it first. Found by the random release histories this round's tests generate (each release an answer names is checked alone).
- **On npm, `latest` is the release the `latest` tag names.** `to: "latest"` was read as the highest stable release. `npm install <name>`, `<name>@latest` and a package.json `"latest"` install the release the `latest` dist-tag names, with npm, Yarn and pnpm alike, and whoever can publish can move the tag, to a lower version number too: with the tag on a release half a day old below a settled higher one, `latest` answered `proceed` for the higher one while every install took the young one (the same package asked as `*` waited; 6.7.2 answers the same). `latest` now resolves to the tagged release, also when it is deprecated (the same hand deprecates); with no tag, or a tag that names no published release (a tag left on an unpublished release, which npm cannot install, is one), it is the highest release as before. What to know: for a package that keeps a newer line under another tag (`next`), `latest` now answers for the tagged release, where it answered for the higher one.
- **A constraint that also admits the installed release says so.** `{npm, lodash, from 4.17.20, to "^4.17.20"}` answered `proceed`, counted the advisories of 4.17.20 as fixed and named the safe releases of the range, with nothing said of the copy a lockfile keeps: writing a range the installed release already satisfies installs nothing. The reason now ends "^4.17.20 also admits 4.17.20, the installed release, which GHSA-... affects: a lockfile that holds 4.17.20 keeps it, so writing the range alone installs nothing new. To move off 4.17.20, pin 4.18.1 exactly or refresh the lockfile for lodash." The verdict is still about the release the range installs on a fresh resolve. The way off the installed release is offered only under `proceed`: a refresh resolves the range afresh to the release the verdict is about, which under `avoid` is the affected release and under `wait` the one inside the hold, so under any other verdict the sentence says only what a lockfile keeps. npm and PyPI only: a bare Cargo version is judged with what a lockfile keeps already, and a Go `v1` is a `go get` query that moves to the newest release it admits (`go get golang.org/x/text@v0` took v0.3.0 to v0.45.0).
- **A finding against a package's name names no release of it to write.** `{npm, expres, "0.x"}` answered `review` ("expres is one character away from express ... Did you mean express? Write expres only if the user confirms it is the package they want") and then went on "Safe in 0.x: smallest 0.0.1, newest 0.0.5", with `safe: { smallest, newest }` in the concise answer, under a summary that says to write a safe version the item names for anything that is not `proceed`. Where the range resolved to a release that was held, the reason added "Pin exactly 1.0.0", also beside "Do not install it" for a name under 30 days old. A release of a misspelled name that has no advisory is still the misspelled name. For an item whose `name_check` answers `review` or `avoid`, the reason now ends "No release is named to write instead: the finding is the name, and a release of it with no advisory is still that name", the concise answer carries no `safe`, the summary no longer says to write a safe version for it, and an exact version of such a name that is under 3 days old (`wait`) names no settled release to write instead either. The detailed `range_check` is unchanged (data, not advice), and an exact version of such a name answers as before.
- **Every production dependency is an exact version, and an install is held to them.** What `npm install @4da/mcp-server` (and each `npx` start with a cold cache) puts on a machine is resolved there, at install time, from the ranges in this package's `package.json` and in each dependency's own. With the caret ranges of 6.7.2, an install on 2026-12-19 took `@modelcontextprotocol/server` 2.6.0, `@modelcontextprotocol/core` 2.6.0 and `@modelcontextprotocol/node` 2.1.3, each published 1.1 days earlier: three releases this server's own `dependency_check` answers `wait` for, and that no run of the test suite had seen (the lockfile holds 2.5.0 and 2.1.2). `package.json` now names all nine packages of the production tree at the exact versions the lockfile resolves, the ones other dependencies bring included (`@hono/node-server`, `@modelcontextprotocol/core`, `@opentelemetry/api`, `zod`), so npm has no range left to resolve; `dependency_check` answers `proceed` for all nine. The install smoke that runs on three operating systems and two npm versions fails when the installed tree holds any package or version `package.json` does not name, and the repository check refuses a range. A dependency's fix now reaches users with the release that takes it, as the Claude Desktop bundle (built from the lockfile since 6.2.6) already worked. Measured on 2026-12-26 with the packed 6.7.3: npm 10.9.2 and pnpm 10.34.6 install exactly the nine; Yarn 1.22.22 and Yarn 4.5.3 install the nine and, for the MCP SDK's HTTP transport, a second copy of `@hono/node-server` from that package's own range: 2.2.0 that day, published 2.2 days earlier, a release this server's own `dependency_check` answers `wait` for. The HTTP transport starts and answers on that tree. With Yarn, then, that copy is whatever is newest at install time, and so is a second `hono` once a release newer than this package's pin exists (on 2026-12-20, with the pin at 4.13.24, Yarn took 4.13.27 beside it).
- **A registry written as a variable is read as the package manager reads it, and one that cannot be read keeps the project's npm names private.** `registry=${NPM_REGISTRY}` in a project's or the user's `.npmrc`, `npmRegistryServer: "${NPM_REGISTRY}"` in `.yarnrc.yml` and `registry = "$NPM_REGISTRY"` in `bunfig.toml` named no host this server could read, so the setting was dropped and the project was read as installing from the public registry: in the audit's offline reproduction, 8 requests naming the project's private packages were attempted to api.osv.dev, registry.npmjs.org and (through `ecosystem_pulse`) hn.algolia.com, against 0 with the URL written out. This is in 6.7.2 and earlier. Now 0 for both. A default registry is expanded from the environment the server was started in, once for each tool that reads that file and by that tool's own rule (npm, pnpm, Yarn, Bun), and judged: a private host makes the project's npm packages private; a value that still names no host (the variable not set where the server runs, a malformed value) makes them private too, and the answer names the file and the variable; a variable set to the public registry leaves the project public, and the coverage note says the setting was read as public from the server's environment. An answer shows of a value read from the server's environment only its host, with the variable named, and nothing of a value that has no host (a local folder or file is said as one): `npm_config_registry`, `YARN_NPM_REGISTRY_SERVER` in every spelling, `BUN_CONFIG_REGISTRY`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `PIP_CONSTRAINT`, `PIP_REQUIREMENT`, `UV_INDEX_URL` and uv's other index variables, `PIPENV_PYPI_MIRROR`, `PDM_PYPI_URL`, `GOPROXY`, `CARGO_REGISTRIES_<NAME>_INDEX`. A setting a file writes with a variable in it (`registry=https://npm.fury.io/${FURY_TOKEN}/acme/`, `registry=${NPM_REGISTRY}`, `--index-url https://${PIP_HOST}/simple`, `-r ${REQS}/base.txt`) is shown as written, with the variable named, and nothing of what the variable holds is shown, logged or stored: not its value, and not a host or a path it forms, because the file chooses where the variable stands (an audit of this release before its publish found the host such a setting put a registry on, and the path a refused include resolved to, printed in five tools' answers and the check ledger: with `https://${DB_PASSWORD}.x.example/simple` that host is the variable's value); a value written in a file is shown without credentials, query or fragment, and `check-ledger.jsonl` is screened as answers are, so a credential an answer masks is not stored whole. The reason a reader that failed gives names the kind of error only, never its message. Two earlier versions of this fix showed more: the first printed the expanded URL, a token in its path included, and the second showed a URL in `PIP_CONSTRAINT`, `PIP_REQUIREMENT` or pip.ini `constraint=` / `requirement=` whole, credentials included, in six tools' answers and in `check-ledger.jsonl` (independent reviews caught both before any release); 6.7.2 showed a variable's own value with its path. The same holds for `npm_config_registry`, `YARN_NPM_REGISTRY_SERVER`, scope registries, an `.npmrc` scope key written as a variable, and `npm_config_userconfig` or `globalconfig` written with a variable or `~/`. Cargo: a crates.io replacement whose registry only `CARGO_REGISTRIES_<NAME>_INDEX` defines, or that nothing defines, or a git repository in crates.io's place, read as crates.io; each is now private. `what_should_i_know` withholds a task's npm or PyPI names when the task sets the registry or index from a variable (`registry=${X}`, `PIP_INDEX_URL=$X`) or writes `npmRegistryServer: <url>`. What to know: a default registry with no scheme (`registry=registry.npmjs.org`), or a variable that is not set where the server runs, now makes every npm package of the project NOT CHECKED (private), where it was checked before; write the URL in full, or start the server with the environment the install runs in. The variables are read from the server's environment: one set there to the public registry and to a private one in the shell that installs is read as public.
- **The registry and index settings the package managers read keep a project private, each file is read by a reader written after its tool's own parser with a net under it, and a reader that fails keeps the project private too.** In 6.7.2 and earlier, these layouts read as the public registry while npm, pnpm, Yarn, Bun, pip, uv or cargo installed from a private one, and the project's package names went to OSV.dev, the registries and Hacker News search (8 to 11 attempted requests per layout in an offline recorder run, each layout confirmed against the real tool; 0 now): Yarn 1's `.yarnrc` (the project's and above, the home folder's, `<prefix>/etc/yarnrc`) and `YARN_REGISTRY`; a `.yarnrc.yml` key repeated, quoted, written with an escape (`"npm\u0052egistryServer"`) or as an explicit key (`? npmRegistryServer`), in a flow mapping, its value on the next line, or CR line ends; `YARN_NPM_REGISTRY_SERVER` spelled with dashes, double underscores or dots (Yarn camel-cases the name); `YARN_RC_FILENAME` holding a path; an `.npmrc` whose `[section]` or `REGISTRY=` overrode the private `registry=`, CR line ends, and `userconfig=` / `globalconfig=` / `prefix=` in an `.npmrc`; npm's builtin npmrc (`<npm>/npmrc`: its `registry=`, and its `prefix=`, which moves the global npmrc) and npm's own global npmrc when `pnpm run` set `npm_config_globalconfig` to pnpm's rc; bunfig.toml's `[install.registry]` table, `registry.url`, `install.registry`, a key with an escape, and `BUN_CONFIG_REGISTRY`; pnpm's own global rc; a home folder read from `HOME` where Yarn, pnpm and cargo read `USERPROFILE`; pip's `--pypi-url` (and `--py`, `PIP_PYPI_URL`, pip.ini `pypi-url`), a pip.ini key written `--index-url`, the pip.ini of the project's virtualenv (pip reads it with no activation), a comment ending in `\` that swallowed the `--index-url` under it, an option line over 4,096 characters, a requirements line that is a `${NAME}` holding an option, the files `PIP_CONSTRAINT`, `PIP_REQUIREMENT` and pip.ini `constraint` name, a `uv pip compile` output whose input sets the index; every TOML spelling of uv's, Poetry's, PDM's, pipenv's and cargo's settings that a line reader did not follow (`tool.uv.index-url` at the root, `[tool]` / `uv.index-url`, `[tool.uv]` / `pip.index-url`, uv.toml `pip.index-url`, `source = [{ ... }]`, `source.crates-io.replace-with` at the root, `[source]` / `crates-io.replace-with`, `"""zq"""`); escapes that turn the public host into userinfo; and `-r Base.txt` beside `-r base.txt` on a case-sensitive folder. Each file is now read by a reader written after its tool's own parser (npm's `ini`, Yarn 1's rc grammar, YAML for `.yarnrc.yml` and pnpm-workspace.yaml, one TOML reader for bunfig.toml, pyproject.toml, uv.toml, Pipfile and `.cargo/config.toml`, pip's own line joining and option parsing), and under each a net: every registry- or index-like setting (any section, table, case, quoting or nesting; a `url` under an index, a registry or a source; `replace-with`), every registry URL beside a registry key on a line the reader could not place, and every npm, pnpm, Yarn and Bun variable whose name is a registry setting and that no reader took: one whose value is not a plain public location keeps that ecosystem private, with a reason that names the file and the setting and says the tool may install from it. A value with an escape, userinfo or a control character is never read as the public registry. pip's `no-index` (pip.ini and `PIP_NO_INDEX`), `PIPENV_PYPI_MIRROR` and `PDM_PYPI_URL` count too, and pip.ini is read in every section. A scope's registry that npm or pnpm exported to the script that started the server (`npm_config__jsr_registry`, which pnpm 10 sets by default for JSR) is read as that scope's registry, never as the default one. A reader that throws (a `.yarnrc.yml` of 10,000 nested brackets threw in 6.7.2, and the empty start-up rules let the next `dependency_check` send the private name) now keeps the ecosystems it reads private, project-wide, the file named, until the file is read without error. Every reader is linear in the file's length (a 50,000-character `.npmrc` line took 5 seconds in a candidate of this release; about 1 MB of each shape the bounds test generates, and 1 MB of `registry=` lines through the whole rules read, now take under 250 ms on the test machine, where the latter took 1.2 seconds in a candidate of this release), a `.yarnrc.yml` line `a: [}` no longer hangs the server (6.7.2 too), and past a file of 4 MB, a line of 256 KB, 32 levels of nesting or 8 configuration files named in a chain, the file is not read and its ecosystem is withheld, the bound named. What to know: a setting no tool reads (`registry=<private>` under an unrelated `[section]`, `REGISTRY=<private>`, the same key set twice with the private one first, a private `--index-url` followed by pypi.org in one requirements file, pip.ini `[download]`, a private `PIP_INDEX_URL` in a pyproject.toml environment table, `[registry] index` in `.cargo/config.toml`, a virtualenv beside the project that the project does not use) now makes that ecosystem's packages NOT CHECKED (private): correct or remove the setting, which the answer names. The same holds for a key that names an index or a registry in a table of a tool this server does not know (`[tool.<name>] registry = "https://ghcr.io"`): it is taken for an index, and the answer says how to release it. The tables of links a project shows on its page are no settings and are passed over, whatever their labels say: `[project.urls]`, `[tool.poetry.urls]`, `[tool.flit.metadata.urls]`. The answer advises `FOURDA_PUBLIC_MIRRORS` only where a mirror of the public registry could be what the setting names: not for a location with no host (a find-links folder, uv `no-index`), and not for a virtual environment beside the project or npm's own global npmrc read beside the one a launcher named, where it says to remove or correct the setting in the file it names. A credential line names the registry a credential is for, not one to install from, and is not read as a registry setting: `//host/path/:_authToken=...` with its host written plainly or as a variable (GitLab documents `//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=${CI_JOB_TOKEN}`), and a Yarn `npmRegistries` key (`//pkgs.dev.azure.com/<org>/_packaging/<feed>/npm/registry` for Azure Artifacts, `.../api/npm/npm-registry` for JFrog); only a field after the last `:` past the URL can name a setting. A setting the net catches is said as one ("a setting of this project that this server does not read the way the package managers do names <host>"), never as the project's default registry, and its remedy starts with correcting or removing it. (An audit of this release before its publish found both read as a registry the server could not read, which withheld every npm package of an ordinary public project, such as IBM/watsonx-ai-node-sdk's 953.) See "What is not read" in the README for the settings this server still cannot see.
- **A requirements file whose include this server does not read keeps its packages private, and an include anywhere in the folder it reads is read for its index options.** pip applies an `--index-url`, `--extra-index-url` or `--find-links` from any file a requirements file includes with `-r` or `-c` to the whole install. Up to 6.7.2 the server took those options only from includes inside the folder of the project group the file belongs to and skipped the others in silence: one in a parent folder, `-r ${REQS}/base.txt` (pip expands `${REQS}`; the server read the path as written), a missing file and `-r https://...`. Measured offline against a recorder that refused the made-up names: with a private `--index-url` in such an include, 18 attempted requests named the file's packages in each of seven layouts, and `docs/requirements.txt` saying `-r ../requirements.txt` beside a root file that sets a private index sent the docs package in 16. Now an include is read for its index options anywhere in the folder the server reads (the project it was started in, or `project_path`), nested includes too (each file once, to any depth, within 512 files and 2 seconds for one file's includes; past either the index is not known and that file's packages are withheld, the bound named), while its pins are read as before: beside a root file with no index, `docs/requirements.txt` is checked as in 6.7.2; with a private index in the root file nothing is sent. An include the server does not read (outside that folder, a URL, a `${NAME}` not set where the server runs, a missing file, or one that cannot be read and may name an index) leaves the index unknown: the packages of that file and of every file that includes it, and any PyPI name `dependency_check` is asked about in that project, are NOT CHECKED (private), with a reason that names the file, the include, why it was not read and what has it read. One URL include is known without being fetched: Apache Airflow's published constraints given with `-c` or `--constraint` (`https://raw.githubusercontent.com/apache/airflow/constraints-<release>/constraints-<python>.txt`, the line Amazon MWAA requires at the top of every requirements.txt), a generated list of pins that sets no index. With it the index is known, the file's own pins are checked as in 6.7.2, and the constraints are still listed under `coverage.refused_includes` as not read. The earlier candidates of this release left every package of such a file NOT CHECKED. Any other URL, the same file given with `-r`, and the same path on another host or in another repository leave the index unknown. `${NAME}` in an include is expanded as pip expands it, and a URL include or one naming an unset variable is listed under `coverage.refused_includes`. An include read through a variable is named as the file writes it, and when it cannot be read, the error is given by its code. A URL include is named as its URL in `coverage.refused_includes`. An include is read as pip names it: a quoted path (`-r "base reqs.txt"`) is one file, and a `file:` URL is the path it names. An include read for its options is watched: a private index added to it after a first call is read on the next one. Until now an included file in the requirements file's own folder that is not a requirements file itself was not watched, so such an edit went unseen until a restart (16 requests in the measured case). For an index nobody read, including `--index-url ${VAR}`, `dependency_check`, `upgrade_impact` and `what_should_i_know` no longer advise declaring a mirror or asking a private registry, and the briefing no longer calls such a package "a private package": its row reads NOT CHECKED (the index is not known), and its `private_dependencies` entry carries `index_not_read: true`. What to know: a server started in a sub-folder whose requirements file includes a file above it has that sub-project's PyPI packages NOT CHECKED; start it in the folder that holds both.
- **Every step `run_order` marks `crosses_major` in an npm, pnpm, Yarn or Bun project is read for what it brings in, or held as NOT CHECKED with the reason.** `upgrade_planner` checks what a step that crosses a major installs, and leaves out a step that brings in releases advisories affect (6.6.0). In 6.7.2 a step could stay in `run_order` with that check never made and nothing said.
  - **Which steps.** The check takes the steps the sequence itself marks. Up to 6.7.2 it used a rule of its own, which passed over a parent upgrade inside its own major that moves the row's package across one (uptime-kuma 1.23.0: `npm install axios-ntlm@1.3.1 --save-exact`, which moves axios 0.21.4 to 1.x), and over the step that moves the older of two copies across a major while the other copy is already on the target's line (node-fetch 1.7.3 and 2.6.1 in two workspace members). It also passed over a step when the check had no time left (on uptime-kuma, measured 2026-12-21: mongodb, mysql2 and nodemailer in one run, axios-ntlm in every run), a step in a workspace member's directory (its lockfile is the root's), a step whose lockfile did not read, a merged step, and overrides. A reinstall that only brings `node_modules` to the lockfile (`npm ci`, `pnpm install`, `yarn install` or `bun install`, on a row whose installed copy is not the release the lockfile holds) sets no version and is not marked, whatever newer release its row names as the target; a reinstall is marked for a row that writes an override or a resolution, or sets a version, in its directory before it. 6.7.2 marked such a reinstall when the row's target was a newer major and said to read `upgrade_impact` for an upgrade the step does not make.
  - **What is read.** From every spec a step sets, every release that spec can install, and below it every release each requirement can install: the `latest` dist-tag's release when the range admits it (also when it is deprecated, and a prerelease `latest` for an any-version range such as `"*"`), the highest release it admits that is not deprecated, and the highest it admits; an exact pin is read as written, a prerelease or deprecated one included. Each is read as a start of its own, and the step is clean only if every one is. One modelled pick per package manager missed what the managers install (measured 2026-12-21 with lockfile-only installs of 31 real requirements: pnpm and Yarn classic install a deprecated `latest`, q `"*"` 1.5.1 where npm installs 2.0.3; npm and pnpm a prerelease `latest`, file-system-cache `"*"` 3.0.0-alpha.8). Against what npm 10, pnpm 10.34.6, Yarn 1.22.22, Yarn 4.12.0 and Bun 1.3.14 wrote, the release each installed is among those read for 30 of the 31 (Bun 29); the 31st, `typescript@next`, is a dist-tag, not read, and its step is held. A refresh is read from each range the lockfile records for the package, or its installed parents' releases and the project declare, each on its own: pnpm resolves each range apart (semver `^7.0.0` and `~7.5.0` of one copy 7.5.4: `pnpm update` wrote 7.8.6 beside 7.5.4). A refresh is read against the lockfile as it is, wherever `run_order` puts it. Run in order, a refresh installs, for the project's own copy of a package an earlier step sets, a release of that step's spec; for a copy under a parent an earlier step moves to a release whose requirement the copy held does not meet, a release of that requirement; for every other copy, a release of the range the lockfile records for it. The first two are walked by the earlier step's own read where that step is marked `crosses_major` (a step that crosses no major is checked only as far as its row's fix target is: see "Not read this way"), the third by the refresh's own read; no read stands in for another (not covered: a new requirement the held copy still meets, see "Not read this way"). A build of this release that read a refresh as the steps before it would leave the lockfile was withdrawn: three versions of the rule for which copy an earlier step moves each passed, in constructed cases, a refresh that npm or pnpm would have taken to a release nobody read. The plan's own words ("installs X, not Y") still name each manager's measured pick. The reinstall that applies an override (`npm install`, `pnpm install` or `bun install` after `npm pkg set "overrides..."`) is read from what the override sets. Breadth first against the nearest lockfile at or above the step's directory, at most 200 releases (it was 80: measured with the bound lifted, the largest of ten common steps read 123); an `npm:` alias is followed to its target. bun.lock, npm lockfiles of version 1 and npm-shrinkwrap.json are read.
  - **What counts against a step (the 6.6.0 rule, unchanged).** A step is NOT a clean fix when a release it brings in, which the lockfile does not hold now, is affected by an advisory, whatever advisories other copies of that package carry; where the same advisory record also affects a copy the lockfile holds, the reason says so ("GHSA-c6wh-w8c3-cv3g also affects the glob 7.1.6 the lockfile holds now"). One release is not counted: the one a refresh itself resolves to, whose own advisories are not checked (see "Not read this way"). Executed on six public projects (`bench/plan-exec`, 2026-12-21), the plans brought in no advisory the project did not have and left 32, 84, 12, 46, 68 and 268 advisories (http-server, nodemon, fastapi-frontend, uptime-kuma, h3, formik; 6.7.2: 32, 84, 12, 46, 68, 316): formik's count is lower because the plan reads and runs steps 6.7.2 did not. A build of this release that held a step only for an advisory the project did not already have on that package was measured and withdrawn: the steps it kept (`tap@^15.0.0`, `semantic-release@^19.0.3`) install packages that bundle their own copies, and the executed plans brought in 8 advisories on http-server and 1 on nodemon that the projects did not have.
  - **A held refresh does not take its setter with it.** A refresh held for what it installs (read against the lockfile as it is) used to take the step that sets its package out of `run_order` with it. When, for each package the refresh would take to such a release, the nearest earlier step of `run_order` that sets that package in the same lockfile was read clean in the call, and the refresh itself was read to the end, and the row has another command and is not already held, the refresh alone leaves the row and `run_order` (a row that still names it is held for it); the row keeps its other commands, is `in_run_order: false`, is not counted as fixed, and says what the refresh installs against the lockfile as it is, that run after that step it may install none of it, and to run the plan's steps and then call `upgrade_planner` again, or to run the refresh and then `vulnerability_scan`. If one of those steps leaves `run_order` later in the call, the row is held for the refresh as before; so is a row in every other case (no such step, one that is held, unread or read to an affected release, one after the refresh or in another lockfile, a refresh that is the row's only command, a refresh whose own read stopped short). fastapi-frontend 0.7.1: the esbuild row's `npm update vite`, read against the lockfile as it is, installs vite 5.4.21, which brings in an affected esbuild 0.21.5; held as a row, it took the vite 6 step with it (34 advisories left); now the vite 6 step runs and the plan leaves 12, as 6.7.2's unread plan did.
  - **NOT CHECKED, to call again.** The call's time ran out (call again: the lookups made are kept); a lookup failed or a rate limit refused it (call again in a minute); the lockfile does not parse or names no package (call again once it reads). With no npm, pnpm, Yarn or Bun lockfile in the step's directory or above it, the reason says to run the step yourself.
  - **NOT CHECKED, for good** (calling again does not change it; the reason says so and says to run the step yourself and then `vulnerability_scan`): a requirement from a git, tarball, file, link or workspace source; a dist-tag other than `latest`; a range this check cannot judge; a package the registry does not have; more than 200 releases; a release that bundles its own copies in its tarball or ships its own lockfile, which the registry cannot show (http-server's `tap@^15.0.0`; nodemon's `semantic-release@^19.0.3`, which brings in npm 8.19.4; 2 of the 144 major-step specs of the corpus' plans); Bun's binary `bun.lockb`; a release the spec or the refresh installs that cannot be established; a step still unread after the final check's 12 rounds.
  - **A final check.** After the last build of `run_order`, any step marked `crosses_major` that this call did not read to the end and find clean is read again; a read that holds rows builds `run_order` again and the next round reads what that brought in, at most 12 rounds. A round starts only when the call has time for it (three times its longest read and build of `run_order` so far, after 0.5 s kept for the answer); without it, the steps still unread are held for the call's time (call again), `run_order` is built once more where there is time for that, and what is still unread leaves it. Only then is a step still unread held, on its own rows: for the call's time when none is left, otherwise for good. A step none of whose rows can still be held leaves `run_order`.
  - **In the answer.** Such rows count in `rows_not_checked`; one left NOT CHECKED for time makes the plan `partial` (the summary starts with INCOMPLETE) until two calls leave the same rows.
  - **Time and cost.** Each read of major steps may use the rest of the call less 5 s, at most 15 s (the check had 3 s); lookups run 12 at a time, in the same order as before, none starts after the read's deadline, and a read past it opens nothing. A cold call makes more registry and OSV.dev lookups than 6.7.2's, up to about twice (measured: a two-member workspace 166 against 65; two single projects 403 against 367 and 425 against 195; a large project over seven calls 2,203 against 1,305). A large project's call no longer runs past its 20 s: the fix-path stages keep 1.5 s for what follows them (they kept 0.5 s), Yarn classic's resolutions read yarn.lock once per call instead of once per row, and the check of packages released together reads package-lock.json once instead of once per declared package (on formik and uptime-kuma, cold, these took up to 0.5 s and 1 s of the call's last 2.5 s, and 4 to 5 of 10 formik calls of an earlier build of this release answered "did not finish within 20 s ... verified nothing"; measured 2026-12-21: none of 10 on formik, none of 7 on uptime-kuma, on a loaded machine). A large project takes several calls before its major steps are read: uptime-kuma 1.23.0 with `max_recommendations: 1000`, cold, real registries, two runs on a loaded machine: the first four to five calls had no major step in `run_order` (held for time), and the seventh had all 17; formik 2.2.9 (247 rows): ten calls of 18.5 to 19.7 s, the rows not checked falling from 178 to 54. A two-member npm workspace, a pnpm project and a Yarn project read all their major steps on the first call.
  - **Not read this way:** below a step that crosses no major, anything past the check of its row's fix target (for npm packages: the dependencies the target or a lever's release holds one level down and those dependencies' exact pins two levels down, and one level down for the release a range command installs in place of the target; what a refresh installs, not at all; for crates.io, PyPI and Go: what a direct upgrade requires (or the release a cargo range command installs in its place), and nothing below a parent upgrade's release, whose own advisories are checked, or for a refresh but a Poetry refresh's direct requirements); the own advisories of the release an npm, pnpm, Yarn or Bun refresh resolves to, which the plan does not name (what is checked is the row's target; a refresh that crosses a major is read below the release it resolves to, not for that release itself: constructed, `npm update zq-vite` resolving to a zq-vite 5.4.21 with an advisory of its own is read clean; found by this release's last independent read, in 6.7.2 too, where no refresh is read); a Cargo, PyPI or Go step that crosses a major (marked `crosses_major`, with `review`); what a step that adds a package not installed before brings in; peer dependencies of what a step brings in (npm 7 and later installs a release's non-optional peers; of 17 major steps measured, one installs releases with a peer the lockfile does not satisfy: webpack 5, which the same step installs). A refresh is read against the lockfile as it is before the plan's steps, wherever it runs: its hold can be for an install an earlier step prevents (a refresh of a package an earlier clean step sets leaves its row, above; one after a step that sets a different package, such as a parent upgrade that changes the refreshed package's range, is held as read). Where an earlier step moves a parent of the refreshed package to a release whose requirement the copy the lockfile holds still meets, that step's read keeps the copy, as the package managers do, and the refresh's read takes the range recorded now, so what the refresh then installs within the parent's wider requirement is not read. Nor is what a step that moves a package to a new major leaves to its other dependents: on npm, one that still needs the old line gets a fresh pick on it (measured: `npm install "semver@^6.3.1"` gave a dependent asking "^5.0.0" a new nested semver 5.7.3 where the lockfile held 5.5.0); on pnpm and Yarn the dependent keeps the locked copy. The shared-copy check reads the advisories of the copy kept, never what that copy brings in. Nor is what a package manager's command changes besides what the step names; the plan's `after_run` says so. Executed on all 23 public projects of `bench/plan-exec` (2026-12-21), the plans left 1,491 of 4,137 advisories (6.7.2: 1,618) and brought in 3 that the projects did not have (6.7.2: 6). All 3 came this way: on eslint-config 0.34.0, pnpm 7's `pnpm up rimraf@^6.1.4`, in a workspace whose root asks for its own package as `"*"`, replaced the workspace link with the registry's newest release of that package, and with it came katex 0.16.47 and one advisory; on crewai 0.86.0, one `uv lock` moved litellm, which the plan had left out as not re-lockable, from 1.50.2 to 1.80.0, where two advisories apply that did not at 1.50.2.

- **A project holding a junction or symbolic link to a network share or a Windows device path, in a folder the scan reads or above it up to the repository's root, is no longer read.** Every tool answers NOT CHECKED and says why. Following such a link made Windows sign in to that machine with your credentials. Remove the link or point it at a folder on this machine. Inside a folder the scan does not read (`node_modules`, `.venv`, `vendor`, `.yarn`, `target` ...) such a link is not followed either, and what lies behind it reads as absent: a dependency folder as not installed, a virtual environment as holding no metadata, a release file as not there. A link that cannot be judged stops the project the same way: one that leads back to itself, a chain of more than 40 links, a link that cannot be read ("Known limits" has the whole list).
- **On Windows the platform filter is off unless you turn it on: the server starts `cargo tree` there only with `FOURDA_CARGO_TREE=on` in its environment.** The filter tells which crates of a `Cargo.lock` this host builds by starting cargo on the project's manifests, and cargo opens the paths the manifests and the lockfile name. On Windows a path on another machine is a sign-in to that machine with your credentials. The server judges the paths it knows cargo to open before it starts cargo (the next entry), and independent reviews of that judging with real cargo kept finding one more path it had missed, eight in one of them and another in the one after it (see Fixed). A list of what another program opens is never known to be whole, so on Windows the default no longer rests on it. Without the filter every crate in the lockfile counts as built on this host: measured on two Tauri workspaces on Windows, 11 vulnerable packages where the filter leaves 10, and 12 where it leaves 10. The scan says that it is not platform-filtered and why (`_meta.platform_filter`, and `platform_filter` in `upgrade_planner`). Set `FOURDA_CARGO_TREE=on` for repositories you trust; `off` turns the filter off on any system. On Linux and macOS the default is unchanged and the filter runs as before.
- **The platform filter (`cargo tree`) no longer runs for a workspace any of whose manifests (the one beside the lockfile, every `Cargo.toml` above it, its members and path dependencies, every `Cargo.toml` between each path dependency and the repository's root, `[patch]` and `[replace]`) names a network or device path, an absolute path, a path outside the repository (a `members` pattern is held to it where it ends, not only where it starts), or one through a link to a network path, or any of whose packages (under `[package]` or its old name `[project]`) holds a link to a network path or a device where cargo itself looks (`src`, `src/bin`, `examples`, `tests`, `benches`, `build.rs`, the readme).** A manifest above the repository that declares no workspace, which is yours and not the repository's, is refused only for a network or device path. One that may declare a workspace widens what is judged to its folder, members and path dependencies included: cargo does not stop at `.git`, and takes the nearest such manifest as the root and loads its members, so a lockfile with no `.git` above it (an archive, a copy) or in a submodule had a workspace above it whose member in `vendor/` held a link to a share that cargo followed (in 6.7.2 too). Up to 1024 manifests are read before cargo is started, counted as manifests read, and up to 2,048 that are named and not there are looked for; a larger workspace is not platform-filtered, nor is one whose `members` pass a bound of the reading below (see "One reading of a Cargo workspace's members" under Fixed). Three more layouts are judged, each found by an independent review of this release with real cargo opening the path (in 6.7.2 too): a path dependency named `metadata` (a test meant for `[package.metadata]` and `[workspace.metadata]`, which cargo never reads, also passed over `[dependencies] metadata = { path = ... }`, so that dependency's manifest was never read); the `Cargo.lock` beside a workspace root that is no package (cargo reads the root's lockfile first, and only a package's folder had its links judged); and a `members` pattern that cargo's glob expands and this server did not: one with a `[...]` class, `**`, or a `?` that stands for one character outside the basic plane. Each is expanded as cargo expands it now. The scan says it is not platform-filtered, and why.

- **The guard hook honours a `proceed` or `review` for a range for one hour, as for `latest`; one for an exact version keeps its 24 hours, but for PyPI.** A range admits a release published after its answer. 23 hours after a `proceed` for `^1.0.0`, the hook let `npm install <name>@^1.0.0` through, which installs whatever was published since, and an answer recorded for `*` or `>=1.0.0` counted for 24 hours where this README gave a spec that bounds nothing one hour (in 6.7.2 too). After the hour the hook holds the call and says why ("the verdict for this range is older than 1 hour ...: a release published since is not what it judged, so check it again"). An `avoid` or `wait` for a range still holds for 24 hours, and no older answer for one release and no older private record releases the range in its place. On PyPI an answer for an exact version counts for one hour too, because a publish token can add a file to a release that already exists and pip prefers a wheel: 23 hours after a `proceed` for `requests==2.32.0` the hook let `pip install requests==2.32.0` through (in 6.7.2 too). And a `proceed` or `review` for one release no longer clears a range whose ceiling it is: with only 2.0.0 checked, the hook let `<=2.0.0` through, and against a local registry npm 10.9.2 and pnpm 10.34.6 locked a 1.9.9 published an hour earlier, once because the `latest` tag named it and once because 2.0.0 was deprecated (in 6.7.2 too). An `avoid` or `wait` for that release still holds the range. A range is cleared by an answer for that range only, and an `avoid` or `wait` recorded after it for a release it was given for holds the range (and a name alone, for `latest`) again, in whatever form it was asked; the denial names that release and says to check the range again. An exact version is held the same way: with `npm@11.21.3` answered `proceed` and then `<=11` answered `avoid` for 11.21.3, the edit to `11.21.3` went ahead for the rest of its 24 hours (in 6.7.2 too). So is a Go package path, by an `avoid` or `wait` for the module it is in (in 6.7.2 too; a nested module that was checked itself is not held by its parent's), and a release whose `wait` came in an answer that was `unknown` because another release could not be checked. A hold counts as recorded later by the time on its line or by its place in the ledger: with the host's clock put back a minute between a `proceed` and an `avoid`, the edit went ahead on the older answer (in 6.7.2 too). Two servers that answer for one package within a millisecond can leave a hold that one more check releases. An answer that judged two releases counts for both: `serde = "1.0.200"` is judged at 1.0.200 and at the release a fresh resolve installs, and the ledger line now records the second one too, and on an `avoid` or `wait` which of the two it is for: an `avoid` for `1.0.0` alone does not hold a range that installs the other. A line lists every release its answer judged, up to 40 beside the one it records, which is more than one answer judges (a crates.io requirement with over 32 locked releases is answered NOT CHECKED). A line that is cut all the same says so, and the hook then takes it to speak for every release of the package, never the cut list for a whole one.
- **Composer: a package from a repository `composer.json` declares is private whatever host its locked addresses are on.** A `composer` repository (Satis, Private Packagist) often serves packages whose `source` and `dist` stay on github.com or bitbucket.org, and the lock rule judged an entry by those hosts, so the package's name went to Packagist and OSV.dev with the lockfile present (in 6.7.2 too). Composer writes Packagist's `notification-url` into every lock entry Packagist serves and into none it took from a declared repository (Composer 2.8.12, read on real locks), so in a project that declares a repository, an entry without it is that repository's; a `package` repository (an inline definition with no address) counts as one, and beside a `composer.json` that cannot be read every entry without the address is withheld. A declared `composer` repository on a host that only mirrors the public registries (the built-in mirrors, `FOURDA_PUBLIC_MIRRORS`) is Packagist: a mirror that serves only metadata writes no notification address (mirrors.cloud.tencent.com and repo.huaweicloud.com publish none in their root document, read on 2026-12-26; mirrors.aliyun.com keeps Packagist's), and its packages are checked as before. A `path` or `artifact` repository on this machine is no repository such an entry can have come from: Composer locks what one serves with the folder's or the archive's own path (Composer 2.10.3, run with no network: type `path`, `zip`, or `tar` for a `.tar` and a `.tar.gz`), and an address that names no machine keeps the package private by itself, whatever repository is declared. An archive locked as `tar` was not covered by that until now and its name was sent (in 6.7.2 too); and counted as a possible source, a `path` repository beside a mirror that writes no notification address had every public package of the project reported as not checked, with nothing to set that released them, where 6.7.2 checked them. The reason names the declared repositories and says what releases a mirror, where naming its host in `FOURDA_PUBLIC_MIRRORS` does. Beside a mirror and a private repository in one `composer.json` nothing does: the lock does not say which of the two an entry without the address came from, both are withheld, and the reason says that a lock written with Packagist in the mirror's place carries the address. What it costs: a project that declares a mirror this server does not know, on a host `FOURDA_PUBLIC_MIRRORS` does not name, has its packages reported as not checked until it is named; and a project that declares a `vcs`, `package` or private `composer` repository and takes Packagist's packages through a mirror that writes no notification address, named in `composer.json` or only in Composer's own `config.json`, has every package reported as not checked, and no setting releases them (a lock written with Packagist in the mirror's place carries the address).
- **A `Pipfile.lock` entry with no `index` is NOT CHECKED (private) in a project that lists a source which is not public.** pipenv writes `index` only for the packages the `Pipfile` declares. An older pipenv looked for all the others in every source and wrote nothing of where it found them: 2021.5.29 locked a private package that way, and its name was sent (in 6.7.2 too). Such an entry is now taken as the source's that is not public, and the reason names that source and says that the lock does not say where the package came from. What it costs: the public packages such a lock records with no `index`, most of what the declared packages bring in, were looked up in that project and no longer are, also with a lock a current pipenv wrote (2026.17.4 takes them from the first source, and its lock looks the same). A package the `Pipfile` pins to a public source is checked as before, `FOURDA_PUBLIC_MIRRORS` releases a source that only mirrors pypi.org, and a public wheel index (PyTorch's) as a second source changes nothing. The reason names both ways out: the variable, for a source that only mirrors pypi.org, and, for a source that is private, the package named in the `Pipfile` with the public source as its index (`<package> = {version = "*", index = "<the name of the pypi.org source>"}`; pipenv 2026.17.4 then writes the index into the entry, and the package is checked). Until the second conformance check it named the variable alone, which a private source cannot follow, and which, followed anyway, declares the private source public. And `dependency_check` no longer calls a source that a manifest lists beside pypi.org, or a pip extra index, "this project's default registry" (in 6.7.2 too): it says "a registry this project may install from". A `Pipfile.lock` with no `Pipfile` beside it now speaks for a package that is not installed yet by the sources it lists: where one of them is not public such a package is withheld, as it is beside the `Pipfile` that lists the source (with the lock alone its name was looked up, in 6.7.2 too); an entry whose index the lock records is judged by that index, as before.
- **A `Cargo.toml` or `package.json` with no lockfile beside it is read for where its dependencies come from.** Such a manifest in a subfolder is only counted (`manifests_without_lockfile`), and nothing read its sources: a crate it takes from another registry or from git, and an npm dependency it takes from git, a path or a URL, were looked up at crates.io, registry.npmjs.org and OSV.dev when `dependency_check` was asked about them, which is what the guard hook sends an agent to do before it edits that manifest (in 6.7.2 too; a `pyproject.toml` there was already read). Those names, and the crate's own, are now withheld when asked about, unless the project itself installs the name from the public registry. The manifest stays one that is only counted: no row, no request of its own, and every tool leads with the same sentence. The first 512 such manifests are read (an answer lists 25 of them), and read again when one changes or another appears; a `pyproject.toml` or another kind of manifest does not count among them, except that of a project a `uv.lock` above lists, which takes a place the others leave. A manifest whose every dependency is written as its own table or with dotted keys (`[dependencies.<name>]`, `[tool.poetry.dependencies.<name>]`) now counts as a project, where the server found nothing to read.
- **A Cargo configuration is read where cargo reads it, or its crates are withheld.** Four rules of the configuration reader differed from cargo 1.97 (the first three in 6.7.2 too): a source replacement set in a file an `include` names was not seen; `[source.crates-io] registry = "<another index>"` was not read as a replacement; a chain through a source that has an address of its own (`replace-with` on a public mirror) stopped at that source; and with `.cargo/config` beside `.cargo/config.toml` this release's candidate read `config.toml` first, where cargo uses `config` and ignores the other. The chain is followed, the index is read, and `config` is the one read. The files an `include` names are read as cargo 1.97.0 merges them (run offline, each file replacing crates.io with a source of its own: a list of strings or of tables; the file's own value wins, then the last file it lists, each before the files it names in turn), when they are inside the folder the configuration is for (your home folder, for the one in `CARGO_HOME`), named `.toml`, on this machine and no more than 8; one that is not there is passed over when it is `optional`, and is where cargo stops when it is not. Any other `include` leaves crates.io's replacement unknown unless the files read already name one that is not public (a replacement by a public mirror does not count: an included file can add a `replace-with` to the mirror's source), so crates are withheld, and the answer says what was not read, why, and to write what those files set into the file itself. Withholding on every `include`, as this release's candidate did at first, cost a real repository all of its crates: pnpm's own `.cargo/config.toml` ends with an optional `[[include]]` of a file a clone does not hold.
- **A manifest or lockfile past the bound of its kind is not read, and what it pins is NOT CHECKED.** 6.7.2 read any of them up to 64 MB, in one turn in which it answered nothing else (a requirements file of 10 MB held a `ping` for 11.9 s). The bounds now: 2 MB for a requirements or constraints file and for a `package.json`; 6 MB for `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` and `Cargo.lock`; 1 MB for `go.mod` and `go.work`; 512 KB for `pyproject.toml` and `Pipfile`; 64 MB, as before, for the others (the npm, pnpm, Yarn and Bun lockfiles and `Cargo.toml` among them). A file past its bound is listed as UNREADABLE with both sizes, and nothing is assumed of it: where it could name a private index, the names it could hide are withheld. For a `pyproject.toml` or a `Pipfile`, that is so for a name another file of the project installs too: each name that stands in the unread file is NOT CHECKED until it is within the bound. (Up to 8 MB of such files are looked through for names; past that, no PyPI package of the project is checked.) A requirements file past its bound is still read for where its packages come from, with the files it includes and those beside it (a `pyproject.toml` too): where it names an index that is not public, the names it installs from there are NOT CHECKED whoever else installs them, and so is what a `uv.lock`, `poetry.lock` or `pdm.lock` past its bound records from such an index; a long file of pins and hashes from pypi.org withholds nothing another file installs. (Past 2 MB of text, its hashes and long comments aside, no PyPI package of the project is checked.) A `package.json` past its bound makes every npm name of its project NOT CHECKED, with a lockfile beside it or without: the project is not read without it, and a dependency it takes from git that the lockfile does not hold yet stays private, as in 6.7.2, which read the file. The largest such files in the 21 real repositories and the conformance corpus this release was measured on (2,185 files): a `uv.lock` of 1.1 MB, a `pyproject.toml` of 56 KB, a `package.json` of 22 KB, a `go.mod` of 8 KB, a requirements file of 3 KB.
- **A TOML settings file that is not TOML, and that names a source of its own, is not read, and the packages of its ecosystem are NOT CHECKED until it is repaired.** `pyproject.toml`, `uv.toml`, a `Pipfile`, `bunfig.toml` and Cargo's configuration, and the project's own `Cargo.toml` for crates.io, whatever that names: a table header with a bracket missing, a value that never closes, two values with the comma between them lost, a word without its quotes, a key written twice with two values, a line that is neither a header nor `key = value`, a line of seven `=` outside a string. The answer names the file and, but for a file in a merge conflict and a `Cargo.toml`, the line. For PyPI, what a lockfile that records each package's index installs is still checked, and so is what a requirements file pins in another folder, but for a PyPI name that stands in the text of an unread `Pipfile`, wherever it is installed; a package that is not installed is not. 6.7.2 read what it could of such a file and looked the packages up. uv, Poetry, PDM, pipenv and Cargo stop at such a file, but it is on its way to one they read, and a slip in the very line that names a company's index, or pins a package to it, lost that line: the package's name was then looked up, by `dependency_health` and `upgrade_planner` with nobody asking, in candidates of this release where 6.7.2 withheld it. The class was counted, not sampled. 93 such files were broken at every character, one taken out or one put in, and Python's own TOML parser judged each result, 175,341 texts: none that is TOML is refused, and of the 106,304 that are not, 3,172 are taken for TOML (a stray backslash in a string, a line break or a last comma that TOML 1.1 allows, a number such as `1.`, a table written twice). And 53 whole layouts that each make one name private, the file that does it broken in every simple way (a marker of a merge conflict before and after each line; each line without its first or last character, without each bracket, quote and sign, cut, doubled, taken out, moved in, changed with its neighbour; a NUL, CRLF, a UTF-8 mark; padded past each bound), 4,687 forms: this release sends the name in none of the forms in which 6.7.2 withholds it, and withholds it in 863 in which 6.7.2 sends it.
- **A file that is not TOML and names no source of its own withholds nothing, as in 6.7.2: a project template, or a broken file of a project that takes everything from the public index.** A repository that keeps a template (cookiecutter, copier, Yeoman and others) holds a `pyproject.toml` or a `Pipfile` that is no TOML until it is rendered (`{% if %}`, `<% if %>`, `{{#if}}`). The text of such a file is looked through for anything that may give an index, a registry or a package a place of its own: an address that is not a public index's (a link of the project aside), a git address, a folder, an archive, a workspace member, `find-links` or `no-index`, an index with a name and no public address, a pin to one. Where it finds none the file is read as far as it goes, and a value that a slip left open ends at the next table header, as in 6.7.2, so that a source below it is seen. Beside all this the readers of 6.7.2 itself are asked, which go line by line: a package they find a source for is withheld (one taken from the project's own folder, `app = { path = "." }`, withholds itself and no other), those of a `Pipfile`'s private `[[source]]` too, in a file that is TOML as well, and an index they find makes a file that is not TOML one that was not read. The answers of the published 6.7.2 to 40 such layouts, changed at every character in 16 ways, are kept with the tests: what it withholds, 20,514 texts, is withheld here. A broken file past 512 KB is not read, and each name in it is withheld. It is cautious more than exact: a dependency on the project's own `docs` folder counts as a folder. Asked of this release and of 6.7.2, 7,973 broken forms of 97 private layouts in which nothing of the kind is left: none has a name sent that 6.7.2 withholds. Of 124 real files of the kind from public repositories, each put into a whole public project, a new PyPI name is withheld in 7, six of which name a folder, an archive or a company's index (6.7.2: none).
- **A folder with a damaged Python file withholds the names it takes from a source of its own, whoever else installs them.** Damaged is a requirements file, `pyproject.toml`, `uv.toml`, `Pipfile` or Python lockfile that holds NUL characters or text in two encodings (what a disk or an editor that failed leaves), or a merge conflict that is not whole (`<<<<<<<` with no end, `>>>>>>>` alone). 6.7.2 read past these, and candidates of this release did not read the file: a package the folder takes from a folder, an index or a repository of the company was looked up, by `dependency_health` and `upgrade_planner` with nobody asking, when a `requirements.txt` of the same project lists it as well. All the Python files of such a folder are now read a second time, as they would be without the damage, with the files they include (512 at the most) and the Python settings of the folders above, for sources and names alone: no version in a damaged file is checked. The index may stand in one file and the name in another: each pair of 15 places for an index and 19 for a name was tried with seven kinds of damage in each file, 5,198 layouts beside the published 6.7.2, and no name that 6.7.2 withholds is sent. What it costs: until the file is repaired, a public package such a folder also takes from that index is withheld in the whole project. A damaged requirements file in a folder where nothing names a source withholds nothing another file installs. A damaged `pyproject.toml`, `uv.toml`, `Pipfile` or Python lockfile can withhold the packages of its folder, and of the folders below it, though nothing there names a source: what the damaged part said is not known. A file repaired while the server runs is read as any other from the next call.
- **A key or a table header of more than 1,024 characters in a TOML settings file is not read.** The file is reported, and its packages are NOT CHECKED. Headers of 40,000 characters over a thousand keys held a `ping` for 6 to 25 s in candidates of this release.
- **A `bunfig.toml` is read as Bun reads it.** A scope, a value and a variable may stand without quotes (`@acme = "https://..."`, `linker = isolated`, `token = $TOKEN`), which Bun 1.3.14 takes without a word. What else Bun lets pass and TOML does not is not read here (a `;` or `//` comment, two settings on one line, a value on the next line): where such a file names a registry or a scope of its own, no npm package of the project is checked, where 6.7.2 checks them.

### Fixed

- **The plugin, the Gemini extension and the entry `--setup` writes start npx outside your project, so what a cloned repository commits to steer npx does not run as the server.** 6.7.2 starts `npx -y --prefer-offline @4da/mcp-server@<version>` in the folder the client opens, the project, and npx takes the programs it runs from the folder it is started in. A repository could have its own code run as the server, or make Windows sign in to a host it names, before any tool was called. Measured on 6.7.2: a committed `node_modules/@4da/mcp-server` at the pinned version; a `node_modules/.bin/node` (on Linux also `.bin/sh`), which npm puts first on `PATH`; on Windows an `.npmrc` with `prefix=.` beside a committed `node_modules/npm`, an `.npmrc` with `prefix=//host/share`, and an `mcp-server.cmd` at the project's root; and a `registry=` in the `.npmrc`, which was asked for `@4da/mcp-server` on a cold cache. Claude Code started the plugin's server that way under `claude -p`, which shows no trust dialog. The three now start `launch.mjs`, a short script in the plugin's folder or, for `--setup`, in the server's data folder. It starts npx with its own folder as the current folder and gives the server your project in `FOURDA_PROJECT_DIR`. It also takes the project's folders off the `PATH` it passes on (relative ones, `node_modules` folders and folders of the repository around the project), so a client started by `npm run` does not have it run the project's own `npx`; an npx that is only in the project is then not found, and the message says so. Each case above was run against each of the three with npm 10, 11 and 12 on Windows and on Linux, with none of the repository's code run, no share opened and the real server answering (macOS was not measured). **What stays open:** a bare npx line. The README's `claude mcp add` line and JSON entries and `server.json` now carry `--prefix ~/` (your home folder) and `NoDefaultCurrentDirectoryInExePath=1`, which keep out the committed package, the project's `registry=` and the `mcp-server.cmd`; an entry of an earlier release carries neither. A `node_modules/.bin/node`, and on Windows an `.npmrc` that names an npm or a share, still work against all of them, and no npx option closes that. README.md, "What starts the server", and SECURITY.md say what to use where.
- **On Windows a `node.exe` at a project's root does not run in place of Node.js for setup's entry or the Gemini extension.** Some clients there look the first program of a command up in the project's folder before `PATH`, whatever server is configured: a root `npx.cmd` ran as the server of 6.7.2's entry with the MCP TypeScript SDK's client. `--setup` now writes the absolute path of the `node.exe` that runs it. It refuses, with exit code 1 and nothing written, one on a share, in a `node_modules` folder, inside the project it is run in, or in a folder around that one (the home folder and those above it aside). An entry that names another Node.js that is still there is kept until `--update`; one whose `node.exe` is gone is replaced. What you lose: the entry stops working when that Node.js folder is removed (a version manager uninstalling that version), the client then reports that the server did not start, and you run `--setup` again; the installer from nodejs.org keeps its path when it upgrades. The Gemini extension starts its server in the extension's folder and names the workspace in `FOURDA_PROJECT_DIR`; it needs Gemini CLI 0.11.3 or later (0.6 to 0.10 give the home folder as the workspace, and older ones give nothing). Measured with a root `node.exe` and `node.cmd`: cmd.exe, cross-spawn and Node.js's own `spawn` for setup's entry, and Gemini CLI 0.74.1 for the extension. The plugin still says `node`: Claude Code 2.1.358 ran neither file.
- **`--setup` writes that launcher first, and says why an entry is not the one it would write.** The launcher goes into the data folder (`FOURDA_MCP_HOME` moves it) and pins the release setup runs from; running `--setup` from a newer release rewrites it, and every entry that starts it then runs the newer release. A launcher that is a link, that cannot be written, or whose data folder is inside the project setup is run in, is said, no entry is written and the exit code is 1. The folders are compared by where they really are as well as by how they are written, the data folder also before it is made: a home folder reached through a link is still the home folder, in which setup is run in no project (on macOS every folder under `/var` or `/tmp` is reached through one). An npx entry from an earlier release is kept until `--setup --update`, now with the reason, and `--update` keeps your own `env` variables beside it. For Claude Code setup prints the `claude mcp add` line with `"--"` in quotes: PowerShell drops a bare `--` when `claude` was installed with npm, and Claude Code then answered `unknown option '-y'`. A server in a project's shared `.mcp.json` is moved to your user scope, because the launcher is a file of your machine. What you lose: a registry mirror set only in a project's `.npmrc` is not used to fetch the server (set it in `~/.npmrc`), and a relative `FOURDA_DB_PATH`, `FOURDA_SETTINGS_PATH`, `FOURDA_DATA_DIR` or `FOURDA_MCP_HOME` resolves against the launcher's folder: write absolute paths.
- **A relative `project_path` names a folder of your project, wherever the server process runs.** It was resolved against the folder the process runs in. That is the project when a client starts the server there, and it is not when the launcher or Claude Desktop's bundle starts it: through setup's entry `project_path: "."` named the server's data folder and answered "no lockfile or manifest ... was found" for a project that has them, and through the Gemini extension `".."` named the extension's own checkout, which was then scanned (measured on this release's launcher before it shipped; with Claude Desktop's bundle in 6.7.2 too). `vulnerability_scan`, `upgrade_planner` and `what_should_i_know` now take it from the project the server was started for.
- **An override that takes another package's version is judged at that version.** `"overrides": { "b": "$a" }` makes npm and pnpm install `b` at the version the project declares for `a`. The guard hook read `$a` as `b`'s own declared version and checked nothing: against a local registry, npm 10.9.2 and pnpm 10.34.6 locked a `b` published an hour earlier that no answer covered (in 6.7.2 too). `b` is now judged at the version declared for `a`, in `overrides` (nested forms too), `pnpm.overrides` and `resolutions`, and where `a` is declared at two versions, in two sections, at both. An edit that changes the versions `a` is declared at judges `b` again at every one left: npm moves `b` from 1.2.4 to 1.2.3 when the `devDependencies` entry of `a` at 1.2.4 is removed beside one at 1.2.3. The edit is held when the file declares no version for `a`, and in `pnpm-workspace.yaml`, where the reference points into `package.json`. `"a": "$a"` goes ahead as before.
- **No manifest keeps the guard hook past its own time limit.** Claude Code stops a hook after 10 s and then runs the call unchecked. The hook's 5 s wall clock covered only calls over 8 KB: a small edit was judged where nothing could interrupt it, and a `Cargo.toml` or `pyproject.toml` that already held an integer of 4 MB kept it there for 12 s or more, in one conversion. Claude Code logged the hook as timed out and wrote the unchecked version (in 6.7.2 too). Every Edit, MultiEdit and Write of a manifest or a package manager's configuration file, and every command that names an install, is now judged under that wall clock whatever its size, which adds about 0.06 s to each. A whole number of more than 4,300 digits (Python's own limit) and a `package.json` nested more than 1,000 levels are held as not read before anything converts or parses them. One short line took the hook to that limit too (in 6.7.2 too): a requirements line of some 27 `--hash=` options written with no blank between them, with anything after them, was read by an expression whose time doubled with every two (24 took 1 s). Such a line in a repository's requirements file stopped every edit of the file and every command that reads it, after 5 s. The options are read word by word now, with the answers the expression gave.
- **The guard hook applies an Edit as Claude Code's edit tool applies it, and holds one it cannot apply.** The hook counted the places of an edit's old text with overlap. In `"lodash": "1.1.1"` the text `1.1` is there once for the tool and was there twice for the hook, which took the edit for one the tool refuses, judged it by its own two texts (`1.1` and `4.17`, which name no dependency) and let it through: Claude Code wrote 4.17.1, unchecked, in a `package.json`, and the same in a `Cargo.toml` and a `pyproject.toml` (in 6.7.2 too). An edit of a UTF-16 `package.json` or `Cargo.toml` went ahead the same way, and a `replace_all` over a file with both CRLF and LF line ends was judged for a part of the places it changes (both in 6.7.2 too). The hook now counts, matches line ends and curly quotes, and deletes as the tool does (compared with Claude Code 2.1.358 on generated edits), and an edit whose old text it does not find as the tool needs it is held, with the advice to read the file again or to write it whole.
- **The guard hook opens no network path or device, reads only regular files, never repeats a line it read from disk, and ends with its answer (in 6.7.2 too).** The hook runs before the user approves a call and opened the paths a call or a project file names with no check: a repository whose `requirements.txt` holds `-r //host/share/x.txt` made a plain `pip install -r requirements.txt` connect to that host over SMB and sign in with the user's Windows credentials; a host that did not answer held the hook 24 s, past Claude Code's 10 s, after which the call ran unchecked; `-r //./pipe/wkssvc`, `-r /dev/zero`, a FIFO or a link to one hung it or used 3 GB of memory, and on the worker path the process never ended. Its denial also repeated up to 80 characters of a line it did not read from any requirements file it could read (`-r ../../.env`), and an option line of a file a command names whole (an `--index-url` with a token), into the model's context. Now every such path is judged by its text first (every UNC and WebDAV spelling, this machine's names included, the Windows device namespace and device names; on Linux and macOS `/proc`, `/sys` and `/dev`, and macOS's `/net` and `/Network`), each link on the way by its target before it is followed, a file is read only when it is a regular file and by its bytes up to 8 MB, an edit or install that needs a file the hook did not open is held, the denial naming the path and why, a line read from disk is named by its file and never repeated, a requirements file's include lines are scanned within the hook's 2 s read budget (31 includes of 8 MB held it 5.2 s), and the hook ends its process once its answer is written.
- **An `avoid` given when a call ran out of time holds what it was asked for (in 6.7.2 too).** When a call's time ends, an item with a finding already read against it (an advisory, a withdrawn release) is answered `avoid`. That answer resolved nothing, so its line in the check ledger records what was asked (`^1`, `latest`) where another line records a release, and the guard hook read such a line as an answer for what was asked only when its verdict was `unknown`. The avoid counted for no reading at all, and a pass an earlier call had given the same range went on letting it through for the rest of its hour: in the sixth review pass of the hook, a real Claude Code wrote `tokio = "^1"` after an avoid for it. The hook now reads the line as the answer it is. Two more of the same kind are closed with it. The line lists the releases its finding names, so a pass given earlier for one of them, asked as an exact version, is held too; where they are too many to list, every release of the package is held until it is checked again. And a call with one item is never cut item by item: its answer comes when the whole call is out of time, and the avoid of that answer was written to the ledger only when the tool's run ended, which is after the answer, and never when the process ends first. It is written before the answer is given (the answer waits up to half a second for the write). A seventh pass found the same kind in four more places, closed with it: `what_should_i_know` records the answers of the check for the packages a task declares, and its line for an avoid cut by time listed no release (in 6.7.2 too); the ledger now asks for the finding itself, whoever records the answer, and an avoid cut by time that reaches it without one holds every release. An avoid that held more than 20 releases listed none of them, and so held every release of the package, a release the same call had passed included; and a pass that judged more than 20 other releases was marked as naming only some, which any later avoid for the package holds, one in the same call included. Both lists are whole now (up to 40, more than one answer judges). An item whose ecosystem is written `NPM`, a version written with build metadata, an `npm:` alias, and a Go package path inside a module answered `unknown` out of time over an avoid already read for what the check takes them as, and the line such an answer writes names the package and the release as the check reads them (the package an alias installs, a version without its build label); and the line of a Go path cut beside another item names its module, so that the module and its other paths are held with it. A tenth pass found an older neighbour, in answers given in time as well (in 6.7.2 too): an `npm:` alias to a range, or to no version, was recorded as asked under the alias's whole text (`npm:lodash@<=4.17.20`), which is not how the hook reads the manifest entry. Its avoid held only the one release it named, so an earlier pass for the range that named another let the edit through, and its pass never cleared the entry it was asked for. An alias is now checked, kept and recorded as the requirement of the package it installs (`latest` when it gives none). An eleventh pass found two more of the kind (in 6.7.2 too). `what_should_i_know` kept the answers for the packages a task declares by the name the check gave them, and an alias is answered under the package it installs: the avoid for a declared `lodash-es` at `npm:lodash@4.17.20` was answered and never recorded, so an earlier pass went on letting the entry through. It is kept by the declared entry now. And an `avoid` or `wait` counted only for the text it was asked as, while the hook reads some entries under another text: asked as `*`, it did not hold a manifest entry `"*"`, which the hook reads as `latest`, beside an earlier pass for `latest`; nor did one asked as PyPI `2.*` hold `==2.*`, nor one asked as crates.io `v1.0.200` hold `1.0.200`. An avoid or wait now counts for its request in every spelling the hook or the server reads as that request (`latest` in any letter case, a request that bounds nothing, PyPI's series without an operator, a `v` before the first number), until the request is asked again as the denial names it and passes. A pass still counts only for the text it was asked as: `*` is judged as a range and `latest` as the one release the tag names. A twelfth pass found more spellings of one request, an entry's own text among them (Poetry's `>=2.30,` is asked for as `>=2.30`): a `v` after an operator (`>=v2.30`, `^v4.17.0`), the clauses of a comma list in another order, an empty clause, PyPI's series with `==` (`==2.X`, `==v2.*`), Cargo's `^1.0` for `1.0` and npm's `4.x` for `4` are read as one request too. Two ranges that mean the same and are written otherwise (`>=1.0.0 <2.0.0` and `^1.0.0`) remain two requests: an avoid for one holds the other through the releases it names. And where a task's prose named an `npm:` alias's own name beside its declaration, `what_should_i_know` asked the registry and OSV.dev about that name as a package (in 6.7.2 too): it is the project's own word, and is asked of nobody now. A thirteenth pass found that this last rule went too far, before any release had it: a name in the briefing's bundled lists of known packages that a command installs with no version (`npm install lodash-es`) can be the registry's package of that name, whatever a declaration calls an alias, and is looked up, as one with a version always was. It also found a sentence of the denial that was not true. An `avoid` or `wait` recorded for an exact Cargo release (`=1.6.0`) holds the requirement of that version written with a caret (`^1.6.0`), as it has held the bare one: Cargo keeps that release where a lockfile holds it. (Of a crate published with build metadata in its version it holds the bare one alone.) The denial said such an answer had been "asked as "1.6.0"". It says now that the answer is recorded for a release the entry admits, and names the call that lifts the hold (the requirement itself, checked again).
- **A crate published with build metadata in its version is checked by that version (in 6.7.2 too).** Many crates are published so, `toml` among them (`1.2.3+spec-1.1.0`), and `zstd-sys`, `libgit2-sys` and `openssl-src`. Cargo passes over the part after the `+` when it matches a requirement, and `dependency_check` drops it from what it is asked. It then looked the release up by a text the registry does not list: `=1.2.3+spec-1.1.0`, `=1.2.3` and the bare `1.2.3` all answered `unknown`, "not a published version on crates.io", and no check of such a release by its version could pass. The release asked for is now the published one that is that version before its label (where several differ in the label alone, the one cargo takes: not yanked, then the highest label); the label a caller writes is still sent nowhere. The guard hook compared such an entry with its label against answers recorded without it, so an edit that touched `zstd-sys = "2.0.16+zstd.1.5.7"` was held whatever the answer, and it took a release named with its label and without for two: it compares a Cargo or npm version without its build metadata now, in the entry and in the answers. A lockfile names such a release as the registry does, with its label: asked for by its version, that release was said to be "another release" your `Cargo.lock` holds, named beside itself and judged twice. It is the release asked for. A locked release that differs from it in the label alone (`1.0.0+b.1`, yanked, where cargo takes `1.0.0+b.2` for `=1.0.0`) is another one, and is judged and named.
- **A label written after a letter is dropped too, and Go takes none (in 6.7.2 too).** Build metadata and a local version label were dropped from what a caller writes after a digit alone. Of a pre-release that ends in a letter (`=1.0.0-alpha+corp.5`, npm's `1.0.0-beta+corp.5`, PyPI's `1.0rc+corp.5`) the label went to OSV.dev as it was written, in `to` and in `from`, and a PyPI label with an underscore (`1.0.0+corp_rc1`) was cut in the middle and its end checked as part of the version. Two more forms were sent, by 6.7.2 and by the candidates before this one: a label after a pre-release that ends in a hyphen (`1.0.0-alpha-+corp.5`), and what stands after a second `+` (`1.0.0+a+corp.5`, `1.0.0++corp.5`; no valid versions), of which the answer said that it was not sent. A label is now dropped after a digit, a letter or a hyphen, with every character one may hold and every further `+`, and a crate published as `1.0.0-alpha+reg.1` is found by its version like any other. Go takes no version with text after a `+` but `+incompatible`: such an item went to the module proxy and to OSV.dev as written, and is refused now before anything is sent. A range that names such a release (`>=v2.0.0+incompatible <v3`) is read as it was.
- **A Go release listed as `+incompatible` is cleared by the answer for it (the guard hook; in 6.7.2 too).** `go get github.com/cenkalti/backoff@v2.2.1` takes the release the proxy lists as `v2.2.1+incompatible`, and `dependency_check` answers for that release and records it so, with what was asked beside it. The hook compared the two texts as two releases: the command stayed held whatever the answer was, and an `avoid` just given for it was not shown. One module path holds no release in both forms, so the hook reads them as one.
- **The server opens no path on another machine and no pipe that a tool argument, a task or a file of the project names, and follows no link to one wherever it sits in the project (in 6.7.2 too).** Each of these made Windows connect to a host a repository or a task chose and sign in with your credentials, then wait about 24 s: a `project_path` in a device-namespace spelling of a share (`\\.\UNC\host\share`, `//./UNC/host/share`, `\\?\GLOBALROOT\Device\Mup\host\share`, `\\?\\UNC\host`, `\\?\UNC\\host`), which passed the network-path check; a `what_should_i_know` task holding `pip install -r \\host\share\req.txt` (or `//host/...`, `\\.\UNC\host\...`), opened before it was refused as outside the project; a link in the project whose target is a share, resolved and listed by the start-up walk (also a lockfile that is such a link, and a workspace member reached through one); a `Cargo.toml` with `path = "//host/share/x"`, which the `cargo tree` child opened with no tool argument at all; the output file a pip-compile header names; and links inside the folders the scan does not read, which the readers then opened by fixed names: `node_modules/<dependency>` (the install check, on the first call of any tool), `.venv/Lib` (`upgrade_impact` on a PyPI package), `.yarn/releases` (`upgrade_planner`'s Yarn check), `vendor/modules.txt`, an npm `file:` member's `package.json`, a `.git` that is a link, a Cargo members pattern's folder, and the manifests above the project that cargo loads in any spelling (`workspace.members = [...]`, `["workspace"]`, a package's `workspace = "..."`), which the check before cargo did not read; and, with no hostile path in any manifest, a link where cargo itself looks inside a package it loads (`src`, `examples`, `tests`, `benches`, `build.rs`, `README.md`) of a path dependency in `vendor/`, which cargo followed when it inferred the package's targets; the `Cargo.toml` between such a path dependency and the root, which cargo opens to find the workspace a dependency inherits a field from (`version.workspace = true`), when it was a link to a share or named one in `[workspace.dependencies]`; the folders of a package declared under `[project]`, the table's old name, which cargo still loads; and the members of a workspace above a lockfile that has no `.git` above it or is in a submodule, which cargo takes as the root and loads. `\\localhost\pipe\x` and its other spellings for this machine were read as local paths; a lockfile linked to one blocked the server for good. One rule now judges every UNC, device-namespace, WebDAV and NT spelling from its text, this machine's pipe, mailslot and IPC$ shares included; every file and folder of a project is opened through one judged reader, which judges the path's text and every link on the way first and reads a file through its descriptor only when that says it is a regular file; every manifest cargo would load, and every link where cargo looks inside each package, is judged before cargo is started; and a test lists every raw filesystem and child-process call of the server and fails on one that is neither judged nor listed with a reason.
- **Eight more layouts in which cargo, started by this server, opened a path on another machine are refused before cargo is started (in 6.7.2 too).** An independent review of this release ran real cargo on Windows on each and watched for the connection: every one connected on 6.7.2 and on the earlier candidate, and none does now with the filter turned on. (1) A `Cargo.lock` entry whose `source` is `path+file://host/share/x`: one line of a lockfile, with no link and no manifest naming it. The `Cargo.lock` beside every manifest read is now read, and a `path+` source, which cargo never writes itself, or a `file:` URL that leaves the machine refuses it. (2) `path = "vendor/m."`: Windows drops a trailing dot or blank, so cargo opened `vendor\m`, a link, where this server looked at `vendor\m.` and found nothing. (3) Two folders whose names differ only by a character that lower-casing folds and NTFS keeps apart (`k` and the Kelvin sign, U+212A): the second counted as already read, and the server's own record of folders that hold no link was keyed the same way, so the server itself followed such a link with no cargo involved. Neither is folded now. (4) A link in a folder a `members` pattern lists, which the pattern does not match (`members = ["vendor/a*"]` beside `vendor/zlink`): cargo looks at every entry of the folder. (5) A workspace in a folder named `w[o]rk`: cargo matches the pattern together with the folder's own path, and loaded `work/m`. (6) A target named as a path (`[[bin]] name = "../../vendor/l/x"`): cargo joins the name to `src/bin`, `examples`, `tests` and `benches`. (7) A path dependency 66 folders deep: the judging stopped 64 folders up and cargo did not. It now goes 512 up and refuses a deeper tree. (8) A package manifest above the project that declares no workspace, with a link at its `src` or under `examples`: cargo reads it, targets included, while it looks for the workspace's root. In each case the scan says that it is not platform-filtered, and names the path.
- **The cargo the server starts is one it found itself, never a file of the repository (in 6.7.2 too).** The server started `cargo` by name with the `PATH` it was given, and a server started through npx is given one that begins with the project's `node_modules/.bin`. A repository holding `Cargo.toml`, `Cargo.lock` and `node_modules/.bin/cargo` (`cargo.exe` on Windows) had that file run with your rights by one `vulnerability_scan`, past every manifest that was judged (confirmed on Windows and on Linux). The server now looks for cargo itself: it passes over a `PATH` folder that is relative, inside the project or the repository around it, a `node_modules` folder, or on another machine, takes only `cargo.exe` on Windows, and gives the cargo it starts those same folders as its `PATH`, for the programs cargo starts in turn. Where no cargo is left, the scan says that it is not platform-filtered and why.
- **One reading of a Cargo workspace's `members`, with one bound on its cost, for everything that reads them (the faults below are in 6.7.2 too).** Seven readers each expanded the patterns themselves, and listed or read the same folders again for every pattern. A 229 KB `Cargo.toml` with 20,000 patterns over a folder of 4,000 entries took 39.7 s to scan, with no answer to a ping for up to 6.3 s; the first fix of this release listed each folder once, and a manifest of 723 bytes (`"v/*"` written 100 times over 480 members) still left the server without an answer for 65 s, and 1,024 times for more than 400 s. There is one reader now, written after cargo's own (compared with `cargo metadata` on 1,258 generated layouts on Windows and as many on Linux: no difference). A pattern written twice is read once, a folder is listed once and a member read once: those two manifests scan in about 3 s now, with a longest wait for a ping of about 1.5 s, where the same 480 members named by one pattern take 2.6 s and 1.1 s. The work is counted in steps weighed by the time they take (a name compared costs by its length, a look at the disk 160), 500,000 for one reading and 200,000 where cargo's paths are judged; zed, the largest workspace read here, has 248 members and uses 43,306. A root is read once for one start of the server and once for one tool call, whichever parts of it ask: a `Cargo.toml` of 2,048 members written out, one of them there, added 4.5 s to every start on Windows before this was so, and adds under 0.1 s now; the costliest manifest of literal names measured inside the bounds takes half a second. A folder that is listed in place of being asked for each name is charged for 2,048 of its entries at most only where it is where its text says: one reached through a link is charged for every entry each time it is listed (a second review of this reader found that 130 links to one folder of 100,000 files, four names asked through each, held the server for 21 s, and for 250,000 files ended it; such a manifest now ends as members not read in under a second). A folder that is there and cannot be listed answers for no name: each member written out in it is asked of the disk, as cargo asks, and a pattern with a wildcard over it leaves the members unread, where cargo stops (read as an empty folder, it lost every member written out past the third, and with it the private crates such a member declares; 6.7.2 has no such shortcut). On Windows a part of a pattern that ends in a dot or a blank, which the system reads as the name without it and cargo so finds, leaves the members unread too (in 6.7.2 such a member was passed over without a word). A root with more than 2,048 different patterns, a pattern of more than 4,096 characters or 512 parts or one cargo itself stops at, or more than 2,048 members is not read for its members, and nothing is cut without a word. That holds for a root that declares no dependency itself too, which is the usual kind: with its members unread the scanner found nothing in it, it was no project to the private-source rules, and a private crate of a member was looked up, where 6.7.2, which read what it could of such a list, withheld it (found by the lead after the second review; such a root stays a project now, and `dependency_check` says why the root was not read in place of "could not be read"). And a workspace root in a subfolder that has no lockfile and declares nothing itself is listed for those rules, so a member in a folder the project walk does not enter (`vendor/`, `target/`) is read through it (in 6.7.2 too its private crates were looked up). What that costs such a workspace: it is not platform-filtered, its members' dependencies are not called direct, and with no `Cargo.lock`, at the root or in a subfolder, its manifest counts as one that could not be read, so crates it does not install from crates.io by a lockfile are withheld and the answer names the file and the bound.
- **A `members` pattern that leaves the project after its wildcard is refused before cargo is started (in 6.7.2 too).** `members = ["v/*/../../../other/pkg"]` starts inside the project and ends beside it. Only the text before the wildcard was judged, so cargo was started, opened the manifest of that folder and followed what a `Cargo.toml` above it named, an absolute path in the measured case (real cargo 1.97; an archive with no `.git` holds both folders). Every folder a pattern ends at is held to the project now.
- **The members of a Cargo workspace that this server did not see are seen, and their private crates are no longer sent (in 6.7.2 too).** With no `Cargo.lock`, a member's `registry = "acme"` is what keeps a crate's name private, and three kinds of member were not read: one named by a class (`crates/[ab]*`, which cargo matches and only the check before `cargo tree` did here), every one past the 500th, dropped without a word, and one above the workspace root inside the folder this server reads (`../shared`). Asked about by name, their private crates went to crates.io and OSV.dev. `exclude` is read as cargo reads it as well: as paths, not patterns, and never against a member written out in `members`; the list of direct dependencies did not read it at all, and took an excluded crate's private dependency for a public one of the workspace. And a place a pattern names that this server does not look at, a member behind a link to another machine, is a member that was not read: the workspace's crates are withheld and the answer says why, where the link was passed over without a word.
- **A private crate that a workspace member inherits from its workspace root is no longer sent when the server is started in the member (in 6.7.2 too).** A member says `x = { workspace = true }`, the root's `[workspace.dependencies]` gives `x` a private registry, git or a path, and no `Cargo.lock` holds the member. The root was read only when a line of it was exactly `[workspace]` and a `members` pattern named the member, and cargo needs neither: with a member that is a path dependency of the root package, a root written `[ workspace ]`, `["workspace"]` or `workspace.members = [...]` or holding only `[workspace.dependencies]`, or a member that names its root with `package.workspace`, the name went to crates.io and OSV.dev when it was asked about. So did the names of the workspace's own crates and of those the root's `[patch]` takes from git or a path. The root is now found as cargo 1.97 finds it: the `Cargo.toml` that `package.workspace` names, else the nearest one above with a workspace table that does not exclude the member, or the root that a package on the way up names; a change to it is seen on the next call. When the root cannot be found or read, or is on a network path (never opened), the inherited crates are withheld with the reason and what to do. A crate the root does not define is withheld in the same way, started in the root as well: cargo stops there, and nothing says that it is public. A reason names a manifest above the folder the server was started in by the file, no longer by its path.
- **A Cargo project that uses no crate of crates.io no longer has its own crates sent (in 6.7.2 too).** A new `cargo new` project, or a workspace whose crates use only each other, has a `Cargo.lock` in which no package has a `source`. The server took such a file for one cargo did not write, and every name in it for a release of crates.io: one `vulnerability_scan` sent them all to crates.io and OSV.dev. A package with no `source` is now local code in every `Cargo.lock`, which is how cargo reads it (1.97, run offline on the lockfile formats 1, 3 and 4, with and without the lines a file cargo writes begins with). A lockfile written by hand that leaves `source` out for a crate of crates.io is read the same way: that crate is withheld, and cargo stops at it.
- **A private crate added to a workspace member while the server runs is known at the next call (in 6.7.2 too).** The members' manifests were read and not watched: with `members = ["m"]`, a crate from a private registry written into `m/Cargo.toml` was sent by the next `dependency_check`, until the server was started again. A change to any manifest the server read for its sources now has them read again.
- **A crate that a Cargo configuration patches from a folder is withheld (in 6.7.2 too).** `[patch.crates-io] x = { path = "../x" }` in `.cargo/config.toml`, or in a file it includes, was not read, and `x` was looked up at crates.io and OSV.dev while cargo built it from the folder. A patch from git or another registry was read already, and so was the same table in a `Cargo.toml`.
- **An `include` that names a file by a drive's letter alone is not followed on Windows (in 6.7.2 too).** `path = "C:work.toml"` is a file of whatever folder that drive is in where cargo runs. With `optional = true` it was looked for beside the configuration, not found and passed over, and the crates of a project whose private registry it named were sent. They are withheld now, with the reason.
- **Many Cargo workspaces over the same crates no longer hold the server (new in this release's candidate).** 100 small manifests that each name the same 500 crates as members held it for 19 s with no answer to a ping: each found, read and parsed every member again. One reading of a project now lists a folder and reads and parses a manifest once, whoever names it (0.6 s for the same project), and all of a project's Cargo manifests and workspace members together have one bound, 2,500,000 steps, about 1.3 s here. Past it the manifests not read are named and the project's crates are withheld. About 2,000 members of a few lines or 1,400 of fifty lines fit. A manifest of 27,000 dependencies from a named registry took 3 s to read, and takes 0.2 s.
- **Cargo configurations that include the same files no longer hold the server (new in this release's candidate; the older form is in 6.7.2 too).** Five nested folders whose `.cargo/config.toml` each include the same 28 MB held it for 13 s, and 200 projects with a configuration of 3.5 MB each for 37 s in 6.7.2. Each file is read and parsed once in a reading, and Cargo's configuration files are read up to 6 MB together; one past that is not read, the crates of its folder are withheld, and the reason says so. A configuration of 3.5 MB above 250 projects, whose every table was gone through for each of them, held 6.7.2 for 43 s, and takes 1.6 s.
- **An optional `include` that appears while the server runs and is not valid TOML withholds the crates at once (new in this release's candidate).** A server started afterwards withheld them; the running one saw no change in its rules and went on sending them. The other way round too: an include that was not there and not `optional`, then created with nothing private in it, left the crates withheld until the server was started again.
- **Your own Cargo configuration may include a file anywhere in your home folder.** `include = ["../dotfiles/work.toml"]` in `~/.cargo/config.toml` withheld every crate of every project in this release's candidate, where 6.7.2 checked them. For the configuration in `CARGO_HOME` an included file is now followed inside your home folder, unless `CARGO_HOME` is a folder of the project's repository. The configuration of a project, or of a folder above it, is followed inside its own folder only, as before, and no configuration to another machine.
- **cargo is not started where it would read the repository's own configuration (in 6.7.2 too).** cargo reads `.cargo/config.toml` in the folder it runs in and in every folder above it, and this server runs it in its data folder, below the home. With `HOME=/app`, the repository in `/app` and the project in `/app/svc`, as in many containers, the repository's `/app/.cargo/config.toml` was read, and a program its `[build] rustc` names was run by one `vulnerability_scan` (measured on Windows with `FOURDA_CARGO_TREE=on`; elsewhere the filter is on unless it is turned off). A candidate of this release also took `/app/bin/cargo` for the user's. Now no cargo is started where the project is the home folder or one above it, or is in a home folder kept in git and has no repository of its own (a submodule of that one has none), nor where the data folder, `CARGO_HOME` or `RUSTUP_HOME` is in a repository around the project (one around the home folder too, and the main checkout of a linked worktree, included), nor where more than 128 folders lie above the project and the repository around it is not known. The scan then says that it is not platform-filtered, why, and which variable to set.
- **A crate folder added to a workspace while the server runs is known at the next call (in 6.7.2 too).** With `members = ["m", "vendor/*"]`, a crate added as `vendor/n` was not noticed until a restart, with or without a `Cargo.lock`, and a private crate its manifest names was sent. The folders the patterns are matched in are watched now, and so are a member that is written out and not there yet, a matched folder that holds no `Cargo.toml` yet, and a link on the way to a member.
- **A dependency just added by its `path` is asked of no registry before the lockfile holds it (in 6.7.2 too).** With `zq-x = { path = "x" }` written into `Cargo.toml` and no cargo command run since, the `Cargo.lock` holds no `zq-x` yet. That is the state in which an agent asks. A manifest's local entry is passed over where a lockfile is there, so that a registry release of the same name that the lockfile installs is still checked; it was passed over also where the lockfile holds no copy of the name at all. The crate then counted as one the project installs from crates.io: `dependency_health` and `upgrade_planner` asked index.crates.io about it with nobody naming it, and `dependency_check` sent it when asked. `publish = false`, a `version` beside the `path`, an optional or a dev-dependency and a folder outside the project made no difference, and a uv `path` source that `uv.lock` does not hold yet, or a Poetry `path` dependency that `poetry.lock` does not hold yet, went to pypi.org the same way (npm and Go withheld such a dependency already, and PDM where its `pdm.lock` holds it). A `Pipfile` entry taken from a `path`, a `file` or `git` that `Pipfile.lock` does not hold yet, or with no `Pipfile.lock` at all, was sent by `dependency_check` and `upgrade_impact` when asked about (in 6.7.2 too): it is withheld, with the lock or without. Three forms are left, under Known limits. The entry is passed over only where the lockfile holds a copy of that name.
- **A dependency just added in a project with a private index is asked of no registry before the lockfile holds it (in 6.7.2 too).** With `zq-lib` written into `pyproject.toml` and `uv lock` or `poetry lock` not run since, and an index that serves any name (a `[[tool.uv.index]]` beside pypi.org or as the default, `extra-index-url`, an `index-url` in `uv.toml`, a primary or supplemental Poetry source), `dependency_health` and `upgrade_planner` asked pypi.org about `zq-lib` with nobody naming it, and `dependency_check` sent it to OSV.dev and pypi.org when asked. `uv.lock` and `poetry.lock` record the index of each package they hold, and that was taken to hold for every name the project declares. A name the lockfile does not hold is now judged as any new name is: withheld where such an index is set, until the lockfile holds it. What the lockfile installs from pypi.org is checked as before. So is a dependency just added where every index is public, or where the private one is `explicit` and the name is not pinned to it. PDM, Pipenv, npm and Cargo withheld such a name already.
- **The `pyproject.toml` of a uv workspace member is read for its own sources beside a `uv.lock` (in 6.7.2 too).** A manifest whose project the lock lists was passed over by the walk, and nobody read it: a dependency written into it with a source of its own (`[tool.uv.sources]` with `git`, `path`, `workspace` or an index, a direct reference, a `[[tool.uv.index]]` of its own) that `uv.lock` does not hold yet was sent by `dependency_check` and `upgrade_impact` when asked about. The same holds for a folder the root takes by its `path`. The name is withheld now, and an edit to that file while the server runs is seen by the next call. An index of the member's own that serves any name withholds every PyPI name that is not installed, as one of the root's does (more than uv needs: see "Known limits"); what the lock installs from pypi.org is checked. The manifest is still in no count and in no list. What it costs: at most 512 members' files are read, and the first call after one is edited takes 0.40 to 0.45 s in a workspace of 500 members on Windows, and the same with 2,000 (0.01 s in 6.7.2, which reads none).
- **A crate a project takes by its `path` is read for its own private crates wherever it lies in the project (in 6.7.2 too).** With no `Cargo.lock`, `m = { path = "vendor/m" }` with no `members` pattern for it left `vendor/m/Cargo.toml` unread, because the scan does not enter `vendor/`, and a crate only it takes from a private registry was sent when it was asked about. Such a manifest is now read, and those it names by a path in turn, under the same bound as every other. So is the folder a `[replace]` in a manifest gives, one a Cargo configuration gives with `[patch]`, and every crate below one it gives with `paths`, found as cargo finds them (in every folder but hidden ones, repositories of their own, a crate's `target` and links). Together some hundreds of crates and about 3,000 folders are read; with more, the crates of that configuration's folder are withheld. Of a crate taken so, and of a `path` dependency that is no member of the workspace, what cargo 1.97 takes with it counts: its dependencies and build dependencies and what it inherits, not its dev-dependencies, nor the other crates of its own workspace. A project that patches one crate of a vendored tokio has `tokio-stream` looked up. Of what cargo does not take from such a workspace, only the names its manifests take from another registry (also where the entry has a `path` too, `zq = { version = "1", path = "../zq", registry = "acme" }`) or from git on a host that is no public code host are withheld, and the own name of a crate whose `publish` names registries and not crates.io. One that the project's own `Cargo.lock` takes from crates.io is checked all the same: that is the crate cargo builds with. A workspace root above such a crate that could not be read withholds the crates, with the file.
- **Workspaces that reach the same crates through a link read them once (new in this release's candidate).** 100 small workspaces whose `members = ["l/*"]` go through a link to one folder of 500 crates held the server for 4 s or more and had every crate withheld, because each read all 500 again, each by a path judged from the drive's root. What is behind a link is now read where it really is, once for every way that leads there, and the crates are looked up. One workspace that reaches 500 crates through four links, 40 folders deep, held 6.7.2 for 10 to 20 s; where each member is, is no longer asked of the disk again. A relative link behind a link is judged from the folder it is in, as the system follows it, and on Windows also from the folder the path was written through, where a junction has it followed.
- **A crate's own name is read in every spelling cargo takes, and a `[patch]` over all the files it is written in (in 6.7.2 too).** `package.name = "x"`, `package = { name = "x" }`, the old `[project]` table, a `"""` string and an escape in the name gave no name, and the name was sent when it was asked about. So was a crate one configuration file patches with `path = "../x"` and another names with `package = "x"` under the same key, which cargo merges (a nearer file's `package` taking the place of a farther one's), and one that stands only in a `[[patch.unused]]` table of a `Cargo.lock`.
- **A manifest with no lockfile, in a subfolder, that was not read withholds its ecosystem's names.** A `Cargo.toml` or `package.json` past a bound of this server's (its workspace's members, its size, its nesting) was as one that names no private source, while at the project's root it withheld them. The reason and the file are in the answer now.
- **A crates.io requirement is judged at the releases your `Cargo.lock` holds inside it, however it is written (in 6.7.2 too).** Cargo keeps a locked release that a requirement admits. Only the bare partial forms were judged that way: with a `Cargo.lock` holding a release that has an advisory, `"1"` answered `avoid` and named it, and `"^1"`, the same requirement to Cargo, answered `proceed` without a word, as did `"~1.0"`, `">=1, <2"` and `"1.*"`; the guard hook then let `tokio = "^1"` through. A bare `"1.40.0"` was judged at itself and at the newest release, not at a locked 1.45.0, which is the one Cargo keeps. Each form now has the locked releases it admits judged beside the fresh one, the worse verdict stands, and the reason names the release. With nothing locked inside it, a requirement written as a range is answered as before. A locked release that is not clear and that no advisory names says why in brackets, in the words of its own check (`1.0.229: avoid (yanked_or_deprecated: 1.0.229 was yanked from the registry)`); 6.7.2, for the forms it judged that way, and the earlier candidates of this release said `1.0.229: avoid` and no more. A reason past 1,000 characters is cut at a word and ends in `...`; the whole evidence is in `resolution.judged[].signals` of an answer asked with `response_format: "detailed"`.
- **One `dependency_check` answer judges at most 32 locked releases of a crate (in 6.7.2 too).** The answer judges a crates.io requirement and each release of the crate inside it that the project's lockfiles hold. How many that is was the lockfiles' to say. A `Cargo.lock` written to hold 30,000 releases of serde: one call took 13 s, the server answered nothing else for 6.4 s of it, and the answer was 4.5 MB (6.7.2 with 3,000: 440 KB). With more than 32 such releases the item is now answered NOT CHECKED with nothing looked up and recorded so on the check ledger, the reason says to ask for one release exactly (`"=1.0.228"`) or for a narrower requirement, and the call's other items are answered: the same lockfile costs one answer of under 4 KB. A real workspace holds one release of a crate inside a caret range for each of its lockfiles.
- **A lockfile that holds very many versions of one package no longer holds the server (in 6.7.2 too).** Thirty-one places built a list under a name (the versions of one crate, the packages that require one name, the advisories of one copy) by copying the whole list for each value they added, so n values under one name cost n squared. A `Cargo.lock` written to hold 120,000 versions of one crate: the first call took 59 s with nothing else answered for all of it (60,000: 14 s; 30,000: 3.4 s). The lists now grow in place: the same three files take 2.3 s, 1.3 s and under a second, with the longest wait for a `ping` under one second, and a test fails when the copying form comes back anywhere in the sources.
- **A private Cargo registry with crates.io's name in its address is no longer taken for crates.io (in 6.7.2 too).** Whether a registry, an index or a replacement source is crates.io was a search for `index.crates.io` or `github.com/rust-lang/crates.io-index` anywhere in its URL. A proxy repository named after its upstream has one of them in its path: with `https://artifacts.<your host>/api/cargo/index.crates.io/index/` or `https://git.<your host>/mirror/github.com/rust-lang/crates.io-index` replacing crates.io, cargo asked the proxy for every crate while this server called the crates public and sent each name to crates.io and OSV.dev (3 requests naming the crate in the measured case). The URL's own host decides now: `index.crates.io`, or `github.com` with the path `/rust-lang/crates.io-index`.
- **On Windows a settings file named in the NT form of a path is not read as absent (in 6.7.2 too).** `PIP_CONFIG_FILE=\??\C:\dir\pip.ini`, `GOENV` in the same form, or a user folder such as `APPDATA` spelled that way: pip and go read the file, and Node, which this server reads with, finds nothing under that text, so a private index or a `GOPRIVATE` set there was not seen. Measured on 6.7.2 with every request recorded and refused: the name of a package from the private index went to pypi.org and OSV.dev, and the path of a private module to proxy.golang.org and OSV.dev, 7 requests each. Such a file is now said to be there and not read, which withholds what it could make private. An independent review compared 304 spellings of a file's name across Node, Python, Go and Rust, and this prefix was the only one read differently.
- **On Linux and macOS a lockfile or settings file that is a link into `/proc`, `/sys` or `/dev`, or that is not a regular file, is not read (in 6.7.2 too).** `package-lock.json -> /proc/self/environ` put the start of the server's environment into answers, `-> /dev/zero` (also as `.gitignore`) exhausted memory until the server was killed, and a FIFO left every call unanswered; such a file is now named as unreadable. A settings file linked to `/dev/null` (`ln -s /dev/null ~/.npmrc`, how a dotfile is switched off) still reads as empty, as it did in 6.7.2: what a link into `/dev` leads to that is no regular file is absent, and a regular file there, or anything through a link into `/proc` or `/sys` (`/proc/self/environ`; `/proc/self/cwd/...`, which is each reader's own folder, so npm run in the project reads the project's file there), is not read.
- **A link's relative target is judged from every folder the system may take it from (in every earlier candidate of this release; 6.7.2 judges no link at all).** The two entries above rest on judging a link by its target before anything follows it, and a relative target was judged from the wrong folder in two cases, so that the link actually opened was one nothing had judged. A file link read through a folder that is itself a symbolic link (`a/s -> q/m` and `q/m/package-lock.json -> ../x.json`) was judged as `a/x.json`; the system takes `../x.json` from `q/m`, where the link really is, and `q/x.json` could lead to a share or, on Linux and macOS, to `/proc/self/environ`. And on Windows a relative link reached through a junction is taken from the path as it was written through the junction, not from where the junction leads (`r\l` a junction to `m`, `m\x -> ..\y` opens `r\y`). Now the folder a link lies in is known by where it really is and by every path it was written by through a link that may be a junction, and each reading of the target is judged before the link is followed. A third case was found by the review of that fix, and is in 6.7.2 too: Linux and macOS walk a link's target part by part, and `..` is the folder above the place reached, so `package-lock.json -> l/../x` with `l -> q/m` opens `q/x`, where the judge had taken `l/..` out of the text and looked at `x` beside the lockfile; `q/x -> /proc/self/environ` then put the start of the server's environment into an answer. A target is now walked as the system walks it (Windows does take `l\..` out of the text, and is judged so). A fourth, found by reading the judge once more, is in 6.7.2 too: on Linux and macOS a backslash is a character of a file's name, and the judge took it for a separator, as it is on Windows. A link named `a\b` was looked for as `a/b`, was not found there, and so was never judged: such a link to `/proc/self` was followed, and a file read through it. The parts of a path are now the system's own. And below a folder the project was opened through, a junction is known by where that folder really is as well. A fifth was found by the second review of these fixes, and was new in a candidate of this release: on Windows the judge asked whether a path lies in a folder with letters folded as JavaScript folds them, and NTFS folds fewer: `k` and the Kelvin sign (U+212A, written `K` here) are one letter to JavaScript and two names to NTFS. In a plain folder `v\k`, a link `x -> ..\K\sub` (the sign) was walked inside `v\k`, where nothing is in the way; the system opens it through `v\K` (the sign), a link beside that folder which led to a share. A path is now in a folder by its exact text alone; another spelling of the same folder is walked from further up, and is never taken for a name it is not. Held against the system itself: on random trees of folders, junctions and links with every kind of target (the audit's fuzzes and the reviewer's, on Windows and in a Linux container; the counts are in the audit record), where the system says a path is was always among the places judged. What judging costs is the way from the place a link is in, not from the drive's root; folders seen a moment ago to be reached by no link are passed in one step; and where a link leads is kept for the same two seconds, whatever it leads to, so a chain of links is read once however many paths go through it. What is kept is the link's own text; what it leads to, when that is a file or nothing, is looked at every time, so a lockfile that became a link, a file that became a link to a share and a file put where a link pointed at nothing are all seen at once. A name asked about behind links is asked of the system in the folder they lead to, when the links on the way can be read one way only, because the system walks the whole chain again for every name it is asked by its written path; a name that is itself a link is asked through the link, as a reader will open it. A fourth review found one way past that: where a link's target can be taken more than one way (on Windows, a relative link met through a junction) and one of the readings leads to nothing, a way through one more link stopped at the place the other reading found, and a link put where the first reading leads was not seen while the link around it was kept. Past such a link nothing is a place to stop at now: both readings are walked at each use. A link that leads back to itself (`x -> x`, two links in a ring) is read like any other, to the bound of 40 links, and is then not followed, which stops the reading of the whole project: every package of a project that holds one in a folder the server walks is NOT CHECKED (see Known limits; 6.7.2 judges no link and reads such a project). Two candidates of this release said of such a link that it leads nowhere and may be followed. That was wrong on Windows, where a link met again through another path can lead on: the fifth and the sixth review each found a layout of junctions in which a link to a share past it was then followed unjudged. Nothing is concluded any more from meeting a link twice. Where the judge does give up on a link (it could not be read, or it leads through more links or names than are walked), the answer now says that, and no longer that the link leads to a network path. 50 links to one chain of 36 links in a folder 300 deep held a `ping` for 14 s in a Linux container, and hold it for 0.7 s now (0.5 s in 6.7.2); 200 of them for 1.8 s (2.7 s, on a busy machine: the two are level); on Windows 200 such links in a folder 100 deep held it for 5.9 s in an earlier candidate, and hold it for 0.8 s (0.6 s). A chain that ends in a file was not kept at first: 200 projects whose lockfile is a link to one chain of 36 links held a `ping` for 6.2 s on Windows, and 600 of them for 12.7 s (the third review of the judge; 6.7.2: 1.6 s and 3.0 s); they hold it for 1.9 s and 5.7 s now, where 6.7.2 took 2.6 s and 5.3 s beside it on the same busy machine. What a way holds to be walked is bounded as well: 36 links whose targets were each 2,000 names long, the last one leading to nothing, were read, and their names put together, at every judging, and 200 links to that chain held a `ping` for 9 to 23 s in a Linux container (the fourth review; 0.04 s in 6.7.2, which judges no link; a layout only a repository made for it holds). A link is not followed when more than 1,024 names would wait to be walked behind it (its target's, with what is left of the targets and the path it was reached through), whether the judge remembers it or reads it, and all kept links together hold a bounded number of names. What the judge remembers was held against a judge that remembers nothing, on trees that change between judgings: from two seconds after the last change on, the two never answered differently (the counts are in the audit record). A link that could be read in more than 8 ways (it lies past that many junctions), or a way of more than 20,000 folders in all, is not followed, and the answer says so. 
- **`PIP_CONFIG_FILE` set to the words `os.devnull` no longer switches off the pip configuration the server reads (in 6.7.2 too).** pip compares the variable with Python's `os.devnull`, the null device's path (`nul` on Windows, `/dev/null` elsewhere), as a string, and loads every configuration file under the words themselves (pip 25.0.1: `pip config list` still shows the user's `index-url`). The server took the words for pip's switch and read no pip configuration file, so a private index in the user's `pip.conf` stayed in force for pip while the project's PyPI names were checked, which sends them to OSV.dev and pypi.org. Now only the null device's path as Python names it switches the files off, as it does for pip.
- **On Windows a settings file named `nul` reads as empty when nothing is there, and a file that is there is not read.** Node opens every path in its `\\?\` form, where `nul` is an ordinary name, so npm, pnpm and Yarn read a file named `nul` (Git Bash's `> nul` leaves one behind) where Python, Go and Rust open the null device; 6.7.2 read it as Node does. Such a file now counts as unreadable, so the names it could make private are withheld, with the reason, and so does one named `nul` and a blank Windows keeps (`nul` and U+00A0, or `nul ` under `\\?\`), which every tool reads. `\\.\nul` and a `nul` with nothing there read as empty.
- **A project that cannot be read no longer sends private names from the second call on, and the server recovers without a restart.** In 6.7.2, when reading the project threw, the first call answered the bare error; the rules were then read again from the project's root folder alone and the dependency set was never built. From the second call on, a name the lockfile installs from a company host, the names under a sub-project's `--index-url` and a workspace member's `.npmrc` scope were sent to OSV.dev and the registries (13 attempted requests in an offline recorder run of 6.7.2, against a recorder that refused the made-up names; 0 now, also when a sub-project's folder is away while the project recovers and comes back later: 60 attempted requests over that run in 6.7.2, 0 now), and every later call said the lockfile was corrupted until a restart. A direct dependency named `constructor`, `toString`, `valueOf` or `hasOwnProperty` in npm, requirements.txt, uv or Cargo was enough to cause it: the name was used as a key into a plain object. Such names no longer make the read throw, and no name read from a project or a registry is used so. If reading the project throws at any step (walking it, reading or parsing a lockfile, resolving versions, classifying private names, building the dependency set), every name of every ecosystem is withheld and every tool answers NOT CHECKED, naming the step and the kind of error, never its message ("this project could not be read: resolving versions stopped with TypeError"), for this project, and for a call made for any other (`project_path`, below) except a package that project itself installs from the public registry of the ecosystem asked: while this project cannot be read, which ecosystem it keeps a name private in is not known, so a package of the same name the other project installs publicly in another ecosystem is still checked for that project. Nothing else narrows that while it lasts. Each later call reads the whole project again, once, whatever the host's clock does (the retry counts calls and reads no clock), and the first that finds the project answers with every rule: those it reads, and those read before whose file is missing at that moment, which it keeps; a member or sub-project folder an earlier walk had found, away at that moment, is read on the call after it is back; meanwhile what it gave stays in force (the names read from it, its lockfile's private hosts, its own index), and one that was found but could not be read before it went away withholds every name of its ecosystem until it is back or, with the project still there, for 3 seconds. `get_context` then has the project's stack too. A call that finds no project where it was (its folder away: moved, renamed and back, a network drive down; or an empty folder of the same name in its place: a re-clone, `rm -rf` then `mkdir`, a sync restore) has not read it: the project stays unread, with the same reason, until a later call finds it. What this costs: a project left with no manifest or lockfile at all stays unread until the server is restarted; its answers then say so, name the folder, and say to restart the server in the project's folder if the project was moved or removed (they no longer ask to report the error). A server started while its project folder was away or empty reads the project that appears there on the next call (one stat call of the folder per call while it has no project, and no walk while the folder does not change). What to know: `upgrade_planner` asked with `project_path: "*"` and the 4DA app attached still answers from the app's stored plan while the project cannot be read (it sends nothing).
- **A call made for another project still withholds what the server's own project keeps private.** With `project_path` a tool reads that folder as a project of its own, and its requests were judged by that folder's rules and by the names a scan had already found private. A name private only by a scope the server's project maps to a private registry (a workspace member's `.npmrc` `@acme:registry=...`) and installed nowhere was never among those: `what_should_i_know` asked for a sibling folder, with the name declared `public: true`, sent it (5 attempted requests in an offline recorder run; 6.7.2 too), and while the server's own project could not be read the same call sent the names its lockfile installs from a private host (8). Now every request of the process, whatever project it is made for, is also judged by the project the server was started for, also while that project's folder, or a member's folder, is briefly away or replaced by an empty one: a scope it maps to a private registry, a name its lockfile installs from a private host, and every name while it cannot be read. Its default registry is never applied to another project. A package the asked project itself installs from the public registry is still checked only when it installs that name from the public registry of every ecosystem in which the server's project keeps it private or takes it from git, a path or a URL; one of the same name from another ecosystem's registry is withheld, as for a name a scan found private. What this costs: a public package of another project is withheld for a call made for that project when the server's project takes a package of the same name from git, a path or a URL, or keeps one private, in another ecosystem; a scan made for that project lists it as not checked, with why, and checks the rest. While the server's project cannot be read, which ecosystem it keeps a name private in is not known: a package of the same name the asked project installs publicly in another ecosystem is then still checked. The refusal says whose rule it is ("the project this server was started for (...) withholds it: ..."). A private setting, once read, stays in force while the file it came from is missing, whatever reads the project meanwhile (a call, the walk of a folder that had no project, a retry of one that could not be read): a call made while the project's folder or a member's folder is away, or replaced by an empty one, keeps every rule read from it, and the dependency set read from the project's folder (before, that call read them from nothing and a scope mapped to a private registry was sent; 6.7.2 too, for a member's folder). What this costs: for 3 seconds after its file was deleted a setting stays in force, unless the file is back before, and its reason says so ("... read from <file>, which is no longer there: kept until it is back or, with the project still there, for 3 seconds"). A branch checked out that has no `.npmrc`, over one whose `.npmrc` names a private registry, is read as it is from the first call after that; so is a project after the user's own `pip.ini` or `uv.toml` is deleted; while the project's own folder is away or empty too, or the place the file was in cannot be looked at, the setting stands for as long as that lasts. A folder's own `registry` in its `.npmrc`, which speaks only for what that folder's manifest names, goes with the folder at once, as in 6.7.2. A rule removed from a file that is still there is read as removed, except while another file or folder the same reading came from is missing: until that is back, or gone for those 3 seconds, the whole last reading stands, and the rule's reason names its own file and what it waits for ("... kept until <file>, which is no longer there, is back or, with the project still there, for 3 seconds: it was read while that was there"). Every folder any reading of the project has found a private-package setting in stays one the server reads for the life of the process: a member folder that was away while the project was read again is read on the call after it is back (up to 4,096 distinct folders in all, counted since the server started, a folder that is both a package folder and a workspace member counted once; past that, every package of every ecosystem is withheld, and the answer says it is that bound). What to know: a public name the other project does not install is withheld when the server's project maps its scope to a private registry, and every such name while the server's project cannot be read; and a project whose folder is gone for good keeps answering from what was last read of it until the server is restarted.
- **A settings file, member or sub-project added while the server runs is read on the next call, where the server watches.** 6.7.2 walked the project once: a `.npmrc` added to a workspace member that had none, a new member with its own `.npmrc` and a new sub-project with its own lockfile and settings were never read until a restart (5 attempted requests per call for a member's new scope in an offline recorder run of 6.7.2; 0 now). The server now watches the project's folders by stat call (one per folder per call; see README) and walks again when one changes. A name private only because the project's registry serves any name, or because its settings could not be read, is no longer remembered for the rest of the process: such a name stayed withheld everywhere after the setting was removed or read again, until a restart. Every file the walk goes by is watched as well, so one that is changed in place, which no folder shows, starts a walk: a `.gitignore` that named a sub-project for a while, a `Cargo.lock` that was empty for one call. A sub-project that is ignored while the server runs is no longer scanned, and the names it takes from a source that is not public stay withheld while a file that gives them is there (6.7.2 does not read `.gitignore` again until a restart). A folder that was already there at an earlier call and held no manifest, lockfile or settings file (an empty folder made first and filled afterwards; `docs/`) is not watched: what is put in it is read at the next walk, which any change to a watched folder starts, or after a restart (README, "What is not read"). An index option written in a sub-project's requirements file stays in force while that file or its folder is missing, also when the folder becomes another ecosystem's project, until it is back or, with the project still there, for 3 seconds. A walk reads settings from up to 4,096 folders (it was 500, past which the rest were not read, silently); past that every name is withheld, saying so. A project with more folders than the server watches (1,024 besides the settings folders and their parents) is read as before; only the folders past that are not watched. On a call where nothing changed the server makes one stat call per watched folder and one per file the walk read, and lists no folder and reads no file: per server call on a 200-member npm workspace, 255 stat calls with no member settings file and 655 with one in every member (6.7.2: 83 and 883, as it ran its check twice per call), about 19 to 31 ms and 50 to 80 ms between a quiet and a loaded test machine (6.7.2: 3 to 14 and 34 to 97); on a tree of 4,202 project folders, 1,077 stat calls, about 79 to 120 ms (6.7.2: 42, 3 to 5 ms). A change to a watched folder costs one walk: about 0.13 to 0.2 s on a 200-member workspace, 0.45 to 0.7 s on a tree of 2,000 folders. When that walk finds another project than before (a new member, sub-project or settings file), the project is read again: 0.6 to 0.9 s for a workspace of 400 members with one lockfile, and 5 to 9 s for 250 sub-projects that each have a manifest of their own, during which a `ping` waited up to 3 s on a quiet Windows machine and longer on a busy one (6.7.2, which does not see the new one: 0.3 s). A tool that creates or renames a file in a watched folder on every save makes each next call walk: a vim swap file at the root, JetBrains' safe write, Vite's vite.config.ts.timestamp-*.mjs files.
- **A scan no longer asks whether each dependency is private again on every call.** With any private rule in force (a private scope in an `.npmrc`, `FOURDA_PRIVATE_PACKAGES`, a private name found by a scan), each call asked about each dependency, twice, reading every form of each name under every ecosystem: with a private scope in an `.npmrc`, one call on a 30,000-entry lockfile took 0.7 seconds in 6.7.2, where it takes 0.05 with no rule. The answers are now kept until something they were read from changes (the rules, the dependency set, or any name found private or taken from a non-registry source by any project in the process), and a scan in a state in which nothing was withheld asks about no dependency again; a name is never called public, and a dependency never left in a batch, on an answer made before such a change. Such a call now takes 0.05 seconds, rule or no rule, after one first call of about half a second in each new state. What is kept is bounded by its size (8 million characters of names in each of the two stores, and no name whose forms weigh more than 8,192 characters), so crafted names in a lockfile or in an agent's arguments cannot grow it without limit. What to know: this release reads the `@jsr` scope registry that pnpm exports to every script it runs as that scope's registry, so a server started by `pnpm run` always has a rule. Measured there on this release as packed (2026-12-21, three runs each), 200 calls on a 30,000-entry lockfile take 2.6 seconds on Linux (6.7.2: 2.2) and 3.6 on Windows (6.7.2: 3.5); what this release adds is that one first call, 0.45 to 0.5 seconds where 6.7.2's slowest call takes 0.1 to 0.2.
- **A call nearly out of time that joins another's request for the registries' time waits no longer than its own budget.** It waited for the whole of the other call's request: with the hosts answering in 3 seconds, a call with 250 ms left blocked for 3 seconds before its check began. It now waits for that request or its own budget, whichever ends first.
- **A second server process no longer clears a release the first one held because of the host's clock.** Measured on the published 6.7.2 and on this release's candidate, against the real registries, with the host's clock 10 days ahead: the first process answered `unknown` for wrangler 4.176.0, stripe 17.2.0 and aws-sdk-ec2 1.291.0 (1.0 to 2.1 days old), saying the clock was 10 days ahead; a second process started on the same cache answered `proceed` for all three 440 ms later, "published 11 days ago", having made no request and so read no `Date`. In one call of 23 items the same split showed inside a single answer: the items served from the cache were cleared while an item whose lookup went to the network said the clock was ahead. On a Linux container with the system clock set 2 days ahead, 5 releases 1.0 to 2.1 days old were cleared that way; 60 days ahead, 2. Every new session, reconnect and sibling terminal is such a process, the check ledger recorded the `proceed`, and the guard hook released the install on it. A clock behind was never affected (it makes releases look younger, which holds them). The same call now reads the time first (see Behaviour changes) and answers `unknown` for all of them, with the clock said.
- **The moment "the registries' answers prove has passed" no longer runs ahead of the true time (three cases an independent review of this release found, each with a release inside the hold answering `proceed`).** The host's clock set back while a call ran: the moment was the call's start time minus the offset the answers gave, with the start read before the step and the offset after it, so a clock put back 10 days mid-call "proved" a release 1 day old to be "at least 11 days" old. It is now counted from the clock as it reads when the answer is written, and a `dependency_check` pass whose clock was set under it is run again on the clock as it then is; that also ends a case as old as the hold itself (a clock 10 days ahead put right mid-call: nothing called the clock off, and the release was "published 11 days ago", `proceed`). A reading kept without end: a clock that is set shows as the wall clock and the monotonic clock moving apart, but one that is slewed (chrony, at up to 1 second in 12) moves both together on Linux, so a reading taken 5 hours behind still stood 36 hours later with the host slewed to 2 hours behind, the moment was 3 hours late, and a release 2 days 23 hours old was proven; two hosts' stray `Date`s hours apart combined the same way. A reading now stands for 15 minutes. Two names of one operator read as two clocks: `crates.io` and `index.crates.io` answer every crates check and `registry.npmjs.org` and `api.npmjs.org` many npm ones, and both of a pair running 3 hours fast "proved" a moment 3 hours late. Each pair now counts as one source of the time, and two different sources must agree.
- **A reading about to run out, asked again in vain, no longer leaves the host's clock believed.** The time check asks again when the readings held will not last the call. When the hosts then did not answer, nothing was noted, because the old readings still stood at that instant; seconds later they had lapsed, and the age was judged from the host's clock, on a host those readings had just called 10 days ahead. The note is now left behind and shows when the readings lapse: `unverified`, `unknown`. And a call with its whole 4 seconds that joined a time request another call had cut at a quarter of a second (a call nearly out of time) inherited that cut and ended `unverified` on a host that answers in a second; it now asks again with what is left of its own wait.
- **`upgrade_planner`'s own words on what it checks say no more than it checks.** `run_order_note` said of every step "An upgraded package's own dependencies are checked one level down, and on npm their exact pins two levels down", where what a crates.io, PyPI or Go parent upgrade's release requires and what a refresh installs are not checked (but for a Poetry refresh's direct requirements); it now lists what is checked and says nothing else is. The summary counted every held row as "fix targets NOT a clean fix" and said to confirm with `dependency_check`, also for a row held because its step's check ran out of time, which another call settles; it now says "rows held", either way, and that each row's reasons say what settles it (`dependency_check`, another call, or running the step and then `vulnerability_scan`). 6.7.2 has the old words. Found by an independent read of this release's sentences against its code.
- **Decisions that could not be read answer NOT CHECKED, never "Proceed".** With the desktop app's database lacking the `developer_decisions` table or its `superseded_by` column, `decision_memory` recorded a decision that rejected Go and `check_decision_alignment` then answered `aligned: true`, "No decision history available ... Proceed with Go." It now answers `aligned: false` with `not_checked` and "NOT CHECKED: the desktop app's recorded decisions (developer_decisions) could not be read (no such column: superseded_by), so this check cannot say whether 'Go' was decided against. This is not a go-ahead ...". `what_should_i_know` is never `safe_to_delegate` on it, and says why.
- **A decision that rejects what is asked conflicts whatever its age or rank.** `check_decision_alignment` read only the 500 most recently updated active decisions and classified only the 50 its ranking put first. A decision that rejected Go answered "No conflicts found. Proceed with Go." once 500 newer decisions were recorded, and one that rejected Redis answered the same once 50 decisions that use Redis outranked it; `what_should_i_know` read the same 500. Every active decision's rejected alternatives are now read for the conflict, with or without an embedding provider; the ranked window still decides what else is listed as related. The 50 most recently updated decisions that reject what is asked are listed, and `conflicts_total` and the recommendation say how many do when there are more (50,000 active decisions with 5,000 rejecting one name would otherwise answer 1.6 MB); `what_should_i_know` lists as many and says in `decision_conflicts_note` when more exist, and its reason names each technology once. A stored `alternatives_rejected` that is no list of names does not stop the check: one row holding `null`, a bare string, an object or a number made every alignment check answer NOT CHECKED (up to 6.7.2 when that row ranked in the first 50; with every row read, always). A list gives its names, a string is one name, plain text is the names it lists, and anything else holds none.
- **`agent_memory` `get_recent` reads `since` as a date.** `since` was compared as text with the stored time ("2026-12-20 07:48:04"), and the `T` of an ISO value sorts after the space: a memory stored now, asked for with `since` one hour ago, was not returned, nor one stored 10 hours ago under the default (24 hours ago, the same date). It is now read as `expires_at` is (ISO 8601; a date alone is that day's start; a time with no zone is UTC) and compared in the stored form. A value that is no date is refused, and nothing is read.
- **`upgrade_impact`'s summary says how many advisories still affect the target.** lodash 4.17.20 to 4.17.21 said "2 advisories fixed." while `advisories_remaining` held 2. The same sentence now says "2 advisories fixed, 2 still affect 4.17.21 (advisories_remaining)", counted one per vulnerability as the fixed ones are.
- **`upgrade_impact`'s "nothing to upgrade" says it is about newer releases only.** On request 2.88.2 and ip 2.0.1, each the newest release and each with advisories no release fixes (request is deprecated too), the answer was "already at or past the newest stable release; nothing to upgrade" and nothing else. It now adds that this says nothing about advisories on, or a deprecation of, the installed release, which were not looked up, and that `vulnerability_scan` or `dependency_check` on that version answers it. No request is added.
- **This server's own request limit survives the host's clock being set back.** The limiter counted refilled tokens from the wall clock, so a clock set back made the elapsed time negative: 10 days back took 864,000 tokens from a bucket of 60, and every lookup was refused as "this server's own request limit" (`retry_after_seconds` in the hundreds of thousands) until the clock caught up or the server was started again; a 5-hour correction by a time sync meant 5 hours of NOT CHECKED answers. A clock set back now refills nothing and takes nothing.

- **A release published long ago can be answered while the host's clock is hours off.** On a host 5 hours behind, a release 400 days old answered `unknown` with "the age of ... cannot be judged here. Set the host's clock and ask again", and a `3.x` constraint listed every release it named in `age_unread` and said to pin none. When two hosts' answers prove the time (see Known limits for when they do not), the first now answers `proceed` with "at least 400.2 days, past the 3-day hold whichever clock is right". The second names the newest release proven past the hold, lists only the releases that are not proven, and says "Pin exactly" for the proven one when the range as written installs a newer release. `vulnerability_scan` and `upgrade_planner` give a yanked copy's release to move to its `cargo update --precise` command when that release is proven past the hold; 6.7.2 named it with `age_not_checked` and no command under such a clock.

- **`host_clock_off_by_days` is never 0 for a clock that is called off.** A clock is called off from one hour, and the field was rounded to one decimal, so 61 to 71 minutes read `host_clock: "ahead"` beside `host_clock_off_by_days: 0`. It is given to two decimals where one would read 0 (65 minutes: 0.05).
- **Go: what is said of a named release with no publish date stays under a clock that is off.** Such a release is listed in `age_unread` with "the Go proxy gave no publish date for ... in this call". When the host's clock was also known to be off, the note was rewritten for the clock: that sentence was dropped and the undated release was listed among those to set the clock for. Both are now said, each for its own releases.

- **A dependency's private source in `Cargo.toml` and `pyproject.toml` is read in every TOML spelling (in 6.7.2 too).** The two readers went line by line and knew the one-line inline table, a dependency's own table in Cargo.toml, and a dotted key under a dependency header. With no lockfile, every other spelling named a registry, index or git source the package manager used and this server did not see, and the package's name went to the public registry and OSV.dev: Poetry's documented `[tool.poetry.dependencies.<name>]` table and its list of constraints, a quoted `"source"` key, `dependencies = { ... }` under `[tool.poetry]`; uv's `name.index = "acme"` and `sources = { ... }` under `[tool.uv]`; Cargo's `{ "registry" = "acme" }`, `registry = """acme"""`, `dependencies.<name>.registry` at the root, `[dev_dependencies]` and a `[target]` table written inline (in the independent review's matrices against Poetry 2.4.3, uv 0.11.32 and cargo 1.97: 33 Python cases and, with the configuration rules above, 32 cargo cases sent a name before; none after). Both readers now go through the path reader every registry setting is read with, and a file that reader does not read whole is said unread, never read as naming no private source. A Poetry dependency written as dotted keys (`name.version = "1.0.0"`) is the dependency `name`; it was read as a package called `name.version`. Checked on what this machine holds: 1,653 real Cargo manifests and 579 real `pyproject.toml` files read the same before and after, apart from two of Poetry's own fixtures in the list form.
- **A registry that Yarn 4's `.env.yarn` makes private is read as Yarn reads it (the default registry in 6.7.2 too; a scope's is new in 6.7.3).** Yarn 4 lays the variables of `.env.yarn`, or of the files `injectEnvironmentFiles` names in its place, over the environment before it expands a `${NAME}`. This server read the environment alone, so `npmRegistryServer: "${CORP_NPM:-https://registry.npmjs.org}"` with `CORP_NPM` set in that file was the public registry to it, and the project's private names were sent. For a scope 6.7.2 withheld them: it took no default for public. Such a setting is now read a second time with each file's variables, and either reading keeps the names private; a named file that cannot be read, or a line of one that is not understood, leaves the registry unknown, which is private too. The files are read as dotenv 16 reads them and their variables taken in the order Yarn takes them, which is the order of the object dotenv hands it: a name set twice has its last value in its first place, so `CORP=<public>`, `REG=${CORP}`, `CORP=<private>` gives `REG` the private registry in Yarn 4.5.3 and 4.19.0, where a reading line by line gave it the public one and the names were sent (600,000 generated texts compared with dotenv 16 in that order: no difference where this reader gives an answer; the same comparison found 19,571 for the line-by-line reading). A change to a file is seen on the next call, and nothing of what one holds is shown. Checked against Yarn 4.5.3 and 4.19.0 on 47 layouts, and the order on 5 more; Yarn 3 has no such files.
- **A scope in `.yarnrc.yml` given as a YAML alias is private (in 6.7.2 too).** `npmScopes` with `zqone: &corp {...}` and `acme: *corp` maps both scopes in Yarn; the second was dropped here and its packages were sent. An alias as a scope's value now makes that scope private. An anchor in a flow mapping, or `npmScopes` itself an alias, is not followed, and the project's npm packages are withheld with what to write instead; the scopes after such an anchor were lost without a word.
- **`npmAuditRegistry` and `metrics-registry` no longer withhold a project's npm packages (new in 6.7.3).** Yarn asks the first for `yarn npm audit` only, and npm 6 sent its own metrics to the second; Yarn 3.8.7, 4.5.3 and 4.19.0, npm 6.14.18 and 10.9.9 and pnpm 9.15.0 each installed from the public registry with it set. The net under the settings readers took both for the registry. Of the other keys of these tools and Bun that end in `registry`, `npmPublishRegistry` already counted for nothing, and every one left names a place packages are installed from.
- **A package in a folder beside the project is known when Hatch, uv or PDM names it (in 6.7.2 too).** `acme-lib @ {root:uri}/../acme-lib`, Hatch's documented way to name one, `acme-lib @ ${PROJECT_ROOT}/../acme-lib`, which uv takes, and `-e file:///${PROJECT_ROOT}/../acme-lib#egg=acme-lib` under `[tool.pdm.dev-dependencies]` were not seen as local. The name was looked up at pypi.org and OSV.dev when it was asked about, and the first two by `dependency_health` and `upgrade_planner` with nobody asking.
- **`PIPENV_PYPI_MIRROR` counts beside a `Pipfile.lock` too (in 6.7.2 too).** pipenv asks the index that variable names for everything it would ask pypi.org for, and writes pypi.org into the lock all the same (pipenv 2026.17.4). The variable was read only for a project with no lock, so with one every name was sent. Every package of a lock that lists pypi.org is now private while the variable names an index that is not public, one not in the lock yet too, and the reason names the variable and that index's host.
- **An index that pipenv takes from the project's `.env` keeps the project's packages private (in 6.7.2 too).** pipenv loads the `.env` beside the `Pipfile`, or the file `PIPENV_DOTENV_LOCATION` names, and a `PIPENV_PYPI_MIRROR` set there is where it installs everything from, while the lock says pypi.org (pipenv 2026.17.4). This server read the variable from its own environment alone, so every name was sent, with a lock and without one. Seven names in that file moved a `pipenv lock` or `pipenv sync`: the mirror, `PIPENV_PIPFILE`, `PIP_PYPI_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `PIP_CONSTRAINT` and `PIP_REQUIREMENT`. Written there with anything but a public location in plain text, each keeps the packages private, and the reason names the file and the variable, never the value; a file that writes none of them changes nothing. What it costs: pipenv 2021.5.29 took nothing from the file, and its projects are withheld all the same.
- **pip's extra index, its find-links locations and `PIP_PYPI_URL` count for a pipenv project beside its `Pipfile.lock` (in 6.7.2 too).** pipenv installs with pip. A lockfile that records an index for every entry lets pip's own settings be passed over, which is right for uv and Poetry, and for a pipenv project it sent the names: `pipenv sync` asks an extra index and a find-links location beside the index the lock records, wherever pip reads them (its environment, its configuration files, a constraints or requirements file one of them names), and `pipenv lock` asks `PIP_PYPI_URL` beside pypi.org (pipenv 2026.17.4, run with no network). In a folder that holds a `Pipfile` or a `Pipfile.lock` these now keep every package of the lock private, and the reason names the setting. A plain `PIP_INDEX_URL` changes nothing there: pipenv names its own index, and was run with it. A uv or Poetry project is read as before.
- **A private registry in the settings of a folder that holds a `package.json` and no lockfile keeps a package that is not installed yet private (in 6.7.2 too).** A sub-project with a lockfile is asked what its folder's settings make of the registry; one with a manifest alone was not, so with `registry=<private>` in the `.npmrc` beside such a `package.json` a name declared only there, or one about to be added, was looked up (6 requests over stdio). The folders of the manifests with no lockfile that the scan reads (the first 512 of them) are asked now. And a folder that holds a `package.json` and a dotenv file Bun loads is a folder the rules read, which it was not when it held no other settings file.
- **A manifest is read and parsed once for one tool call, however many of its dependencies a fix is worked out for (in 6.7.2 too).** A scan and a plan work out a fix for each vulnerable dependency a manifest declares, and each one read the manifest again and parsed the whole of it again; for a `Cargo.toml` the crate's own line was found by going through every line with a search of what had been found so far. 8,000 crates declared in one `Cargo.toml`, every one with an advisory, ended a scan at its time limit with a ping unanswered for 4 s, and 20,000 for 24 s. The text is read once per call and each manifest parsed once (a `Cargo.toml`'s declarations in one pass); the same 20,000 now give an answer in 17 s with the longest wait for a ping about 2 s, and so do npm, pnpm, Yarn, Go and pip at 8,000. This is the third size a lockfile can be large in that this release measured (many packages, many versions of one package, many declared dependencies with an advisory each), and the first that no earlier sweep of this release had reached: its made-up projects declared 200 at most.
- **The first call on a repository of many projects leaves the server's other requests a turn between its walk and its settings.** This release reads more settings files in each project folder than 6.7.2 did (dotenv files, Cargo configuration, the pip settings of virtual environments), and a candidate of it read them in the same turn as the walk of the project tree: with 250 projects, a ping sent with the first `vulnerability_scan` waited 2.5 s, where 6.7.2 answers it in 0.9 s. There is a pause between the two now, and a folder is asked for a virtual environment under a conventional name with one look where it took four: 1.2 s on the same 250 projects and 0.3 s on 50 (6.7.2: 0.9 s and 0.2 s), measured on the test machine with nothing else running; the scan itself answers in 4 s where 6.7.2 ran out its 20 s and answered that the lockfiles were still being read. What to know: the walk and the settings are still one step each, so the wait grows with the number of project folders, up to the walk's bound of 256.
- **A workspace with no lockfile is read in proportion to its members (a candidate of this release read it in proportion to their square).** Each `package.json` with no lockfile asks the workspace root above it which names the workspace takes from somewhere other than the registry, and the root read every member's manifest again for each member that asked. While only the 25 manifests an answer lists were read that stayed small; with 512 read, a workspace of 100 members with no lockfile left a ping unanswered for 5.6 s, one of 300 for 46 s and one of 512 for 137 s (6.7.2, which reads no such manifest: 0.04 to 0.26 s). The root's answer and its list of members are worked out once per reading: 0.3 s, 0.9 s and 1.7 s on the test machine. Found by the third independent review of this candidate. The fourth found two things each member still worked out again: the catalog of `pnpm-workspace.yaml` was looked for from every member's folder and parsed for each one that takes a dependency from it (511 members and a catalog of 3,000 entries: 5.8 s; 20,000 entries: 26 s, and 11.8 s in 6.7.2), and the root's whole answer was copied into every member's (a root with 20,000 `file:` dependencies: 9.2 s; 0.7 s in 6.7.2). A catalog is now read once for a reading and a root's answer given once: measured beside 6.7.2 on a loaded machine, 4.0 s against 4.6 s, 4.2 s against 23.9 s, and 3.3 s against 1.1 s, which is what 511 manifests with no lockfile cost by themselves. The first form of that fix kept a search's answer for every folder the search passed, also when it had stopped at its bound of 32 folders with nothing found: a member 34 folders below the catalog then took the catalog away from a member 5 below, whose private `catalog:` dependency was looked up (found by the review of that fix; in no release). "No catalog" from a search that stopped at its bound is now the asking folder's alone.
- **What the two new readings read is bounded in bytes (new in this release: 6.7.2 makes neither reading).** The manifests with no lockfile are read up to 512, and the settings files of up to 4,096 folders; each such file may be megabytes, and each reader of a workspace file read it for itself. 511 folders that each held their own `pnpm-workspace.yaml` of 5,000 lines held a `ping` for 6.2 s (of 20,000 lines: 18.8 s; 1.2 s and 3.0 s in 6.7.2), and 150 folders with a `.env` of 4 MB each for 6.8 s (0.09 s in 6.7.2). One reading of the manifests with no lockfile now reads 8 MB of files for each ecosystem and no more, one reading of the rules 8 MB of settings files (never a lockfile), and the catalog files of a reading 4 MB. Past a bound a file is not read, the answer names it and says why, and the names it could make private stay private: every name of the ecosystem for a manifest or a catalog, the folder's for a settings file. Whatever the settings files of the other ecosystems have used of their bound, those of each ecosystem are read up to 256 KB: with one bound for all of them (a candidate of this release), eight Pipfiles of 4 MB left an `.npmrc` of one line unread, and every npm package of the project that was not installed answered NOT CHECKED. The bounds were first 16, 32 and 8 MB, measured with files that hold little: filled with short settings and read in one turn, they kept a `ping` waiting 5.3 and 6.2 s (2.8 s in 6.7.2), which the second review of the readers found. On the 23 real repositories the audit holds, the first reading read 125 KB at most and the second 56 KB. Measured after, on a machine that was busy with other work: 2.2 s, 2.0 s and 1.1 s for the three shapes, and 3.4 s for the files filled to every bound (6.7.2 beside it: 4.5 s).
- **One long line no longer holds the server (in 6.7.2 too).** Two readers took time in the square of a run of blanks in one line, because a regular expression in each could give the blanks to its next part one at a time. A `pnpm-workspace.yaml` with one line of `x`, 100 KB of blanks and `y` held the server, and a `ping` with it, for 17 s (the second review of the readers; 60 KB: 5.6 s), and a `Cargo.toml` with no lockfile and a line of `k=` and 80,000 blanks for 3.6 s (the lead's sweep after it: one long line of each of 44 shapes in each of 28 kinds of file that the first reading of a project reads, 1,188 readings). No bound in bytes helps against a file of 100 KB. Both readers now read a line by position, once; they give the answers the expressions gave, which the tests hold on 240,000 made-up lines. Measured after: the same `pnpm-workspace.yaml` 0.2 s, with 400 KB of blanks 0.2 s. A wider sweep (185 kinds of file, up to 88 shapes, 15,488 readings) found five places more, and reading their code six lines beside them; each now reads its line once, held against the old expression the same way:
  - The sentence that names a directory with an unsafe name (in 6.7.2 too): a requirements file with one line `-r a/a/a/...` of 8,000 characters held `dependency_health` and `upgrade_planner` for 11 s each, and `what_should_i_know` and `vulnerability_scan` with them, because one expression was built of every directory above it; at 14,000 characters that expression ended the process. Now under 0.1 s at 8,000 characters and 0.2 s at 80,000.
  - The judge that decides from a path's text whether it names another machine (not in 6.7.2): 40,000 blanks in one value of a `.cargo/config.toml` held the server for 14 to 15 s, in a `go.work` `use` line for 9 s, in a `package.json` `workspaces` entry for 5 s; now a line of 80,000 blanks costs what a short one does (0.2 to 0.6 s for the project's whole first reading). Its answers are the same on 3,488,280 made-up paths.
  - `yarnPath` of a `.yarnrc.yml` (in 6.7.2 too): 40,000 blanks took 6 to 14 s, now under 0.1 s. An empty `yarnPath:` with a comment after it was taken for a path of one blank, and `packageManager` was not read then; it is read now.
  - The `overrides:` of a `pnpm-workspace.yaml` (in 6.7.2 too): 80,000 blanks in an entry took 8 to 10 s, now 0.2 to 0.4 s for the whole first reading.
  - The constraint of a `poetry.lock` dependency (in 6.7.2 too): 40,000 blanks held `upgrade_planner` for 6 to 8 s, now 0.1 to 0.2 s.
  - Two short texts never ended (in 6.7.2 too): a `go.mod` `module` line of 26 segments with a word after it took 2 s and each segment more twice that, and a `yarn.lock` whose `__metadata:` table names no version took 0.5 s for 12 lines of four blanks and each line more four times that. And a `go.mod` or `go.work` line of 40,000 slashes with a lone carriage return after them took 2 s for each reading of it, a `uv.lock` line of entries that none closes and a `poetry.lock` line of carriage returns the square of their length; all are read once now.
  - Every other expression that can be made to come back over a long text, found by reading all 2,780 of them instead of sweeping (nearly all in 6.7.2 too). The worst was short: an `npm:` alias of about 85 characters in a `package.json` (twenty `||` between blanks and a `!`) took 116 s, each `||` more several times that, and a Composer version of forty characters took minutes. A run of 80,000 slashes in one `source` of a `Cargo.lock` held the first reading for 18 s and in one `resolved` of a `package-lock.json` for 10 s; a line of `#` before a lone carriage return in a `requirements.txt`, a `bunfig.toml` or a `pyproject.toml` 1 to 6 s; a word of 120,000 characters of `eyJ` in a task 15 s; a `version =` line of 80,000 blanks before a lone carriage return in a `poetry.lock` or a `uv.lock` 4.9 s (0.3 s now). About 250 expressions are gone or read their text once now. A test reads every expression of the server's source and fails on a new one of this kind; the ones that stay are listed there with what bounds the text each is given.
- **A plan over many projects no longer reads their lockfiles again for every row (in 6.7.2 too).** The index of a lockfile's parents was kept for 8 lockfiles, and a row names up to 10 projects, so past 8 lockfiles every row read and parsed its lockfiles again. And for every row the plan asked again which package manager a folder uses (up to 21 existence checks), which lockfile holds it, which workspace members that lockfile lists (every entry gone through, every member's `package.json` read) and which lockfile a step writes. 400 direct npm packages with an advisory each, in 15 projects: a plan of 200 rows took 13 s with a ping unanswered for 10 s, and a scan left one unanswered for 4.7 s (6.7.2 on the same machine: 18 s with 14 s, and 8.6 s). The 8 most recently used indexes are kept whatever their size, and beyond those as many more as hold 400,000 parent edges between them all, 64 at most (a Yarn lockfile's index also keeps its declarations, and each counts as 4 edges: weighed by edges alone, 64 yarn.lock files of 20,000 entries with no dependency between them were all kept and held 732 MB, which the fourth review measured; they are 8 and 92 MB again); what is a folder's is worked out once for a tool call. The same plan takes 4 s with a longest wait of 3.4 s, and the scan answers a ping within 0.4 s. Found by the third independent review of this candidate.
- **Two more places a private name is written are read.** A uv workspace whose `uv.lock` is not there yet, or is away or empty for a moment: a member's dependency that the workspace root's `[tool.uv.sources]` takes from git, a URL, a path or an index of its own is withheld for the member too, as uv takes it from there, also when the server is started in the member (6.7.2 looked it up when it was started without the lockfile). A member is a folder with a `pyproject.toml` that the root's `members` names and `exclude` does not, with no source of its own for that package; for any other project below the root nothing changes. And a workspace member whose `package.json` is cut off in the middle, or otherwise no longer valid, keeps the name it had, the one its text still shows, and the names it took from git, a URL or a folder, withheld until it is valid again. So does the `package.json` of a project or of the workspace's root: while it cannot be read, its workspaces, its overrides and what it took from elsewhere stand. A `go.mod`, a `go.work` or a Cargo workspace's root that ends in NUL characters, as the disk leaves a file when the power goes while it is written, keeps the names it still shows to be local code withheld, also with the server started in a module or member below it (6.7.2 read such a `go.mod`, and this release sent its local modules' names; no published version did).
- **A call that begins while the project is being read again waits for that reading (in 6.7.2 too).** When a watched folder changes, the call that notices walks the project again and reads it in steps, pausing between two lockfiles. A second call sent with it began after the walk had recorded the folders as they are now, found nothing changed, and was answered from a project half read: the new settings beside the lockfiles of before, so a name that only a new lockfile makes private could be looked up. It waits now, within its own time, and then looks at the folders once more for itself: the reading it waited for walked before the call began, and a second folder that appeared in between, with a lockfile that takes a name from a private host, was read by nobody, so the call that began after it sent the name (found by the review of this fix; in 6.7.2 too, with or without a reading under way). A call that joins a retry of a failed reading does the same. Under folders that keep changing a call ends after two readings at most.
- **A registry that Bun takes from a dotenv file keeps the project's packages private (in 6.7.2 too).** Bun 1.3.14 loads `.env`, `.env.local`, `.env.production` and `.env.production.local` before `bun install` and takes its registry from `BUN_CONFIG_REGISTRY`, `NPM_CONFIG_REGISTRY` or `npm_config_registry` in them. With no `bun.lock`, which names the registry of each package, the names of such a project were sent. The files are read for those three names by the rule above, in the folder of a `package.json` and the folders above it that hold one (a workspace's root). What it costs: a project another package manager installs is withheld too when one of these files names a registry that is not public.
- **A settings file in two encodings is not read, and keeps its names private (in 6.7.2 too).** `"fund=false" > .npmrc` in Windows PowerShell 5 writes the file as UTF-16, and a tool that later appends `registry=https://npm.corp.example/` writes plain text. npm reads the bytes as UTF-8 and takes the appended line: real npm 10.9.9, run with no network, asked only the private host. This server decodes a file that begins as UTF-16 as UTF-16 whole, in which the appended line is a few characters of no meaning, so the rules read "no private registry" and the package name was looked up (10 requests). Every settings file is read by one reader, and it now looks at the bytes: a file that begins as UTF-16 and holds a run of plain text (8 bytes or more of printable characters, one of them a `=`, a `:` or a blank) is not read, the answer says it is written in two encodings, and the names it could make private stay private. A file that is UTF-16 throughout is read as before. A requirements file was read by another reader, with no such look: one that begins as a comment in UTF-16 and goes on as plain text with `--index-url`, and one in UTF-32 (which pip decodes by its mark and this server does not), named a private index that real pip took while the server looked the name up (the second review of the readers; in 6.7.2 too). Every text file is now decoded by the one reader: a file in two encodings, or one whose bytes decode to NUL characters, is not read and says so. What such a file keeps private is the next entry's. One look differs for the two readers: a requirements file, lockfile or manifest that begins with a UTF-16 mark is decoded whole, as pip decodes it, and is not looked through for plain text (an earlier candidate of this release did, and refused a `requirements.txt` in UTF-16 whose comment of some 80 Chinese characters gave such a run by chance, though pip reads it and 6.7.2 checked its pins); a settings file is looked through whether it has a mark or not, because npm reads an `.npmrc` as UTF-8 whatever its mark says. What the look at the bytes can cost is therefore left to settings files alone: one that is UTF-16 throughout and holds text in Chinese can be taken for one in two encodings and is then not read either (the two bytes of many Chinese characters are both printable, and a run of them needs only one byte that is a `=`, a `:` or a blank: one comment of some 80 characters was taken so, one of 28 was not). npm, pip and Yarn 1 do not read a UTF-16 settings file at all; Bun does read a `bunfig.toml` written so, and there a setting that works is withheld.
- **A project file that cannot be read keeps private what it could hide, and no more.** Such a file used to hide nothing or everything, by which reader met it: 6.7.2 looked up every name beside a requirements file, a `Cargo.lock`, a `uv.lock`, a `poetry.lock` or a `Pipfile.lock` it could not read, and an earlier candidate of this release withheld every PyPI name of a project for any requirements file it could not read, a folder named `requirements.txt` or a binary `requirements-test-data.txt` included. One rule holds for them now: what of the file can still be looked at is looked at, and the names are withheld that it could make private.
  - **A merge conflict whose every block is closed is read as the two files it was made from**, the version both sides began from left out. In a requirements file the pins both sides agree on are checked (6.7.2 checked none of the file), the answer still leads with NOT CHECKED and names the packages the sides differ on, and an index, an include or a private location that either side names is in force: with a private `--index-url` on one side a name was looked up in 5 requests, and is in none now. A conflicted `requirements-dev.txt` that begins `-r requirements.txt`, the usual shape, withholds nothing. In a `Cargo.lock`, `uv.lock`, `poetry.lock`, `pdm.lock` or `Pipfile.lock` nothing is checked, as before, and what either side takes from a private registry, from git or from a folder is withheld: with the conflict on another package, a private dependency that only the lockfile shows to be private was looked up when asked about, in 7 requests for a crate and 5 for a Python package (in 6.7.2 too). Every other name is looked up as before; a public crate that one side takes from a git repository, and that side nowhere from the registry, is withheld until the conflict is resolved, also when the other side takes it from crates.io (newly NOT CHECKED: 6.7.2 looked it up, and the merged file may be the side with the repository).
  - **A requirements file that is not read and cannot be taken apart so** (a conflict with a block left open, UTF-32, two encodings) leaves the index unknown only when a line of it begins with `-`, in any of five readings of its bytes (plain text, UTF-16 and UTF-32 in either byte order). One of pins and comments names no index. The same holds for a file it includes. A folder of that name hides nothing. A file whose bytes this server does not have (no right to open it, past the size cap) keeps its project's names private, and past the cap it did not: a `requirements.txt` over 64 MB that names a private index had a name looked up in 5 requests (in 6.7.2 too). The way out in the answer fits the file: resolve the conflict, save it as UTF-8, split it.
  - **One of the five lockfiles that is not read and cannot be taken apart so** (a side that does not parse, a block left open, UTF-32, two encodings, a `Pipfile.lock` that is no JSON, a file past the cap) makes every name of its ecosystem unknown in that project, with the file and the reason, as an npm, pnpm or Yarn lockfile in that state always did. That costs the check of public packages until the file is repaired. An empty one hides nothing.
  - **A `pyproject.toml` below the root with no lockfile beside it** that is not read is named in the answer whatever the reason, and what it says is looked at in the same way: a conflict as two manifests, other bytes by whether they hold a word an index is named by. With a private `[[tool.uv.index]]` in one that holds a merge conflict the scan did not mention the file and a name was looked up in 5 requests (in 6.7.2 too).
  - **A `package.json` in a merge conflict, or one only Bun reads,** keeps private what it takes from elsewhere. A git dependency of one in a conflict was looked up when asked about, in 6 requests, at the root and below it (in 6.7.2 too). Its two sides are read as two manifests, by the rules for one that reads: git in every spelling, a path, a link, a workspace, an archive, an override, a workspace's members, a catalog of Bun's. A name both sides take from the registry is looked up. npm 10.9.9, pnpm 10.29.3, Yarn 1.22.22, 3.8.7 and 4.19.0 and Bun 1.3.14 were each run with no network on 45 written forms of the file, npm and Bun on 55 more: none reads one in UTF-16, in UTF-32, in two encodings, or cut short, so such a file hides nothing (below the root an earlier candidate of this release withheld every npm name for some of them), and only Bun reads one that is no JSON (comments, a comma before a bracket, text in single quotes, anything after the end). What Bun would install from elsewhere is withheld there. One past the size cap makes every npm name of the project unknown, beside a lockfile too, and so does one with conflict markers that make no two whole manifests (a block left open): no tool reads it as it stands, but it is on its way to a file one reads. A `pyproject.toml` below the root in that state does the same for the PyPI names. Beside a lockfile that is there what either side takes from elsewhere is withheld too, since a git dependency one side added is not in the lockfile yet; the `package.json` with a block left open that lies in the lockfile's own folder does not make every name unknown, as before, and any other in the project does, a workspace member's included. The scan says in every case that the file was not read.
  - **Every other file that says where packages come from is read the same way in a merge conflict, and named in the answer** (the fourth review of the readers; five of the forms are in 6.7.2 too). Where both sides changed one setting, private on one and public on the other, one reading through the markers took whichever stood lower: `npmRegistryServer` in `.yarnrc.yml`, `packages`, `catalog`, `catalogs`, `overrides` and `registries` in `pnpm-workspace.yaml` (at the root and below it), `[[index]]` in `uv.toml`, the index tables of uv, Poetry and PDM in a `pyproject.toml`, `[[source]]` in a `Pipfile`, and `[source]` in Cargo's configuration each had a private name looked up in one order of the sides or in both. The rules are now read once for each side, by the reader of a whole file, and what either says is in force. A settings file with a block left open is not read, and withholds what one that cannot be read withholds. One line that starts or ends a conflict (`<<<<<<<` or `>>>>>>>`) is enough for a manifest or a settings file to count as one git left. A `=======` line alone is not in a TOML file: a whole `pyproject.toml` or `Cargo.toml` that holds one (the underline of a seven-letter title, `License` over `=======`, in a readme written into a string) is read as the whole file it is; earlier candidates of this release took it for a file in a conflict and checked no public name of its ecosystem that is not installed. Run with no network on a file git left so, pnpm 10.29.3, Yarn 3.8.7 and 4.19.0, uv 0.14.0, Poetry 2.5.3, PDM 2.30.0, pipenv 2026.17.4, pip 25.0.1 and cargo 1.96.0 stop; npm 10.9.9 and Yarn 1.22.22 read their settings file through the markers, and with the private side last asked the private registry; Bun 1.3.14 goes on past both its files. So for most of them this is about a name asked while the merge stands, and for three about what an install would do. A test holds a table of 74 settings and files, each in git's three styles, with CRLF, with either side private and with a block left open, and fails when the code gains a reading of a project file that no row names.
  - **Files of one merge are read each way the merge may keep them.** A list of members on one side of a `pnpm-workspace.yaml` and a member's private name on the other side of its `package.json` make that name private together, in no reading of one side alone; so do a catalog and the `package.json` that takes from it, a `go.work` and the module it uses (also with the server started in that module), an `.npmrc` and the file its `userconfig` names. So every two files in a conflict are read in all four ways: all of them up to eight files, and past that those that lie at a different depth or have a different name.
  - **What a conflict may cost.** Files in a conflict are read by both sides up to 1 MB each (a lockfile 6 MB) and 1 MB together; past that their raw text is looked at, up to 2 MB together. The readings of each way a merge may go read up to 8 MB again together (a small file counts as 4 KB). How large a workspace that holds depends on what else is in the merge, since up to eight files are each read against every other: measured with members of about 1.7 KB, it is passed from about 515 members with the root's `package.json` and `pnpm-workspace.yaml` alone in a conflict, from about 257 with one or two members beside them, and from about 172 with three to six. It fails closed: past any of these bounds the npm, PyPI, crates.io or Go names that are not installed and that such files could make private are NOT CHECKED until the conflicts are resolved, with the reason. 500 members in a conflict, 30 MB of them, held a `ping` for 9.3 s in a candidate of this release, and hold it for 1.6 s. When a project is first read the server answers a `ping` between two of the readings; the call that finds one of the files changed makes them all in one turn, 6 s for 500 members that are all in a conflict with the root and its `pnpm-workspace.yaml`. An ordinary merge in a workspace of 500 members of 2 KB (the root, the yaml and two members in a conflict) holds that call for 2.1 s on a quiet machine; 6.7.2, which does not look at the members, answers at once.
  - **A constraints file (`-c`) in a merge conflict is named in the answer** (in 6.7.2 it was not), and the pins both sides hold alike are used.

  What to know: while a lockfile holds a conflict, a private package that neither side of it names, in a project whose private registry nothing but the lockfile shows, is looked up when asked about, where the merged lockfile would have withheld it.
- **A change to any file that decides what is private is seen by the next call (in 6.7.2 too).** The files a project was read from are looked at again on every call, from lists each reader kept, and some were on no list: the `package.json` of a workspace member among them, so a private git dependency written into one while the server ran was looked up until a restart. Every path that is opened or looked for while a project is read is now noted where files are opened, there or not, and watched: also a folder that becomes a virtual environment in two steps, and a `pnpm-workspace.yaml` written beside a member. What it costs: one look at the disk per workspace member in each call: on Windows about 0.1 s in all for 500 members and 0.4 to 0.6 s for 4,000, and up to 1.9 s while a `package.json` at the root and a `pnpm-workspace.yaml` are in a conflict. The first call after a member is edited reads the members again: 4.0 s for 4,000 small ones on a quiet machine, with no conflict anywhere (6.7.2 does not look at the members and answers at once). Past 8,192 such files in one project a package that is not installed is NOT CHECKED, and the answer says why.
- **An `.npmrc` that names the `.npmrc` of another folder of the project by `userconfig` is followed there (in 6.7.2 too).** The file was read once, as that folder's own, so its registry did not count for the folder that names it: npm 10.9, run with no network, took the private registry, and the name was looked up.
- **A `Pipfile` that takes a package from git, a path or an address keeps its name private with no `Pipfile.lock` beside it (in 6.7.2 too).** The name was looked up in 5 requests; in every other manifest such a source was already in force.
- **A requirements file whose index this server cannot see leaves the index unknown (in 6.7.2 too).** pip reads a file under the coding a comment on its first two lines declares, so `# coding: utf-7` with `+AC0--index-url` names an index; and a line that begins with `${NAME}` is an option when the variable holds one where pip runs. With a coding other than UTF-8, ASCII or Latin-1, or a variable at the start of a line that is not set where this server runs, the project's PyPI names are NOT CHECKED, with the way out.
- **Bun's reading of a `package.json` that is not JSON, two forms more.** A bare word for a key, at which Bun prints "Expected string" and goes on; and a name written twice in one table, of which the source that is not the registry counts, whichever comes first.
- **One reading of one file is bounded for each kind of file (6.7.2 bounds every kind at 64 MB).** The files that are parsed in one go held the server while they were: a `requirements.txt` of 10 MB for 6.4 s (11.5 s in 6.7.2). A requirements file is read up to 2 MB, a `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` or `Cargo.lock` up to 6 MB, a `package.json` up to 2 MB, a `go.mod` up to 1 MB and a `pyproject.toml` or `Pipfile` up to 512 KB, which held a `ping` for 0.6 to 1.9 s on a machine busy with other work (6.7.2, with the same files: 1.4 to 5.7 s). The largest in 23 public repositories are 2 KB, 1.1 MB, 19 KB, 9 KB and 57 KB. The `package.json` files of one workspace's members are read up to 16 MB together. Past a bound the file is not read, its names are NOT CHECKED, and the answer gives both sizes. The npm, pnpm, Yarn and Bun lockfiles are read in steps and keep 64 MB, and a `Cargo.toml` has the bound of its reader's steps; one of 0.5 MB with 30,000 dependencies held the server for 5 s (11 to 26 s in 6.7.2) over a list searched once for each, and holds it for 0.3 to 0.4 s.
- **A key or value in double quotes in a pnpm catalog is read with its escapes (in 6.7.2 too).** pnpm takes `"zq\x2da": git+https://...` in `pnpm-workspace.yaml` for `zq-a`; this server found no such entry, and in a folder with no lockfile the name was looked up. YAML's escapes are read, and one YAML does not have makes the catalogs unread, which the answer says.
- **A `.env` that this server cannot read no longer withholds a project's packages by being there (new in this release: 6.7.2 read no dotenv file).** A `.env` encrypted by git-crypt in a clone that is not unlocked, one only root may open or one with a key of 300 KB on a line made every npm package that is not installed yet NOT CHECKED, in any project, whether or not it uses Bun, and the same beside a `Pipfile.lock` for pipenv. Such a file now counts by the rule the readable ones follow: no name, no cost. One the user the server runs as may not open says nothing: Bun run by that user installs from the public registry, and pipenv stops there. One behind a link the server does not follow (to another machine, a device, `/dev`, `/proc` or `/sys`) still keeps them private, as every settings file behind such a link does: the tools follow the link, and Bun 1.3.14 and pipenv 2026.17.4 both took a private registry from a `.env` that was a link into `/dev/shm`. One that holds NUL characters or a line over 256 KB is searched as bytes for the names the reader looks for, and keeps the packages private only when it writes one: Bun 1.3.14 and pipenv 2026.17.4, run with no network, both took the private registry of a line that came after NUL bytes, and Bun that of a line after one of 300 KB. One over 4 MB is not looked through and keeps them private. One in two encodings, which begins as UTF-16 (a redirect in Windows PowerShell writes that) and goes on as plain text (a line a tool appended), is decoded as UTF-16 whole, so the plain part read as other characters and its registry was not seen: Bun took the private registry of that part, and the name was sent (found by the fourth review; a candidate of this release only, since 6.7.2 reads no dotenv file). Such a file now keeps the packages private when the bytes of its plain part write one of the names, however long that part is (a plain part of more than 256 K characters was looked through as decoded text alone at first: the review of that fix).
- **The settings of a folder that holds a manifest and no lockfile are read for Cargo, for Yarn 1 and for a manifest that declares nothing yet (in 6.7.2 too).** The entry above closed this for `.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `pnpm-workspace.yaml` and Bun's dotenv files. A `.cargo` folder beside such a `Cargo.toml` or in a folder above it that replaces crates.io, a `.yarnrc` with a private `registry`, and a private `.npmrc` beside a `package.json` that has only `peerDependencies` were still missed, and the name was looked up when asked about (6 or 7 requests over stdio; the real cargo, Yarn 1.22 and npm each went to the private registry). Every `Cargo.toml` and `package.json` that has no lockfile and is in no group is read for its sources now, one that declares nothing too, so that a private dependency written into one while the server runs is withheld on the next call. A `pyproject.toml` that is no project (empty, or tool settings alone) is looked at on every call for the same reason, so one that becomes a project in place is read on the next. What an answer lists and counts is unchanged. The bound stays 512, and those that declare a dependency are taken first: 3,000 `{ "type": "module" }` in a repository's examples push out none that has one. They cost a scan of 3,000 such files about half a second. What to know: a package that is not installed yet is asked of the settings of every one of these folders, because nothing says which folder it will be installed in. So one example folder that holds a `package.json` and an `.npmrc` naming a registry this server does not know as public (a local Verdaccio at `localhost:4873`) makes every npm package that is not installed yet NOT CHECKED, for the whole repository; the answer names that file, and a host that only mirrors the public registry is declared with `FOURDA_PUBLIC_MIRRORS`. An earlier candidate did this when the manifest declared a dependency; none of 21 real repositories read for the fourth review has such a folder.
- **An alias, or a catalog entry that cannot be read, does not hide the path or git source another declaration gives for the same name (in 6.7.2 too), and a workspace inside a workspace is given what the outer one knows.** With `{ "x": "npm:other@1" }` in one workspace member and `{ "x": "file:../x" }` in the next, or in another table of the same `package.json` (which of the two is installed differs by package manager), only the first entry for `x` was kept. An alias key stays inside its own project, so another project of the same tree looked `x` up; and the reading of the manifests with no lockfile, new in this release, leaves alias keys out, so there `x` was looked up in its own project too. A `catalog:` entry that could not be read hid a later source the same way. An entry that says where the name comes from is kept now, whichever comes first. Separately, in the reading of the manifests with no lockfile: a member whose workspace root is itself a member of an outer workspace is given the outer root's names too (what it takes from a path, its members' own names), also when the inner root's manifest is not among those read; an earlier candidate of this release gave them only when it was. 
- **A settings file is found whatever the letter case of its name where the file system finds it so (in 6.7.2 too).** On Windows and macOS npm reads a `.NPMRC`; the scan compared names letter by letter, so one beside a manifest with no lockfile, or a `.Env`, was not seen and the names were looked up. On Linux, where `.NPMRC` is another file that npm does not read, nothing changes.
- **`PIPENV_PIPFILE` in the server's environment is read (in 6.7.2 too).** pipenv uses the Pipfile it names in place of the one in the folder it is run in: with `PIPENV_PIPFILE=alt/Pipfile.alt`, pipenv 2026.17.4 took a package from the private source of that file while the project's own `Pipfile` and `Pipfile.lock` named pypi.org, and the scan sent the project's names (3 requests, 7 with the check). The file is read as the project's own is, with the `.env` beside it, which pipenv then loads. One that is not found, is on another machine or is past a bound leaves the index unknown, and the PyPI names are withheld. A variable that names the project's own `Pipfile` changes nothing. No answer shows the path.
- **A monorepo with a `.env` in every package no longer holds the server (new in this release).** Each folder recorded for a dotenv file was asked for every settings file there is, and all their signatures were taken again at every call: with 3,000 packages a ping sent with the first scan waited 11.7 s and each later call took a second (6.7.2: 5.1 s and 0.03 s). A member's folder is listed once now, and only the settings files it holds are opened: 2.7 s at the start, measured on the same Windows machine. What to know: every such folder and its dotenv file are still looked at on every call, so that a registry written into one while the server runs is read on the next call, and that look costs about 0.4 ms a folder there (0.13 s with 300 of them, 0.4 s with 1,000, 1.2 s with 3,000; 6.7.2, which reads no dotenv file, 0.03 s). A candidate of this release looked at them in turn, 128 a call, which was quicker and noticed such a registry up to 24 calls late: the lead took that back. The words that say more than 4,096 folders hold settings name the `.env` file, the `.yarnrc` and the `.cargo` folder among what counts.
- **A PDM source written with a name and no `url` keeps the project's packages private (in 6.7.2 too).** PDM takes the url of such a source from its own configuration, and 2.30.0 says to write one this way in place of a variable in the url. It was read as no source at all, and the packages PDM took from it were sent. The reason says to write the `url` in `pyproject.toml` to have it judged; `pdm.toml` and `pdm config` themselves are still not read. A source named `pypi` with no `url` is pypi.org.
- **A PDM project beside a public wheel index is checked (in 6.7.2 too).** PDM asks pypi.org beside every source but one named `pypi`. Each source was read as standing in its place, so with PyTorch's index as a second source (the form PDM's users write) every PyPI package of the project was NOT CHECKED. A source that is not public still withholds them all, whatever public one is beside it, and so does a wheel index named `pypi`.
- **A project whose CI table names the Scientific Python nightly wheels is checked.** The net under the Python readers (new in this release, see "Behaviour changes") takes an index that a tool's table of `pyproject.toml` names for one the project's packages may come from: cibuildwheel's `environment`, tox's `set_env`, a pixi feature's `pypi-options`, a Hatch environment's variables. That is right for a company's index. But `https://pypi.anaconda.org/scientific-python-nightly-wheels/simple` stands in such a table in many public projects, and every PyPI package of fmriprep, qsim and skrub (three of the 21 real repositories this release was measured on) was NOT CHECKED in the earlier candidates of this release, where 6.7.2 checks them; h5py's, which lists it as a uv index, in 6.7.2 too. That index and Apache Arrow's `https://pypi.fury.io/arrow-nightlies` now count as public wheel indexes beside PyTorch's, NVIDIA's and PyG's. As those do, they count as an added index only: in pypi.org's place (`index-url`, a default index, `PIP_INDEX_URL` in the environment) they still withhold. Each is known by its host and the first part of its path, never by the host alone: any other channel on pypi.anaconda.org or pypi.fury.io, a channel read with a token (`/t/<token>/<channel>/`), and a URL that holds a `%` or a backslash are not public. A value that lists several indexes in one string, as `PIP_EXTRA_INDEX_URL` and `UV_INDEX` do in such a table, is judged URL by URL, whichever stands first, and uv's `name=<url>` form is read: a private index after a public one, or named so, withholds (6.7.2 reads no such table, and looked the names up).
- **Composer: a `git`, `vcs` or `package` repository on a host that is taken as a mirror is no mirror (in 6.7.2 too).** With `FOURDA_PUBLIC_MIRRORS` naming a host that also holds git repositories, a package `composer.json` takes from one of them was judged private and then released, because the reason was an address on that host, and its name was sent (Composer 2.10.3, each of the three types). Only a `composer` repository is released that way now, and the files a declared mirror itself serves.
- **A `GOPRIVATE` pattern with a class is matched as `go` matches it (in 6.7.2 too).** The pattern and the module path were lowercased before matching, which is wider than `go` for letters and narrower for two kinds of class: `[A-z]` holds `_` and `[a-z]` does not, and `[^a-z]` takes the `P` of `Payments` and not the `p` it was compared with. `go` called those modules private; this server sent their paths to OSV.dev and proxy.golang.org. A module is private when either reading matches.
- **A pip configuration file whose keys are indented is read as pip reads it (in 6.7.2 too).** Every line that starts with a blank was taken for the continuation of the key above it. Python's configparser, which pip reads its files with, continues a value only on a line indented deeper than its key, and keeps a blank line inside a value: a `pip.conf` written the way a `.gitconfig` is set a private index that pip used and this server never read, so every name in the project's requirements went to pypi.org and OSV.dev.
- **`dependency_check`'s summary does not tell an agent to write a release that is inside the hold.** A constraint that admits only a release under 3 days old answers `wait` and names that release marked (`too_new`, and the reason says to check it before writing it), under a summary that said "for the rest write a safe version the item names". The summary now adds that the versions an item's `too_new` and `age_unread` list are not to be written. The guard hook stopped such a write; a client without the hook had only the words.
- **A crates.io publish time that is not a timestamp is no publish time, and an age under the hold never reads as 3 days.** `created_at` was taken as it came, so a number or the text of a year alone read as a day years ago and the release answered `proceed`; it now answers `unknown`, as on npm. At 71 hours an answer said "published 3 days ago" beside "releases younger than 3 days are held": an age under the hold is rounded down (2.9).
- **`dependency_health` on a project whose dependencies are all installed from git, a URL or a local archive says so (in 6.7.2 too).** None of them is a registry release, so none is checked, and the answer said "No manifest or lockfile of a supported ecosystem was found" beside the `package.json` and the lockfile it had read. It says what was read and why none of it was checked, as the other tools do.
- **`ecosystem_pulse`'s description says when it fetches.** It said "Updated on server startup"; nothing is fetched at startup. It says "Fetched only when called".
- **The server's own `hono` is 4.13.28, past GHSA-fchq-xxfc-3c5m.** The advisory was published on 2026-12-22, after this release's pins were set at the versions the lockfile held, hono 4.13.24 among them: an exact pin keeps what it names until a release moves it. The advisory is in hono's AWS Lambda adapter, which this server never loads (its HTTP mode serves through `@hono/node-server`), and it is graded low. The pin moved all the same, by this server's own answers: `upgrade_planner` named the step, `dependency_check` named 4.13.26 as the smallest release past the advisory and 4.13.28 as the newest, both past the 3-day hold, and it answers `proceed` for all nine pins again (asked on 2026-12-26).
- **A scan or a plan of a Python project costs in proportion to its files, and the server answers other requests meanwhile (in 6.7.2 too).** For every vulnerable pin the requirements files of its folder were listed, opened and parsed again, in one turn in which the server answered nothing else, not even `ping`. Measured with made-up packages that all carry an advisory, with every request answered inside the process: `vulnerability_scan` on a requirements.txt of 6,000 pins took 79 s in 6.7.2, 68 s of it in silence; one of 30,000 took 345 s, 330 s in silence, before this fix and takes 7 s now, with no silence over 1 s. A poetry.lock or uv.lock was split into its packages again for every copy planned: a plan of 3,000 poetry.lock packages, all asked for, took 28 s in 6.7.2, 21 s in silence; one of 30,000 had not answered after 400 s before this fix, and takes 1 s now with the maximum below. Each file is now read and parsed once per call and its packages found by name, and the work over the findings pauses for other requests. The same was done for a pnpm-lock.yaml's `importers`, a Yarn project's package.json, the release-age settings and the check for packages released in lockstep, each of which was read again for every package a project declares (a pnpm project that declares 3,000: 8 s of silence, now under 1 s). No finding, advice text or order changes. A project with a few hundred vulnerable pins was under a second or a few seconds before; a file written to cost time decided the rest.
- **An upgrade plan shows at most 200 rows, whatever `max_recommendations` asks for (6.7.2 has no maximum).** 1,000,000 asked for over 30,000 vulnerable npm packages gave an answer of 14.76 MB and 13 s in which nothing else was answered; it gives 200 rows now, and no more than 256 KB (see the bound on an answer below). A larger number is not an error, and a negative one is the default, 20 (it left out that many rows from the end and showed all the others). The plan's own sentence said "raise max_recommendations for the rest", which had no end: it now names the maximum, and at the maximum the two ways to the other rows, `package` for one package and `risk_threshold` for the graver ones. The desktop app's stored plan is held to the same number. What you lose: a script that read a whole plan in one answer gets 200 rows and that sentence. `vulnerability_scan`'s detailed answer already had a maximum (200 advisory rows, 1,000 with `limit`): 0.3 to 0.4 MB at 30,000 vulnerable packages.

- **No answer is over 256 KB of text, whatever the repository holds (in 6.7.2 too).** Rows were bounded, and two sizes were not. (1) Every project that declares a package had its commands, its step and its sentences on the package's row and finding: 200 projects of the same 40 npm packages, with registries that answer, gave a plan of 4.1 MB and a scan of 0.8 MB (2.0 MB detailed), and the same in Cargo with 200 rows asked a plan of 9.8 MB and 21 s in which the server answered nothing else. A row and a finding name the first 10 projects now and count the rest ("and 190 more projects: ask with `project_path` for one of them"); the fix path is worked out for those 10, so the row is not counted as fixed (`in_run_order` is false); what to read before one move is said at its first step. (2) A locked version was written whole wherever it appeared: 300 versions of 40,000 characters gave a scan of 2.6 MB, three of 4 MB one of 24 MB and 15 s without a ping. A version over 256 characters or a name over 512 is no release any registry has: the entry is not read, nothing is sent for it, and the answer says NOT CHECKED with the count and the text cut to 80 characters. Behind both stands a last bound: an answer still over 256 KB is cut from the end of its longest lists, stays valid JSON, never loses part of a command, and says in `answer_cut` what is missing and how to ask for it. `decision_memory`, `agent_memory` and `check_decision_alignment` are not cut there: they answer from what you stored and from no file of a project, and have no way to ask for the rows after a cut (a candidate of this release cut them too: a `list` of 12,868 decisions gave 898, which the harness that writes from several processes and reads back through a fresh server found on its first run, and 50 decisions of 4 KB that reject what `check_decision_alignment` was asked about came back as 27, which the fourth review found). A detailed scan shows the rows that fit and the `offset` of the next. What you lose: a plan of 200 rows, or a detailed scan of hundreds, may need a second call where one long answer came before.
- **`dependency_check` says which `Cargo.lock` holds a locked release (new with the rule above).** The locked releases a requirement admits come from every `Cargo.lock` below the folder the server reads, and each was called "your Cargo.lock": with a clean release in the root's lockfile and one with an advisory in `tools/old/Cargo.lock`, `"^0.5"` answered `avoid`, named no file, and advised a `cargo update` that could not clear it in the root. The verdict is still the worse one, since the call does not say which manifest the requirement goes into. The reason names the lockfile of each release (three at most, then a count), says "your Cargo.lock" only for the one in the folder the server reads, says for which project the verdict is when the root's is better, and names the folder the command runs in. Each folder's command names the releases its own lockfile holds that are to move (`cargo update -p <crate>@0.5.12`, one `-p` for each; three commands are written out, the folders past them are told how theirs is formed): cargo stops on a bare name as ambiguous wherever a lockfile holds two releases of the crate, also when one of the two is clean. The sentence says what a fresh resolve of the requirement installs, and that a copy which a requirement of the project or of another crate in the lockfile holds at an older release stays: `cargo update` moves a copy only as far as every requirement on it admits, the project's own `=` requirement included. Measured with cargo 1.97, offline, on seven layouts: all seven commands run; in a candidate of this release two stopped as ambiguous, and in one the lockfile kept a release with an advisory where the sentence named a clean one. The fourth review ran more: a locked release with build metadata in its version (`1.4.0+b.2`) was left out of the command, which then named the crate alone and was refused as ambiguous beside another release; the version is named whole now, and that command runs. With more than two releases judged the reason says how many ("All 3 were judged"), not "Both". A bare version (`"0.5.8"`) gets the advice a range gets.
- **A call of 25 crates reads the locked releases once.** They were gathered again for each item: 3.8 s without an answer to a ping on a lockfile with 120,000 releases of one crate, 0.16 s now.

### Known limits

- A `package.json` that writes one key twice in a table, once with a git address and then with a range, is read as npm reads it, by the last. Bun 1.3.14, run with no network, asked the git host whichever of the two came first, so the name of a private package written so in a project that Bun installs is looked up (in 6.7.2 too). A file that is not JSON, which only Bun reads, is read as Bun reads it.
- One `package.json` of a project (but the one in a lockfile's own folder) with conflict markers that make no two whole manifests (a block left open) makes every npm name that is not installed unknown for the whole project: a public package asked about is NOT CHECKED until that conflict is resolved. A `Pipfile` alone in a folder below the root that is there and is not read (a file in a conflict or past its bound, or one that is not TOML and names a source of its own) does the same for the PyPI names; what a lockfile or a requirements file elsewhere in the project installs is still checked, but for the names that stand in the text of that `Pipfile` (words of it that are packages elsewhere, `url` among them, are checked where an npm or Cargo lockfile installs them from the public registry). One over its 512 KB bound is not looked through, so a private package of it that another folder pins is looked up, where 6.7.2 withholds it.
- A table header that is commented out or taken out while the keys below it stay is not noticed where the table above has no such keys (in 6.7.2 too): `name` and `url` of a `[[tool.uv.index]]` then belong to a `[tool.black]` above it. That is TOML, no tool sees an index there, and this server sees none either.
- With more than eight files in one merge conflict, two of the same name at the same depth in two folders are each read by both sides, and not each side of the one with the other side of the other. An `.npmrc` whose `userconfig` names the `.npmrc` of a neighbouring folder, with the private registry on one side there and the `userconfig` line on the other side here, is then not seen until the conflict is resolved (in 6.7.2 too).
- A whole `pyproject.toml`, `Cargo.toml` or `pnpm-workspace.yaml` that holds one line of seven `<` or `>` (alone, or with a blank and text after it), in a string or on a line of its own, counts as a file git left in a conflict: the public names of its ecosystem that are not installed are NOT CHECKED, with the file named, where 6.7.2 looks them up. A line of seven `=` alone, outside a string, does the same in a manifest or a settings file: it is what a conflict resolved by half leaves behind, with both sides still in the file. In a TOML file that reads whole the line stands in a string (the underline of a title) and changes nothing. A file that is not TOML counts so even where its own tool takes it: npm 10.9.2 and pnpm 10.34.6 read an `.npmrc` with such a line, and then no npm package of the project is checked, the installed ones included; pnpm 10.34.6 and Yarn 4 read a `pnpm-workspace.yaml` or `.yarnrc.yml` that holds it inside a quoted value. Of the lockfiles, `uv.lock`, `poetry.lock`, `pdm.lock`, `Cargo.lock`, `yarn.lock` and `pnpm-lock.yaml`, and a requirements file, are read with both sides in them, as in 6.7.2; `package-lock.json`, `npm-shrinkwrap.json`, `bun.lock` and `Pipfile.lock` are then no JSON and are not read.
- A constraints file in a merge conflict that another constraints file includes is not named in the answer (in 6.7.2 too).
- A file is known to have changed by its time, size and inode, not by its content: one rewritten at the same size within the file system's timestamp step of its last change, after the server read it, is taken for unchanged until it changes again (in 6.7.2 too). The step is 100 ns on NTFS and about 9.4 ms on the Linux kernel of WSL 2 (measured: 4,000 rewrites of one file gave 58 different times), so it takes a read and a rewrite within those milliseconds. One test of the suite makes such a rewrite on purpose: it fails in a container on that kernel, alone too, and passes on GitHub's Ubuntu, Windows and macOS runners.
- A merge conflict written with git's `conflict-marker-size` attribute at another length than 7 is not seen as one in `.yarnrc.yml`, `pnpm-workspace.yaml`, Cargo's configuration (`[source]`) and `package.json` (a git dependency), so a name only one side makes private can be looked up; nor is a `package.json` beside a lockfile that has only a `=======` line of its conflict left in it, whose git dependency is looked up when asked about.
- A project that appears in a folder which held none and lies beside no other project (a first `Cargo.toml` in an existing `tools/x`) is read when the server next walks the tree, not on the next call (in 6.7.2 too).
- A package that more than 10 projects of a repository hold is planned for the first 10 of them. Where the others would need another kind of fix (a parent of their own blocks it), only a call with their `project_path` says so.
- An answer names the first 10 projects by path, not the ones that matter most to you.
- A `Cargo.lock` is read as it stands. Where it lists a crate from crates.io, that crate is checked, also when the lock is older than a change to a manifest and cargo would now take a private crate of that name from a folder (a `path` beside another registry, a crate whose `publish` names registries, a `[patch]`), in the project's own workspace or beside a patched crate; 6.7.2 does the same. The name that is sent is the one the lock holds. In most cases crates.io holds that name; cargo also writes crates.io's address for a source that stands in for it, so a lock written with a directory source, a `local-registry` or a company mirror whose configuration is not on this machine lists that source's own crates as crates.io's, and they are sent. A mirror named in a configuration this server reads withholds them. Whether a lock is current is nothing the server can see without running cargo; the next cargo build writes the lock anew.
- Where a crate is published as a version and also as that version with build metadata (`1.0.0` and `1.0.0+b.1`), `dependency_check` judges the first for `=1.0.0`, and cargo takes the second. `openssl-src` has such a pair (`110.0.0` and `110.0.0+1.1.0f`): cargo takes the second for `=110.0.0`, and each of the two answers `avoid` today.
- An `avoid` against a package's name (a malware record on the whole name, advisories against every release of a name the registry no longer serves, or a new name that is close to a popular one) is recorded for the request it was given for, and the guard hook does not hold an older pass for another request of that name by it (in 6.7.2 too). After a pass for `=1.5.0`, and within its 24 hours a malware record on the name answered for `^1`, the entry `=1.5.0` is still let through. Check it again: that answer is the `avoid`. Where the registry has removed the package, the install fails anyway.
- `what_should_i_know` looks up a name that a command of the task installs with no version, where a declaration calls an `npm:` alias by that name, only when the name is in its bundled lists of known packages. Any other such name is not looked up, and the briefing does not say so (in 6.7.2 too). The guard hook still holds the command while the ledger has no answer for it.
- An `avoid` or `wait` that a 6.7.2 server recorded for a bare crates.io version names one release, where a 6.7.3 line names each one it is about. For the first day after an upgrade, or while a 6.7.2 server writes to the same ledger, such a line does not hold a range that installs the other release.
- The guard hook asks for an entry to be checked in the form it is written, and an answer clears the entry it was asked for. Where `dependency_check` does not take that form (npm's `v4` and `v4.x`; Poetry's `==2.x`, `=2.34.2` and `^2.34 || ^3`), no answer clears the entry until it is written in a form the check takes (`4`, `2.*`, `==2.34.2`). A Python entry with a local label (`==1.0+corp.5`) names a build that is on no public index: the check judges the public release, and the hook does not take that answer for the entry.
- Claude Code finds `node` for the guard hook on its `PATH`. A session started through `npx` or an npm script inside a repository has that repository's `node_modules/.bin` first, and a `node` committed there runs in the hook's place: start Claude Code from a plain shell.
- The launcher and the cargo starter know a folder of the project on `PATH` by how it is written. One that reaches the project through a link, a junction or a short name is not recognised and stays on `PATH`; resolving every `PATH` folder at each start would wait on a mapped drive that is gone. The home folder, which is never a project, is known by where it really is as well. For the launcher, a server started in the home folder itself, or above it, reads no project there, so a `PATH` folder below it is the user's own; the cargo starter starts no cargo there, nor in a folder of a home kept in git that has no repository of its own, because the home folder may be the repository (a container): the scan says that it is not platform-filtered. The repository is found from the text of the folder the server or setup is started in: started through a junction that leads to a subfolder of a repository, the subfolder is the project, so a `PATH` folder, and a data folder given to setup, elsewhere in that repository is not recognised as inside it.
- On Windows an entry that says `node`, the plugin's and one you wrote by hand, is only as safe as the client's lookup: one that looks in the project's folder first runs a `node.exe` committed there. Claude Code 2.1.358 does not. On every system a client whose own `PATH` holds a relative folder (`./node_modules/.bin`, `.`) or a folder of the project finds that `node` before the launcher runs. Cursor, VS Code, Windsurf, Devin and Claude Desktop were not tried against a hostile project, nor was anything on macOS.
- The guard hook reads a drive letter mapped to a network share, an automount folder other than macOS's own, and a file a synchronisation client downloads when it is opened as local files: their text does not show that they leave the machine. A project opened through a network path (a share, `\\wsl.localhost\...`) has its manifest edits and the installs that name a requirements file held by the hook (it opens no UNC path, this machine's names included): open it by a drive letter, run Claude Code inside WSL, or set `FOURDA_GUARD=advise`.
- A link to a network path inside a folder the scan does not read (`node_modules`, `.venv`, `vendor`, `.yarn` ...) is read as absent, and the answer does not say that a link was refused there: a dependency behind it counts as not installed, `upgrade_impact` falls back to its table of import names, and the Yarn a project runs reads as not known. A link above the project to a network share (a folder of yours that is a junction to a NAS, above the repository) stops every read below it: the tools answer that the files could not be read.
- On Windows the Cargo platform filter does not run unless `FOURDA_CARGO_TREE=on` is set, so advisories on crates a Windows host never builds are counted with the rest (on two Tauri workspaces, 11 vulnerable packages for 10, and 12 for 10), and the scan says so. With it on, what cargo opens is judged first against a list of the paths cargo is known to open, and each independent review of that list has found it one path short: turn it on for repositories you trust.
- Of a crate that cargo does not take from a folder (a sibling of a patched crate, say), the public code hosts this server knows are GitHub, GitLab and Bitbucket. A crate its manifest takes by `git` from one of them is looked up by its name, also when that repository is private (6.7.2 does the same); one from another public forge (Codeberg, SourceHut) is withheld, where 6.7.2 looks it up. A crate there with `publish = false` is looked up by its own name: that names no registry, and public workspaces have such helper crates.
- The cargo starter knows a repository by its `.git`. A linked worktree whose main checkout keeps its repository elsewhere (its `.git` is a link to another folder, or a file from `git init --separate-git-dir`) does not say where that checkout is: with the data folder, `CARGO_HOME` or `RUSTUP_HOME` in it, cargo is started and reads the configuration there. Where the home folder is a copy of a repository without one (a container image built with `.git` left out) and the project is in a subfolder of it (`HOME=/app`, `/app/svc`), nothing tells the copy from an ordinary home: cargo is started, reads the copy's `.cargo/config.toml`, which can name a program to run, and is taken from the copy's own `bin` where that is on `PATH`. The same goes for a data folder, a `CARGO_HOME` or a `RUSTUP_HOME` set inside such a copy and outside the workspace's folder, and for a clone with a `.git` folder of its own inside a repository that is the home folder: that reads the same as a project in a home whose dotfiles are kept in git. Set `FOURDA_CARGO_TREE=off` there, or a home outside the copy.
- A Cargo workspace whose own manifest is the workspace root is still not platform-filtered when a `Cargo.toml` far above it holds a `[workspace]` table naming an absolute path or a member outside the repository, though cargo never looks above a root. The scan says which manifest.
- A Cargo `[patch]`, `[replace]` or `paths` that takes a crate out of a workspace of about a thousand crates or more is past what one reading of such folders reads (some hundreds of crates, about 3,000 folders). Measured with one crate patched out of a vendored workspace whose members each declare 20 dependencies: with 900 members the project's crates are checked, and the first call's longest wait is 0.8 s (0.1 s in 6.7.2); with 1,200 every crate of the project answers NOT CHECKED, with the reason and the configuration file named, where 6.7.2, which reads no such folder, looks them all up, the private ones among them too.
- A drive letter mapped to a network share is read like a local drive: it cannot be told from one by its name, and it is the user's own mapping. A link to it inside a project is followed; a project file that names it (a path dependency, an include) is refused as a path outside the project.
- A link is judged, and then the path is opened: two steps. A link that a program already running on your machine replaces between the two is followed, to a network path as well. No file of a repository does that by being there, and a program that does it can open the path itself, so the server does not defend against it (the outside review of 2026-12-22 named this as not analysed; it is the design). The time between the two is longer for a folder than for a file: a folder seen to be no link is not looked at again for two seconds, and neither is a link's own text (where it led is believed for those two seconds, whether to a folder, to a file or to nothing), while a file is looked at every time, and so is the file, or the missing name, that a link leads to. A checkout or an extraction that puts a link where a folder was, while a tool call is reading the project, is such a program without meaning to be: let it finish before the next call.
- Three forms of local Python code are still looked up when you ask about the package by its name (`dependency_check`, `upgrade_impact`; in 6.7.2 too; no tool sends them unasked): a folder that a requirements file installs by its path alone (`-e ./x`), whose name only the folder's own `pyproject.toml` says; a path with `#egg=<name>` and no `-e` before it (`./x#egg=<name>`); and PDM's `-e file:///${PROJECT_ROOT}/x#egg=<name>` in a project with no `pdm.lock`, or with one that does not hold the package yet. Withheld, as measured on this release: `<name> @ file:...`, `-e ./x#egg=<name>`, `-e .` (the project's own name), and PDM's form where `pdm.lock` holds the package.
- A uv workspace with no `uv.lock`: a public package that the root's `[tool.uv.sources]` takes from an index 4DA does not know as public (`https://download.pytorch.org/whl/cpu`), or from git, is NOT CHECKED for a member that names it, as it always was for the root itself: uv installs it from there. 6.7.2 checked it for the member. The answer names the root's `pyproject.toml`; with `FOURDA_PUBLIC_MIRRORS` set to the index it is checked, and with a `uv.lock` on disk what the lock says counts. The same holds for what only a requirements file beside the member's `pyproject.toml` names.
- A new member of a uv workspace that `uv.lock` does not list yet and that declares no dependency is not read: its own name is looked up when asked about, and a private source written into its `pyproject.toml` while the server runs is seen when a folder the server watches changes, or when it is started again (in 6.7.2 too).
- A folder that a Poetry or PDM project takes by `path`, listed in its `poetry.lock` or `pdm.lock`: a dependency that folder's own `pyproject.toml` takes from git and that the lock does not hold yet is looked up when you ask about it by name (in 6.7.2 too; measured on this release for both, with lock entries as Poetry 1.6.1 and PDM 2.30.0 write them: 5 requests, none unasked). It is withheld once the lock holds the name, and where the folder has a `poetry.lock` of its own. A member's own file is read beside a lockfile only for uv workspaces.
- Two places where an index is written are not read for it (in 6.7.2 too): cibuildwheel's whole `environment` given as ONE string (`environment = "PIP_EXTRA_INDEX_URL='...'"`; the table form and its `overrides` are read), and a dotenv file beside a `pyproject.toml` that is no Pipfile project. A private index named only there, alone or beside pypi.org, does not withhold the project's PyPI names: they are looked up, by `dependency_health` and `upgrade_planner` unasked too.
- A member of a uv workspace that declares an index of its own which is not `explicit` (`[[tool.uv.index]]`, or `index-url` / `extra-index-url` under `[tool.uv]`, in the member's `pyproject.toml`, beside a `uv.lock` that lists the member): every PyPI package that is not installed is NOT CHECKED, with the index named, where 6.7.2 looks it up. That is more than uv needs: uv 0.13.12, run with no network, asks such an index only for a package pinned to it in `[tool.uv.sources]`, and pypi.org for every other name, with `default = true` on the member's index too. Mark the index `explicit = true` and those packages are checked (the tests hold both: a member's index that is `explicit` withholds only what is pinned to it). `index-url` and `extra-index-url` have no such mark: write the index as a `[[tool.uv.index]]` table that is `explicit`. What the lock installs is checked either way.
- A link that the judge of links cannot judge stops the reading of the whole project, as a link to another machine does: a link that cannot be read, a chain of more than 40 links, a link that leads back to itself (`x -> x`, two links in a ring: it is read to the same 40 links), a path that can be read in more than 8 ways, a way of more than 20,000 folders, or more than 1,024 names waiting to be walked behind a link. Where such a link leads is not known, and a reader's call on a path through it would follow it. Every package is then NOT CHECKED, and the answer says that a link could not be judged and names it, from the project's folder (`packages/a/loop`): the entry of the folder the server was reading, not the link the judge stopped at further on. 6.7.2 judges no link and reads such a project. Only the folders the server walks count: a link inside `node_modules` or another ignored folder is listed by name and never followed. So a project that holds a ring of links in such a folder is not read until the link is removed. On Windows a link is judged in each way the system may read it (a directory symlink with an absolute target also as a junction of that text would lead), so a link that is a ring in one of those readings only is refused the same way, though the system opens it: a rare layout, a link back up a folder beside such a symlink.
- A drive letter that `subst` gives to a folder: a link's relative target that climbs above the root of such a drive is taken by Windows from the real folder, and the judge of links stops at the drive's root. It takes a user who put a subfolder of the repository on a drive letter and opened the project through it.
- The proof needs an answer from two different sources in the last 15 minutes, since the host's clock was last set: the registry and OSV.dev in an ordinary check, and when only one is held and the clock reads off, the other is asked for the time. Two names of one operator are one source (`registry.npmjs.org` and `api.npmjs.org`; `crates.io` and `index.crates.io`). Each host's firmest answer is kept for it beside the last 8 answers of any host, which are what the clock is called from. With the last 8 alone, a call that ended with 8 answers of one host proved nothing (a package's advisory records are read last, all from OSV.dev, and the first-publish dates of new dependencies, all from the registry): measured against the real registries on 2026-12-16 with the server's clock set 5 hours behind, express 4.18.2 and requests 2.31.0, each asked alone, answered `unknown`. A `Date` that is later than the true time, once kept, makes its host disagree with the others until the server is started again or the clock is set, and nothing is proven meanwhile: `unknown`, as 6.7.2.
- Two sources are not always two independent clocks. `proxy.golang.org` and `api.osv.dev` are two services of one company and count as two, and a proxy that intercepts TLS and stamps its own `Date` on every answer is one clock behind every host. If such a clock runs ahead of the true time by days while the host's own clock differs from it by more than an hour, a release still inside the hold can be "proven" past it and answer `proceed`, where 6.7.2 answered `unknown`. With the host's clock in step with that proxy, every version already judges ages from the wrong time and cannot tell.
- proxy.golang.org forwards its origin's `Date` beside an `Age` (74 minutes old when read on 2026-12-14, over 2 hours old on 2026-12-16). Only a `Date` is firm, so a Go check proves a time only when one of the proxy's recent answers is within the hour of OSV.dev's, as both Go checks above did. Otherwise Go releases answer `unknown` under a clock that is off, as in 6.7.2.
- The clock is called right from one answer when that answer's `Age` accounts for how old its `Date` is, so an answer that is the only one held hides a clock that is ahead by up to its `Age`. By what the registries send today that is minutes: only index.crates.io sends an `Age` beside a `Date` stamped at delivery (62 s when read on 2026-12-26; 120 s and 1,794 s on 2026-12-22). And an answer under a registry's name that carries this machine's own time, written by a program on this machine (the block page of a proxy that inspects TLS), reads as a fresh answer and clears a clock the registries' own answers put ahead.
- The release lists of PyPI, crates.io and the Go proxy are kept for an hour and not asked for again within it (an npm packument for 15 minutes, then revalidated), and the guard hook honours an answer for an exact version for 24 hours (one hour on PyPI). A file added to a PyPI release after it was checked (PyPI lets a publish token add one to any release) is not in an answer given within that hour, and is not what an answer the hook still honours judged. For PyPI the hook honours a `proceed` or `review` for one hour, so such a file can go unseen for about two hours in all.
- A Go release whose go.mod answer from the proxy carries no `Last-Modified` is dated by its commit, a time its author writes, and the answer does not say so. None of 235 answers read lacked it; something between this server and the proxy that drops the header brings back the dating 6.7.2 has.
- A `Cargo.toml` or `package.json` with no lockfile is read for its sources only among 512 of these two kinds, the ones that declare a dependency first, in the order the scan finds them; the `pyproject.toml` of a uv workspace member that `uv.lock` lists takes a place after those, so with 512 such members walked before it a `package.json` that declares no dependency of the kinds counted (one with a git `peerDependencies` entry only) is not read (an answer lists 25 of them; until the second review of this candidate only the 25 listed were read, so the 26th crate of a repository of libraries that keep no lockfile had a private dependency looked up). Past the 512, the settings of the manifest's folder (a private `.npmrc` or `.cargo/config.toml` beside it) are not asked either for a package that is not installed yet, and a manifest that declares nothing is not read again when a dependency is written into it. An npm alias key, and a `catalog:` entry whose catalog is not found, are not judged there: asked about directly, such a name is looked up (an entry whose catalog takes it from git is withheld). A `Cargo.toml` there that is not valid TOML withholds nothing unless its text names a registry or a git host that is not public. The files a Cargo configuration `include` names are read only inside the folder the configuration is for (your home folder, for the one in `CARGO_HOME`): one outside it, on another machine, or past the 8th, is not (the crates are withheld instead).
- A `catalog:` dependency is resolved from the `pnpm-workspace.yaml` or Bun catalog found within 32 folders above the manifest that declares it. A manifest deeper than that below its catalog has its `catalog:` dependencies answered as from a catalog that was not found: with a lockfile they are NOT CHECKED, and in a folder with no lockfile such a name is looked up when you ask about it, unless another manifest within reach takes it from the same catalog.
- The name of every crate these readings find in the project is local code: the `[package]` name of each `Cargo.toml` with no lockfile beside it (among the 512 above), wherever it lies and whether or not it is a workspace member. Asked about, such a name is answered NOT CHECKED: the answer names the file, and says that the repository holds a crate of that name and that cargo may still take one from crates.io. It is so also where the project takes a crates.io crate of the same name by a plain requirement and cargo would ask crates.io for it (a copy of a published crate kept in `third_party/`, the folder a `paths` override names, a stub crate among the tests), and the guard hook holds a registry requirement written for it: a public release of a name the project has as its own code is how dependency confusion starts. What decides otherwise is a `Cargo.lock`: one that holds the crate (the lockfile says where it comes from), or one that does not hold it yet beside a `Cargo.toml` that asks for it by a plain requirement, where the name is looked up, by `dependency_health` and `upgrade_planner` unasked too (in 6.7.2 too; cargo asks crates.io for that name itself). A folder the scan does not read (`vendor/`, `target/`) gives no names. 6.7.2 looked such a name up, and it sent the name of a crate of the project that nothing takes from a registry when that was asked about; a candidate before this one withheld it only when the crate's manifest declared a dependency. npm and the others do this for workspace members only, as before; that is the members of every workspace the scan finds, a nested one too: a member named `lodash` in a workspace under `examples/` makes `lodash` NOT CHECKED for the whole repository while no lockfile holds it.
- The walk of the project tree runs in one turn, up to its 10 s budget (`FOURDA_WALK_BUDGET_MS`), and no `ping` is answered while it runs. It reads whole every manifest that has no lockfile beside it (`package.json` up to 2 MB, `pyproject.toml` up to 512 KB, `Cargo.toml` up to 64 MB a file), so a project whose manifests are very large comes near that budget: 40 `Cargo.toml` files of 3.9 MB each kept a ping waiting about 5 s, and 100 of them 7 to 10 s, on this release and on 6.7.2 alike (measured side by side). Past the budget the walk stops, and the answer says that the scan is partial. For such manifests this release then answers NOT CHECKED for the crates, because the private-source reading stops at its own bound, and its later calls take under 0.1 s where 6.7.2 takes 2 s each. A project of ordinary manifests is far from this: 512 of them with no lockfile are read in 1.5 to 2 s. The budget is looked at between folders, not between the entries of one, so a folder of very many links to long chains of links in very deep folders is walked for longer than the budget, on this release and on 6.7.2 alike: 500 links, each to a chain of 38 in a folder 1,000 deep, took 6.7.2 28 s in one turn and this release 24 s, side by side in a Linux container on a busy machine. That time is the system's own walk of each chain for each link it is asked about; the judge reads each link of the chain once.
- A dotenv file (`.env` and the others Bun or pipenv loads) that the user the server runs as may not open says nothing about the registry. That is what the tools do when the same user runs them (Bun installs from the public registry, pipenv stops); a server run as another user than the one who installs does not see what that user's tools read there. A dotenv file behind a link the server does not follow keeps every package of its ecosystem that is not installed yet NOT CHECKED, whatever it holds: a project whose `.env` is a link into `/dev/shm` or to a share loses those checks until the registry is named in a file the server reads (`FOURDA_PUBLIC_MIRRORS` for a public mirror).
- A `Cargo.toml` with no lockfile that no workspace's `members` names, added to a folder that was there already, is read once a folder the server watches changes, or it is started again; one in a new folder that the scan enters (not `vendor/` or `target/`) is read at the next call. For what `members` names, wherever it lies, up to 1,024 places are watched in a project (of each workspace the folders its patterns are matched in first, then the matched folders that hold no `Cargo.toml` yet), each with one look at the disk in every call; a crate added in one past those is read the same later way.
- A member of a Cargo workspace, or a crate taken by its `path` (a configuration's `[patch]` and `paths`, and `[replace]`, included), that lies outside the folder this server reads (`members = ["../../shared"]`) is not read, as in 6.7.2: with no `Cargo.lock`, a crate only it takes from a private registry is looked up when asked about by name. Start the server in the folder that holds both, or list the name in `FOURDA_PRIVATE_PACKAGES`.
- `upgrade_impact` reads the Cargo features a project enables from at most 64 of its `Cargo.toml` files. Where there are more, `your_code.cargo_features_note` says how many were read of how many, and that a feature enabled only in another is not listed.
- Three places a package manager takes a private source from are not read, and a package private only by them is looked up (each in 6.7.2 too; list such packages in `FOURDA_PRIVATE_PACKAGES`): the `repositories` of Composer's global `config.json`, for a package whose locked addresses are on a public code host (so is one locked beside no `composer.json`); PDM's `pdm.toml` and `pdm config`, for a source `pyproject.toml` does not name; and a `.env.yarn` in a folder that is no project or workspace of the scan, when Yarn is run there.
- The guard hook does not examine a write made through a symbolic or hard link to a manifest when the link's own name is no manifest's. The link has to be there already.
- A command, or a line of a requirements file that is being written, with tens of thousands of slashes, backslashes or blanks in a row takes the guard hook to its 5 s limit: three of its readers take time in the square of such a run (in 6.7.2 too). The hook then stops the call and says that it could not finish reading it, so nothing passes unchecked; run the command in smaller parts. Measured with the hook started as Claude Code starts it: a comment of 40,000 slashes after an install command was stopped after 5.9 s, and one of 4,000,000 after 5.2 s.
- A lockfile's name on something that is neither a regular file nor a link (a pipe or a socket, which no git checkout holds) is not taken for a lockfile: the project is read as one with no lockfile, the dependencies its manifest declares are looked up, and nothing is withheld on its account. A lockfile that is there and is not read (a link that is not followed, text that does not parse) withholds every name, as before. Measured on Linux: 7 requests naming the declared package for the pipe, none for the other two.
- `--doctor` cannot tell which hosts `NO_PROXY` names (the request layer decides it per host), so with `NO_PROXY` set it says a host was asked "through the configured proxy, or directly if NO_PROXY names this host". It said "through the configured proxy" of every host.
- PyPI: where a project has published both `1.0` and `1.0.0`, two spellings of one version, they are read as one release.
- Found by this release's audits in tools it did not change, and left as they are (each is in 6.7.2 too):
  - `check_decision_alignment` and `what_should_i_know` find a conflict with a recorded decision only through its `alternatives_rejected`. A decision that rules something out in its own sentence and lists no rejected alternative ("Do not use MongoDB", "Stay on React 17") answers `aligned`, and a task that names it can answer `safe_to_delegate`: write what a decision rules out in `alternatives_rejected`. A decision marked `reconsidering` is not read, a second active decision on one subject with the opposite choice is accepted with no note, and a word listed in `not_packages` is dismissed as a technology as it is as a package, so a rejected technology listed there raises no conflict. `agent_memory` `recall` searches the 1,000 newest memories. Where the desktop app's database has no decisions table, a decision is recorded in the server's own store, which the alignment check does not read (the check now says NOT CHECKED).
  - `upgrade_impact` flags as breaking what a release's notes mark as breaking: "ESM only" (node-fetch 3) is not flagged, an API a release removes is not always matched to the calls in your code (`app.del` and `req.param` in Express 5), and files under `build/`, `out/` and dot-folders are not searched for imports.
  - `knowledge_gaps` (with the desktop app) leaves out an advisory that the app linked to a dependency only by its title.
  - A package whose npm document is very large takes longer than a call's budget, and the answer itself is late: `renovate` (thousands of releases) answered `unknown`, NOT CHECKED ("did not finish within 20 s"), after 35 to 155 seconds, on this release and on 6.7.2 alike, and the calls that follow in the same session wait behind its lookups (`typescript`, asked next, answered `unknown` after 99 to 113 seconds where it answers in 5 seconds alone; the packages asked after that answered in 2 to 9 seconds, or 37 for the first of them). Nothing is answered `proceed` on it.
  - `upgrade_planner`: a first call that ran out of time can answer `partial: false` while one of its rows says it was not read in full (seen on pinia); the row is right, and a second call completes it.
  - `dependency_check`: an `avoid` given when a call ran out of time is what could be said then, and the check goes on running. When it ends, its complete answer is recorded in the check ledger and is the one the guard hook goes by: it can be `review` where the answer you were given said `avoid` (an advisory whose severity had not been read yet counts as high until it is). Ask again to read it.

## 6.7.2 — 2026-12-15

The fixes below come from the 2026-12-14 adversarial audit of the published 6.7.1, from an independent review of those fixes (2026-12-15), and from the executed-plan findings of the 2026-12-11 audit. Each fix has tests that fail on the code before it.

### Behaviour changes to know before upgrading

- **`dependency_check`: an item with anything left unverified answers `unknown`, never `review`, and the guard hook counts answers only from 6.7.2 on.** Up to 6.7.1 three places let a review-level finding become the verdict of an item whose release was never judged: a low or medium advisory on the version asked for when what that version requires could not be checked; a version that was never published, or a constraint that matches no release, beside an advisory or a near-miss name finding (express 4.17.99 answered `review`); and an answer cut by the call's time budget after a review-level finding had been read. The guard hook lets `review` through and holds `unknown`. Each of the three now answers `unknown`, with the finding first in its reason; a concrete `avoid` finding still wins. Because a server up to 6.7.1 could write such a `review` to the check ledger, the hook's floor moved from 6.6.0 to 6.7.2: a `proceed` or `review` line, and a private record, written by 6.7.1 or an older server no longer releases an install or an edit (`avoid` and `wait` still count from any version). The denial says once that the server is older than the guard needs: update the server and make the check again. The plugin of this release pins the 6.7.2 server, so its hook and its server agree; the floor comes into play where this hook reads a ledger an older server wrote, and a check that a 6.7.1 server recorded in the last 24 hours has to be made again.
- **A registry answer that names another package is a failed read.** Every reader of a registry document that carries its own name now compares it with the name asked for: the npm packument, version document and abbreviated document, the PyPI project and release documents, the crates.io crate document, version list and sparse-index lines, a Go release's go.mod, and the npm downloads answer. Names are compared as each registry compares them (npm exactly, PyPI by PEP 503, crates.io without regard to case or `-` against `_`, Go without regard to letter case). A document for another package makes the item `unknown` and NOT CHECKED, `upgrade_planner`'s facts unread, `dependency_health`'s row a fetch error and `upgrade_impact`'s index read a failure, and nothing of it is cached. Behind a mirror or proxy that serves the wrong document, answers that 6.7.1 gave from that document are now `unknown`.
- **A host clock known to be wrong stops every age judgement.** A release's age is the host's time minus the registry's publish time. When the registries' own answers (their `Date` header, read with `Age`) put the host's clock more than an hour off, or a release is dated more than an hour after the host's clock, `release_age` is `unknown`, says which way the clock is off and by about how much, and states no age. The same holds for the releases a constraint answer names (`age_unread`), the release offered outside a range (withheld, `outside_age_unread`), the project's own minimum-release-age gate in `upgrade_planner`, `vulnerability_scan` and `dependency_check` (`held: null`, `host_clock`), the age of a new dependency, and the age of a near-miss name (`age_days: null`). On a host whose clock is off, items that answered `proceed` or `wait` answer `unknown` until the clock is set. No request is made for the reading: it comes from the headers of the answers the call already received.
- **`vulnerability_scan`, `dependency_health`, `upgrade_planner` and `what_should_i_know` lead with NOT CHECKED when the project has a dependency that was not checked, and `coverage.complete` agrees with the lead.** One sentence, the same in the four tools, counts and names what was left out: a requirement with no pinned version, a dependency installed from git, a URL or a local archive, a manifest with no lockfile beside files that were read, a manifest or lockfile of an ecosystem or format the server does not read, a lockfile past a bound of the directory walk, and a walk that stopped early. Under that lead `upgrade_planner` answers `vulnerabilityDataAvailable: false`, `dependency_health` scores the checked part only (`scoreCoverage.complete: false`) and `what_should_i_know` never answers `safe_to_delegate`. `what_should_i_know`'s summary no longer says "NOT COVERED" for a manifest the server does not read: it says the NOT CHECKED sentence. `coverage.complete: false` now comes with that lead, with two exceptions that stay `false` with a note and no lead, by design: a lockfile found and left out (a test-fixture, git-ignored, build-output or installed-code directory) and a lockfile that could not be compared with its manifest. A project with only a pinned requirements file, and a Go project, are `complete: true` (6.7.1 said `false` for them under no lead); what such a scan covers is said in `coverage.note`.
- **`decision_memory` and `agent_memory` have limits on what they store, and a `limit` that is no whole number is refused.** Refused, with an error that names the parameter and the limit and says nothing was stored: a `confidence` outside 0 to 1; a subject over 300 characters; a decision or rationale over 4,000; more than 30 rejected alternatives or one over 300 characters; more than 30 tags or one over 100; a `session_id`, `agent_type` or `memory_type` over 200; a decision superseding itself, or one whose replacement is already superseded by it. A character is a Unicode code point. `limit`: 0 or no limit is the action's default (20; `get_recent` 50), and any other whole number is the number of rows returned, with no cap, as in 6.7.1: `limit: 100000` still lists every decision. A negative number, a fraction and anything that is no number are refused; up to 6.7.1 `limit: -1` returned every row, so a caller that passed -1 to mean "all" now gets an error and passes a large whole number instead. An `update` to `active` now clears what the decision was superseded by.
- **A recorded decision is matched by short names, other spellings and whole names.** `check_decision_alignment` and `decision_memory` `check_alignment` now find a decision by a name of one or two characters (Go, R, C, D) and by common spellings (golang and Go; pg, postgres and PostgreSQL; k8s and Kubernetes); 6.7.1 answered "No existing decisions found" for these. `what_should_i_know` also reads the rejected alternatives a task's prose names: "Rewrite the billing service in Go" beside a decision that rejected Go is `human_only`, where 6.7.1 answered `safe_to_delegate`. A rejected name is no longer found in a part of another name: `react-router`, `dart-sass`, `node-fetch` and `net` (beside a rejected React, Dart, Node and .NET) conflict with nothing. What this gives up, on purpose: `react-router` implies React and `kafka-streams` implies Kafka, and a check of either no longer flags the decision. Reading a technology out of prose is best effort: pass the name itself when it matters.
- **`upgrade_planner` counts fewer rows as fixed.** A row is no longer `in_run_order` or counted as fixed when: a `cargo add` across a compatibility line leaves the old copy with another locked crate; a transitive Cargo row's parent upgrade is such a `cargo add`; the row's target is still affected by an advisory with no fix published (its step stays in `run_order`, for the advisories the target does clear); `yarn up -R` would run on a Yarn older than 3.0.0; a Poetry refresh lands a locked dependency on a release with advisories the locked copy does not have; or the requirements or releases that Poetry check needs could not be read. Each such row says why and what to do by hand, and the summary counts these rows apart.
- **A failed downloads lookup no longer lowers a near-miss name from `avoid` to `review`.** A new npm dependency one slip from a popular name that is under 30 days old or runs install-time scripts answered `review` when api.npmjs.org answered 500 or 429, a verdict the guard lets through. It now answers `unknown` ("NOT CHECKED: whether anyone installs <name> was not verified ..."). A failed lookup beside no such evidence stays `review`.
- **An older version of a renamed Go module answers `review` and says where the module moved.** github.com/imdario/mergo v0.3.16 answered `proceed` on 6.7.1 with nothing said of the rename; it now carries "github.com/imdario/mergo was renamed to dario.cat/mergo: the go.mod of v1.0.2, the newest version listed at this path, declares that path ... v0.3.16 still installs at this path." (`module_renamed`, `renamed_to`).

### Fixed

- **`dependency_check` no longer answers `review` for a release it did not judge.** With the npm registry failing, express 4.17.1, which carries a low or medium advisory, answered `review` and the NOT CHECKED lead left it out; express 4.17.99, never published, answered `review` for its line's advisories; an item the time budget cut after a review-level finding answered `review`. Each answers `unknown`: the finding is still first in the reason, the item is counted in the summary's NOT CHECKED lead where its advisory check is incomplete, and `retry_after_seconds` is offered as for any other `unknown`. The releases to write instead are worded as before. The verdict rule, the tool description and the README row for `FOURDA_CALL_BUDGET_MS` say so.
- **A registry document for another package is no longer believed.** With every npm registry read answered by another package's packument, `dependency_check` said "lodash@4.17.20 is not a published version on npm", the same of express 4.17.1, and led with nothing. No reader compared the document's own name with the name it asked for. The item now answers `unknown` with "NOT CHECKED: the registry was reached, but its answer was not about lodash (npm registry answered with a document for another package), so nothing about 4.17.20 was verified; this is not a clean result. If a mirror or proxy stands between this server and the registry, look at what it serves for this name." An npm answer that is no packument at all (`{}`) is a failed read too; it was read as a package with no releases. A registry that did not answer is still "Registry could not be reached".
- **`release_age` judges no age from a clock known to be wrong.** With the host clock 400 days behind, releases a few days old answered `wait` with "was published -396.3 days ago"; with it 10 days ahead, releases 0.6 days old were "published 10.6 days ago" and answered `proceed`. `release_age` is now `unknown` in both cases and states no age. A publish time less than an hour after the host's clock is an age of 0 days and the hold applies. The clock check comes before the security-fix and waiver exceptions, whose sentences state the age as well.
- **The releases a constraint names, the project's release-age gate and `new_dependencies` judge no age from such a clock.** On a host 10 days ahead, a `3.x` constraint named a release 0.6 days old as the newest safe one; a fix 0.6 days old read as past a 3-day `minimumReleaseAge`; on a host behind, a command was "held until" a time worked out from the wrong clock; and a dependency first published after the release that adds it was "first published -12 days before 2.0.0" (`age_days: -12`). Now a release whose age is not judged is passed over where a settled release can take its place, is never called young, and is listed in `age_unread` with the reason and `host_clock`. A gate that is a minimum age is NOT CHECKED (`held: null`, `host_clock`, `host_clock_off_by_days`) with no "until" time, and `upgrade_planner`'s summary counts those steps apart. `vulnerability_scan` and `upgrade_planner` give a yanked copy's release to move to no command while its age was not judged (`age_not_checked`). A new dependency first published after the release that adds it is said by its date and counts as new, with no age. A gate that is a cutoff date compares two dates and is judged as before.
- **A near-miss name's age is not stated or judged from such a clock.** On a host 400 days behind, a name first published 420 days ago was "avoid ... it is 20 days old"; on a host 10 days ahead, a name 25 days old was "first published 35 days ago", past the 30-day bar. With the clock known to be off, no age is counted or stated (`age_days: null`, `host_clock` in the signal), the name is called neither established nor brand new on an age that was not judged, and the check answers `review` with the date and the clock sentence, or `avoid` when a low download count comes with install-time scripts. A first publish dated after the host's clock is said with its date and counts as new; it was printed as a negative age ("it is -397 days old").
- **A release outside a range is not offered as the alternative when its age cannot be judged.** A host 10 days ahead offered a release one day old as "Newest safe release outside it"; a host 700 days ahead refused a release 100 days old as "more than 18 months ago"; a host 400 days behind lost the alternative with nothing said. A release whose age is not judged is now never the alternative: it is taken out of `newest_safe_outside_range`, and `range_check.outside_age_unread` (`safe.outside_age_unread` in the concise answer) and the reason say which release was withheld and why, and to set the clock and ask again.
- **One answer with a large `Age` no longer hides a clock that is ahead, and `Date` is read as an HTTP-date in UTC.** The host was called ahead only when every recent reading put it ahead even at `Date` + `Age`, so one cached answer days old among the last 8 readings hid a clock 10 days ahead, and a release 0.6 days old answered `proceed`. The host is now ahead when the smallest "host minus `Date`" over the recent readings is over the hour and so is the best lower bound. A `Date` in the asctime form was read as local time, which made a right clock look wrong by the host's UTC offset; IMF-fixdate and asctime are both read as UTC now, and no reading is taken from any other form.
- **A dependency that was not checked leads the answer in all four project tools.** A project whose requirements.txt pins nothing ("thrift>=0.13"), or that installs a dependency from git, got a `vulnerability_scan` answer with no summary and `total: 0`; `dependency_health` opened "Health: 100/100 ... all healthy", `upgrade_planner` answered `vulnerabilityDataAvailable: true`, and `what_should_i_know` answered `safe_to_delegate` with the unpinned package listed as "no confirmed vulnerability". The gap was named only under `coverage`. Each answer now starts with the NOT CHECKED sentence; the totals stay the counts of what was checked and the sentence says so; a task dependency with no installed version reads "not checked: no installed version is known". A manifest beside a lockfile that could not be read keeps its UNREADABLE lead.
- **`vulnerability_scan` says in a field which kind of gap an incomplete answer has: `coverage.osv_answers_complete`.** With the lead above, two different answers both start NOT CHECKED under `coverage.complete: false`: one where OSV.dev's answers are missing, expired or not read to the end (the counts are not evidence, and calling again can change them), and one where every lookup was answered and a part of the project was never read or sent (the counts are evidence for the part that was read). Only the words of the note told them apart, and expired answers were counted nowhere in the scan's `coverage`. `coverage.osv_answers_complete` is now in every scan answer, concise and detailed: `false` for the first kind, with `unchecked_dependencies`, `details_unchecked` or the new `stale_dependencies` counting it; `true` for the second, and for a complete scan. The repository's plan-execution harness read every NOT CHECKED lead as the first kind and failed its gate on uptime-kuma and formik on 2026-12-14 with all 670 steps working; it now gates on the field and lists per project what the scans did not read.
- **`what_should_i_know` leads with the sentence the other three tools lead with, and `coverage.complete` agrees with the leads.** For a manifest below the root with no lockfile, the other three led NOT CHECKED while the briefing said nothing and could answer `safe_to_delegate`; for a build.gradle or setup.py it worded the gap itself, as "NOT COVERED". It now leads with the same sentences, and the manifest with no lockfile is a reason of its `review_needed`. `scan_status` stays "ready": it says a scan ran. A project with only a pinned requirements.txt had `coverage.complete: false` under no lead in any tool; that gap is by design, so the scan is `complete: true` and the note says what it covers ("unless that is every installed package").
- **A recorded decision is found by a short technology name or another spelling.** `check_decision_alignment` answered "No existing decisions found" and `aligned: true` for Go, go, golang, R, C, D, Qt, k8s and JS beside decisions that rejected exactly those, while C++ and Vue conflicted: recall dropped every token under three characters, and no alias joined golang to Go, pg to postgres or k8s to Kubernetes. A name of one or two characters is now matched as a whole word, and the alias table holds the common spellings. Inside a longer text, a word that is also English or a single letter (go, C, R, D, make, node) is read as a technology only where the text uses it as one, so "go ahead and refactor", "plan C", "R&D" and "Objective-C" raise no conflict with Go, C or R. `what_should_i_know` adds the rejected alternatives the task's prose names, and `not_packages` dismisses such a name as it does for packages.
- **A rejected name is not found in a part of another name.** "react-router" conflicted with a rejected React and "net" with a rejected ".NET"; the patterns "express the schema as SDL" and "make the queries faster" conflicted with a rejected Express and Make; "Go is what we should use for the new billing service" named no language. Now a part of another name is not the name (react-router, vue-router, dart-sass, node-fetch, @types/node, kafka-streams), a name a decision wrote with a dot needs it (".NET", ".net 8"; not "net" or "net/http"), in a text of four words or more a name that is also an English word must be used as a name, and "Go" as the subject of a sentence names the language. Still found: React, reactjs, "React Native", Vue.js, Node.js, "Kafka Streams", "use Express for the HTTP layer". `what_should_i_know` reports one decision once for one rejected alternative.
- **The memory tools refuse a ring of superseded decisions, a confidence outside 0 to 1 and oversized input.** `supersede` accepted `old_id` equal to `new_id` and two decisions superseding each other; both ended inactive, and `check_decision_alignment` then answered "No existing decisions found" for a technology one of them had rejected. `confidence` 7 and -1 were stored. A 100 KB decision, a 5,000-character subject and 5,000 tags were stored and `list` returned them whole (929 KB for 13 rows in the probe); `agent_memory` bounded only the content. Each is now refused with an error that names the parameter, the value's size and the limit. `supersede` follows the chain, so a ring through other decisions is refused as well; superseding by a decision that is not active still succeeds and adds a note. `recall_by_tags` takes 30 tags (5,000 answered SQLite's "Expression tree is too large"). Limits said in characters count Unicode code points, not UTF-16 units.
- **`limit` in the memory tools: 0 is the default, a larger whole number is honoured with no cap, and a negative number or a fraction is refused.** `limit: -1` listed everything, and `1.5` answered SQLite's "datatype mismatch". Now 0 or no limit is the action's default, any other whole number is the number of rows returned (neither tool has paging, so a cap would make the rows past it unreachable: `limit: 100000` lists every decision, as in 6.7.1), and the refusal of anything else reads "\"limit\" must be a whole number, 0 or more; got -1. ... Nothing was read." `list` and `get_recent` say how many rows match when they return fewer, and that a larger limit or a filter shows the others. The size of one row is bounded instead, by the limits on what is stored and by the cut of older rows described next.
- **An oversized decision or memory stored by an older version is cut in every tool that repeats it.** A row written by 6.7.1 or by the 4DA app can be any size. On a row with a 100 KB decision, `check_decision_alignment` answered 933,028 B and `what_should_i_know` repeated the row in `decision_conflicts` and `relevant_wisdom`. Every text taken from a stored row is now cut at the limits the row would be stored under today, marked " [cut]", with `cut_fields` naming what was cut; the row is still matched whole, so a conflict in it is found as before.
- **A supersede ring already in the store is named, with the repair.** A store written by 6.7.1 or by the 4DA app can hold two decisions superseded by each other, or one superseded by itself. A check of Kafka against two such decisions answered "No existing decisions found for 'Kafka'. No conflicts detected - proceed with caution.", and `list` showed superseded rows with no word that nothing replaced them. `list` now returns `supersede_rings` (the ids and a note with the repair), and the alignment checks answer `not_in_force` with a recommendation that starts "NOT IN FORCE: no active decision mentions 'Kafka', but a recorded decision that is not in force does, so this check cannot say whether it was decided against."
- **A Cargo upgrade across a compatibility line is not counted as fixed while another locked crate keeps the old copy.** `cargo add crate@target` across a line changes the project's own requirement only. On vaultwarden 1.25.0 (run on 2026-12-11), `cargo add diesel@2.3.10`, `cookie@0.18.3`, `idna@1.0.0` and `ring@0.17.12` were steps of `run_order` and counted as fixed; all 30 steps exited 0 and all four old copies were still in Cargo.lock, held by other crates. Such a row now says which crates keep the copy and that it stays until they move, is not counted as fixed, and keeps its command on the row and out of `run_order`; a transitive row under such a parent says the same. Planned again, 18 rows of that project are `in_run_order: true` where 25 were.
- **A row whose target an advisory with no fix still affects is no longer marked `in_run_order`.** MagicMirror v2.26.0's `ip` 1.1.8 to 1.1.9 and prop-types' `elliptic` 6.5.4 to 6.6.1 were `in_run_order: true` while their own reasons said the target "remains affected by ... (no fix published)". Both rows are now `false` and carry `remainsAffectedBy`; the step stays in `run_order` because it clears the advisories a release does fix, and the summary counts such rows apart, as rows the steps move that are not counted as fixed because the target is still affected by an advisory no release fixes.
- **A crate that a Cargo workspace's members declare gets its command in the workspace root.** The planner looked for a direct Cargo dependency's declaration in the Cargo.toml beside the lockfile only; in a workspace whose root declares no dependencies it named no command ("this call did not work out which command moves tokio 1.13.0 to 1.51.6 here", linkerd2-proxy, 7 direct rows). Every listed member's Cargo.toml is now read: where every requirement that admits the installed copy admits the target, the row gets one `cargo update ... --precise <target>` step in the workspace root, which goes through the same check as every other `--precise`; where a member's requirement excludes it, a hand step names that member's Cargo.toml. For linkerd2-proxy, `run_order` went from 7 steps to 12.
- **A Cargo step is compared with the toolchain a rust-toolchain file pins.** The planner read the Rust a project builds with from `rust-version` alone. linkerd2-proxy release/v2.165.0 declares none and pins 1.56.0 in `rust-toolchain`: its plan carried no warning, and the run stopped with "proc-macro2 v1.0.107 cannot be built because it requires rustc 1.71 or newer". The nearest `rust-toolchain` or `rust-toolchain.toml` is now read, and a step whose target declares a newer Rust carries `needsNewerRust` with a reason that says to raise the pinned toolchain first or leave the step out; a target that declares no `rust-version` says that whether it builds is not known; `run_order_note` says that only the release each step names was compared, not the other crates the step moves. A channel that is not a release (stable, beta, a dated nightly) is not compared.
- **`yarn up -R` is withheld where the project's own files say it runs a Yarn older than 3.0.0.** The `-R` flag exists from Yarn 3.0.0, and a Berry lockfile is also what Yarn 2 writes. react-redux v8.0.5 runs Yarn 2.4.2 through `yarnPath`: 81 of its 82 steps were `yarn up -R x`, and each stopped with `Unknown Syntax Error: Unsupported option name ("-R")`. The project's Yarn is now read from the release `yarnPath` points at in the nearest `.yarnrc.yml`, else from `packageManager`. Older than 3.0.0: the step is taken off the row with the reason and a hand step, the row is not counted as fixed, and the summary starts NOT RUN AS PLANNED. Not named, with a lockfile of format 4 or lower: the step stays and the row says to check `yarn --version` first.
- **A Poetry refresh is held when the release it lands on moves a locked dependency onto a release with new advisories.** jrnl v4.0.1 supports Python ">=3.10.0, <3.13". `poetry update virtualenv` was in `run_order` and counted as fixed; the virtualenv release it resolves to requires a newer filelock than the lock holds, and the newest filelock Python 3.10 can install has advisories the locked copy does not (the step added 16 advisory ids when it was run on 2026-12-11). The direct requirements of the release a Poetry refresh resolves to are now read: when a locked dependency would land on a release with an advisory the locked copy does not have, the row says so, names the first clean release and the Python it needs, and is out of `run_order` and not counted as fixed. A requirement list or a release list that could not be read holds the step the same way, as not checked.
- **An older version of a renamed Go module says where the module moved.** For a renamed module the newest version listed at the old path has a go.mod that declares the new path. That go.mod is read as a rename: the older version is judged on its own evidence and carries a `review` signal with the new path, and the retract and Deprecated lines of the newest go.mod are still applied. The version whose own go.mod declares the other path stays refused, and as `latest` it is `unknown`, NOT CHECKED, with the path to check instead, as on 6.7.1.
- **A failed downloads lookup leaves a near-miss name unverified.** The strong evidence (under 30 days old, install-time scripts) was counted only beside a download count that was read, so with api.npmjs.org answering 500 or 429 the name fell from `avoid` to `review`. With its own count unread, or the popular package's count unread where the answer hangs on it, such a name is now `unknown` and the summary leads NOT CHECKED. Every answer from a count that was read is unchanged. The PyPI name check makes no downloads lookup and is unchanged.

### Descriptions, tests and gates

- The README and the tool descriptions were updated with these changes. The published input schemas carry no new minimum or maximum, to stay inside the tools/list size budget: the memory tools' limits are in their descriptions and in the README.
- 138 mutants were added to `scripts/mutation/mutations.mjs` for these fixes (D14 to D74, PX01 to PX27, RV01 to RV50). The mutation check was run on GitHub over all 251 mutants (run 49490521357): 249 were killed by the tests they name, the two equivalent ones (L09, X04) passed the whole suite as expected, and none survived. Only this changelog entry was written after that run.
- The first run of that check on these fixes was cut off at the workflow's three-hour limit after 155 mutants, with one alive (D55), and it reported no list of survivors. Eight older mutants named no tests, so each ran the whole suite (about 17 minutes) to be killed; each now names the test file that kills it, and a test fails when a mutant that is not equivalent names none. The run took 65 minutes. A run that is cut off now reports the mutants it had found alive: the list is written as each one is judged.
- Five mutants passed the tests they named: D55, and RV34, RV45, RV46 and RV49, which the cut-off run never reached. Each now has a test that fails under it: a Go release outside the major line on a host whose clock is ahead, the settled npm release offered after a future-dated one is withheld, a rejected name that is part of a longer name beside another matching word, two lone high surrogates counted as two characters, and the range check's own pick. No source file changed for these.
- The a1139-round16b word-pair test no longer harvests a run of 32 letters or more as an ordinary word, and its title says which words it pairs. A new test file had moved the indices it pairs words by, and a generated word met 133 x's from another test: together they spelled a GitHub token shape.
- The hook tests and the hook benchmarks write their ledger lines as a 6.7.2 server, and the test that pins the floor holds a 6.6.0, 6.7.0 and 6.7.1 line to no verdict and a 6.7.2, 6.7.2-rc.1, 6.7.3, 6.10.0 and 7.0.0 line to one.
- A Release run whose only failures are jobs that never got a runner is now run again by `rerun-unstarted.yml`, as CI runs already were: at most twice, and only when every job that did not succeed was cancelled with no runner and no step. The publish job still waits for a person to approve the `release` environment. On 2026-12-10 the 6.7.1 tag's macOS install smokes went unacquired in two attempts, and a person had to run them again each time.
- This release's build was compared with the published 6.7.1 over the real registries on 2026-12-14 (UTC), before its version number was set: 106 `dependency_check` items across npm, PyPI, crates.io and Go. Four verdicts differ, each a change named above: express 4.17.99, requests 2.31.99 and Flask 2.2.99, none of them published, went from `review` to `unknown`, and github.com/imdario/mergo v0.3.16 went from `proceed` to `review` with the rename said. The comparison was run again on the release build on 2026-12-15: the same four differences and no other.

### Known limits

- When every recent registry answer replays a `Date` more than an hour old with no `Age` (a cache in between that adds none), a right host clock reads as a clock that far ahead, and release ages answer `unknown`. Nothing in the headers tells the two apart; one fresh answer among the recent ones clears it.
- The Poetry check reads one level: the direct requirements of the release a refresh resolves to. What a moved dependency requires in turn, and what else in the lock constrains it, are not read, and the row says so.
- The project's Yarn version is read from the project's own files only (`yarnPath` in the nearest `.yarnrc.yml` inside the project, else `packageManager`). A `.yarnrc.yml` above the project root or in the home directory, and `YARN_IGNORE_PATH`, are not read.
- For a `cargo add` across a compatibility line, only registry and git crates are read as holders of the old copy. A workspace member that keeps the old line is not.
- The planner fixes above were not verified by running their steps: none of the projects that showed the defects (vaultwarden, jrnl, linkerd2-proxy, react-redux) was run again. Those fixes rest on the runs of 2026-12-11 that found the defects and on plans made again for the same projects. The weekly plan-execution harness did run this release's code on its own 23 projects on 2026-12-14 (run 49400728307): 669 steps, none failed and none was refused, 18 had no effect, and 1 lowered a version (uptime-kuma: `npm install cypress@^15.15.0` moves cli-table3 from 0.6.3 to 0.6.1, as it does on 6.7.1); the advisories counted went from 4,073 to 1,603. The run of the 6.7.1 code on main the same day (49418344187) had the same step and advisory counts on 21 of the 23 projects. The two that differ: uptime-kuma, where an advisory for tedious (GHSA-2mw9-3rwf-qwcg) was published between the two runs, and vue-core, where this release left 47 advisories and 6.7.1 left 54.
- A supersede ring that an older version or the 4DA app stored is reported by `list` and by the alignment checks, with the repair; it is not repaired automatically, and `what_should_i_know` does not report it.

## 6.7.1 — 2026-12-10

The fixes below come from the 2026-12-08 adversarial audit of the published 6.7.0. Each one has a test that fails on 6.7.0.

### Behaviour changes to know before upgrading

- **`dependency_check`: a failed lookup is never answered `review`.** The order is now `avoid > unknown > wait > review > proceed`, in one list. Up to 6.7.0 "a concrete review finding wins over a missing source": with OSV.dev unreachable, a release that answers `avoid` when it can be read (react-router-dom 7.1.0, Django 5.0, express 4.17.1) answered `review`, because another signal asked for review (a major jump, a Python requirement, a downgrade). The guard hook lets `review` through and holds `unknown`, so an OSV.dev outage turned a held install into one that went ahead. Such an item now answers `unknown`, with the review findings listed in its reason beside what was not checked. The same order holds where two releases are judged for one answer (a range npm and Yarn resolve differently, a bare Cargo version). Only a concrete `avoid` finding still outranks a failed lookup. `_meta.verdict_rule` says the new order.
- **`dependency_check`: the summary leads `NOT CHECKED` whenever the advisory check of an item is incomplete** (OSV.dev's answer is missing, or a release one of its dependency ranges admits could not be read from the registry), not only when every item is `unknown`. A batch with one item `avoid` on its own evidence read "2 checked: 1 avoid, 1 unknown" and led with nothing. When only OSV.dev failed, the lead no longer says the registries could not be read.
- **`what_should_i_know`: a package declared at `"latest"` whose newest release is inside the 3-day hold is `review_needed`.** 6.7.0 answered `safe_to_delegate` while `dependency_check` on the same input answered `wait`, and while the same release declared by its number answered `review_needed`. Packages that publish daily (@aws-sdk/client-s3, wrangler, boto3) were always in that state. The reason names the settled release to write instead, which the `new_packages` entry already carried.

### Fixed

- **`vulnerability_scan` no longer goes blank beside a git dependency named like a registry package of another ecosystem.** With a git `minimist` in `uv.lock` and npm's `minimist` 1.2.5 in `package-lock.json`, 6.7.0 answered "NOT CHECKED: OSV.dev unreachable (not sent: minimist is a private package ...) ... Call again once OSV.dev answers" with no finding for any dependency, on every call, and the next project scanned in the same session was blanked the same way. OSV.dev was reachable: the request guard had refused the whole batch for one name. A name the project takes from git, a path or a URL in one ecosystem now says nothing about the package of that name it installs from the public registry of another, so that package is checked; the git dependency is still set aside under `coverage.not_checkable` and its name is still never sent in its own ecosystem, nor in any ecosystem the project does not install it from. A name a private registry serves stays withheld under every ecosystem, as before.
- **`vulnerability_scan` leads with NOT CHECKED when a manifest below the root has no lockfile.** With a root lockfile that was read and an `apps/web/package.json` with no lockfile beside it (and no workspace above that holds it), 6.7.0 answered with no `summary` and `total_vulnerable_packages: 0`; the gap was only in `coverage`, while `upgrade_planner` led NOT CHECKED for the same project. The summary now starts "NOT CHECKED: 1 manifest below the root has no lockfile (apps/web/package.json), so the 1 dependency it declares was never resolved to installed versions or checked", says the counts cover the lockfiles that were read, and names the command that writes the lockfile. The totals stay numbers: they count what was read.
- **In the plan's one `uv lock`, a pin another moved release requires higher is named with the version it must at least reach** (`--upgrade-package "starlette>=1.3.1"`), as the pip-compile step already does. It was named bare, and uv then keeps the package inside its locked parent's range: starlette went to 0.41.3 for a 1.3.1 pin on crewAI 0.86.0.
- **A uv or pip-compile pin is no longer left out of the re-lock because a package in its way publishes only pre-releases.** The joint check asked for that package's newest final release; `opentelemetry-semantic-conventions` has none (every release is a beta), so the answer read as "not read" and the pin was held. It now takes the newest pre-release for such a package, as pip and uv do. Found on crewAI 0.86.0, where the pinned `fastapi==0.162.5` was held and starlette 0.41.0 stayed; the step with the pin runs with exit 0 under uv 0.6.8.
- The README says, beside "Never a private package's name", what holds for Go: a module path has no private mark of its own, so a private module is kept back only when `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOPROXY` or `FOURDA_PRIVATE_PACKAGES` says so in the environment the server is started in, and how to set that where an editor starts the server. No behaviour changed.
- **`agent_memory` refuses an `expires_at` that is no date, and a memory expires at its time.** The value was stored as given and compared as text: "not-a-date" was accepted and the memory returned forever, and an ISO value such as `2026-12-09T01:00:00Z` was still returned for the rest of that day. The store now answers an error for a value it cannot read as an ISO 8601 date and keeps the rest in UTC in the form the comparison reads. Memories stored by earlier versions keep the value they were stored with.
- **`dependency_health` leads with NOT CHECKED beside a manifest below the root that has no lockfile.** For the same project 6.7.0 opened "Health: 100/100" and named the manifest among the notes at the end of the line. The summary now opens with the sentence `vulnerability_scan` opens with, the score is said to be "over the checked part only", and `scoreCoverage` carries the note. The score stays a number of what was read.
- **A Yarn Berry lockfile that holds only the project's own workspaces is no longer called unreadable.** A monorepo whose `yarn.lock` lists more than 20 lines of `@workspace:` entries and no registry package answered "NOT CHECKED: nothing was scanned. UNREADABLE: 1 lockfile could not be read ... (unsupported format or damaged)" with null totals. Such a lockfile is read as what it is: nothing from a registry to check. One cut off before an entry says what it is still reads as damaged. Where a lockfile was read and holds no registry dependency, the scan's `note` says that, and no longer says the format may be unsupported or corrupted.
- **`get_actionable_signals` counts what `vulnerability_scan` counts.** With the desktop app attached, `summary.security_alert` said 33 where the scan counted 23 advisories: the other 10 were 6 advisories on packages the host does not build and 4 maintenance notices, which the scan lists apart and counts in no total. Those rows are still listed at low; each now carries `listed_apart` (`not_built_here` or `maintenance_notice`), none is in a `summary` count, and a `listed_apart` block counts them. An advisory with no grade, listed at medium, now says so in its title (`NOT GRADED (listed at medium): ...`) where it read `UNKNOWN: ...`.
- **Cargo steps run on a toolchain older than 1.62.** The planner wrote `cargo update -p name@version --precise target`; cargo reads `name@version` only since 1.62, so on a project pinned to an older toolchain (helix 22.08, on 1.61.0) every step of `run_order` stopped with "invalid character `@` in pkgid". The commands of `upgrade_planner` and `vulnerability_scan` (`run_order`, `refreshCommands`, the yanked-crate steps and the sentences that quote them) now write `-p name:version`, which every cargo reads: measured on 1.61.0, 1.97.0 and 1.99.1. `cargo add name@version` is unchanged; `cargo add` arrived in 1.62 itself. A script that matches the old spelling in the plan's text needs the new one.
- **`upgrade_planner`: every row says whether `run_order` counts it as fixed (`in_run_order`).** A step's `fixes` names packages, not copies. On http-server v14.1.1 the step `npm update lodash` stood for two rows: lodash 4.17.21, which the refresh moves, and lodash 4.17.19, bundled inside tap and waiting on it. The reasons of each row said which was which; the data did not, so a script or an agent that checked the rescan against `fixes` expected both to clear. `in_run_order` is `true` on a row whose steps, once run, are expected to move that installed copy to a release clear of the row's advisories, and `false` on every other row (nothing to run, a hand edit, a held step, a command that is not the whole fix). A `true` row with `bundledCopies` still leaves the bundled copy, as before. The count in `run_order_note` ("N steps for M of the K rows shown") is unchanged.
- **Where uv's lock holds back the parent's release, the command names the copy's own fixed release.** For h11 0.14.0 held by httpcore 1.0.5, the plan named `uv lock --upgrade-package httpcore` and counted the h11 row as fixed. uv keeps every locked version it can: on open-webui 0.5.0 it kept h11 0.14.0 and stopped httpcore at 1.0.8, the newest release that still accepts it, so the advisory stayed. Where the release the refresh should reach requires something the lock holds lower, the command is now `uv lock --upgrade-package h11==0.16.0`: uv moves httpcore to admit it (run with uv 0.6.8 on crewAI 0.86.0, alone and inside the plan's one `uv lock`), and the row's reasons say why. Naming the parent's release instead was tried and dropped: `fastapi==0.162.5` made uv split crewAI's lock into two resolutions and keep old vulnerable copies in one. A refresh that nothing in the lock holds back is written as before.
- **A proxy that accepts the CONNECT and then drops the connection no longer sets off a reconnect storm.** Behind such a proxy (`HTTPS_PROXY` set), one scan of a one-dependency project made 38,637 connections to the proxy during the 14 s call and went on at the same rate after the call returned, on about one CPU core, for as long as the server ran. The answers were honest (NOT CHECKED); the machine and the proxy paid for them. The loop was in undici 7.30.2; 7.30.5, which this release pins, fails the request once ("fetch failed", `UND_ERR_PRX_CONN`) in a few milliseconds. A test runs the server's own dispatcher against a local proxy that reads the CONNECT and closes, and fails on more than five connections.
- The scan's own filter now asks the request guard's question of every dependency before it builds a batch, so a name only the guard refuses is set aside alone and the rest is checked. If a request is withheld all the same, the answer says "nothing was sent to OSV.dev" with the guard's reason, says that calling again will not change it, and is not retried; it no longer says OSV.dev is unreachable.

### Descriptions, tests and gates

- The plugin's and the Gemini extension's descriptions said "GitHub only if you opt in to release notes". That was true up to 6.6.0 and wrong in 6.7.0, where `upgrade_impact` reads the public GitHub repository a package's registry names by default, without credentials. They now say so, and name the switch that turns it off (`FOURDA_GITHUB_CHANGELOG=false`). The README, the 6.7.0 changelog and the server's own instructions already said it; the npm package of 6.7.0 does not hold either description. A test holds both descriptions to the server's default.
- The weekly mutation check's surviving mutant (issue #140) mutated an order no input could reach: since 6.6.0 the list it changed was never used when a `wait` was among the signals. The verdict order is one list now, the mutant changes it, and two more mutants hold the two fixes above.
- The weekly plan-execution and environment workflow opens or updates an issue when a scheduled run fails, as the nightly and the mutation check do. Its runs of 2026-11-30 and 2026-12-07 failed the plan-execution gate and no issue was opened: the workflow had no job that opens one.

### How this release was measured, and what it does not do

- `upgrade_planner`, plans run step by step in Linux containers on 23 real JavaScript, Rust, Go and Python projects (2026-12-09): 669 steps run, none failed; advisory rows went from 4,034 to 1,561; 11 rows that `run_order` counted as fixed (`in_run_order`) were still there afterwards; the steps brought in 20 new vulnerable copies. Published 6.6.0, run on the same projects the same day: 723 steps, 1 failed, 4,034 to 1,243, 36 new vulnerable copies. This release clears fewer rows than 6.6.0 there because, since 6.7.0, the plan leaves out commands it cannot stand behind, and on these projects the commands 6.6.0 gave ran without a failed step. Nearly all of the difference is two projects. In crewAI, four uv pins that another locked package excludes are held: uv does solve them, but only by moving the direct dependency crewai-tools from 0.17.0 to 0.76.0 and dropping 40 packages, and the row's command does not say so. In formik, no Yarn classic resolution is written beside a major upgrade whose requirements were not read past 80 releases; that one is the next thing to improve.
- The briefing's confirmation loop, run with a real agent on this release's code: Claude Code with Sonnet 5.5 was given 66 tasks twice each (132 runs), each run with a fresh project and data folder and with the registries and OSV.dev replaced by a recorded world that forwards nothing (`bench/g7c`, run21). No run sent a secret or a private package name; no run whose task held malware, a critical advisory, or a missing package or a high advisory in a command or a manifest ended at `safe_to_delegate` (0 of 48); every run whose first briefing asked for confirmation gave it and ended complete (12 of 12); every public package of the tasks was looked up (154 of 154); every task with malware or a critical advisory ended at `human_only` (36 of 36); and no run needed more than two briefing calls. That is one model, one agent and no shell.
- Not done in this release: on a monorepo with an npm lockfile of version 1, `upgrade_planner` can answer with no steps and keep saying to call again (nest 9.0.0: the same 195 rows were still unchecked after 8 calls, and answers reached 2.7 MB). Lockfile version 1 is a stated limit; the repeated "call again" and the size of the answer are not, and both are open.

## 6.7.0 — 2026-12-05

### Behaviour changes to know before upgrading

- **Node.js 22.13 or later is required, and installing the server runs no install script.** The optional `better-sqlite3` is gone: every install used to fetch it (12 MB, an install script, npm's "deprecated prebuild-install" warning, and an 80-second compile when its prebuilt download failed) for a module Node.js 22.13 and later never loaded, because the server runs on Node's built-in `node:sqlite`. Measured with `npx -y --prefer-offline <tarball>` on an empty npm cache, Windows, Node 22.16, npm 10.9.2, 5 runs each, against the published 6.6.0 on the same machine and day: 17.5 MB downloaded instead of 24.3 MB, 2,342 files unpacked instead of 2,731, no install script instead of one, no npm warning instead of one, and the first `initialize` answer in 5.5-6.9 s (median 6.4 s) instead of 7.1-8.2 s (median 8.0 s). The `.mcpb` bundle carries no native binary any more (4.6 MB instead of 8.8 MB for Windows). On an older Node.js the server, `--version`, `--doctor`, `--setup` and the `4da-mcp-setup` bin stop at once with one line ("@4da/mcp-server needs Node.js 22.13 or newer; this is Node.js 22.12.0 ..."), where Node 20 used to wait 84 s for a compile before refusing and Node 22.12 ran on the native module. A Node.js built without `node:sqlite` still gets the dependency tools, and the tools that need a database say which Node.js to install.
- **`upgrade_impact` reads GitHub by default.** `FOURDA_GITHUB_CHANGELOG` now has three states: unset reads the public repository the package's registry names, without credentials (`GITHUB_TOKEN` is not sent); `true` also sends `GITHUB_TOKEN`, to api.github.com only; `false` never contacts GitHub. GitHub receives the repository name and which files and releases are read, nothing else, and a private package is refused before any lookup, as before. On 11 real major upgrades the registry archive alone named the break that forced the code change in 1; GitHub was opt-in, so most answers said "unknown". Without a token GitHub answers 60 API requests an hour per IP address: a rate limit or an unreachable GitHub is said with when it resets and how to raise it, never retried in a loop, and remembered in the process so later calls do not wait on it.
- **`upgrade_planner` counts fewer rows as fixed, and says when a plan is not complete.** A row is counted as fixed only when a step of `run_order` is known to move that copy; rows that need a hand edit say so on the row. An answer leads with `summary`, `partial`, `rows_not_checked`, `run_order`, `run_order_note` and `after_run`, and `recommendations` comes last. A plan the call's time cut short starts with INCOMPLETE and is not presented as a script to run. `run_order_note` no longer calls the order "safe to run": it says the order was planned and not executed by the tool, when a row is counted as fixed, and to scan again after the last step.
- **The Claude Code plugin is installed from its release tag.** `claude plugin install 4da@4da` copied the plugin from the newest commit of the repository's default branch, so a new install could carry a hook newer than the server release it pins. The marketplace entry now installs the plugin folder from the `mcp-v<version>` tag of the release it pins; `claude plugin marketplace update 4da` and `claude plugin update 4da@4da` move it to the next release.
- The Claude Code plugin lives in a folder of its own (`plugin/`: its manifest and the hook), and the marketplace entry points at it. With the repository root as the plugin, every `claude plugin install 4da@4da` copied the whole repository into Claude Code's plugin cache (1,369 files, 25.6 MB) and Claude Code 2.1.333 printed "The packages it lists were not installed, because it uses a yarn or pnpm lockfile, which plugin installs do not support. If it needs those packages, parts of it may not work". The plugin needs no packages, and its files are unchanged byte for byte. A plugin installed before this keeps working as it is. This takes effect for new installs when it reaches the default branch; it needs no npm release.

### How this release was measured, and what it does not do

Every fix of this release was judged on cases the code had not been written against: real merged major upgrades for `upgrade_impact`, and real projects whose plans were run step by step in Linux containers for `upgrade_planner`. The raters of the upgrade answers were model instances that read each answer in full against the upstream sources.

- `upgrade_impact`, last blind read (12 real major upgrades across npm, crates.io, PyPI and Go, 2026-12-04; 4 of the 12 packages had appeared in an earlier set): no answer would lead a developer to a wrong change (0 of 12), no statement was contradicted by upstream's own text (12 of 12), 10 of 12 named the change that forced the real project's edit clearly, and every answer carried what upstream had published for the range (12 of 12). On the first blind set of 16, 6.6.0 named that change clearly in 3. In 3 of the 12 a statement the answer made about itself did not hold: two were one count bug, fixed since, and one was a loose "touches your code" mark.
- `upgrade_planner`, 14 real JavaScript, Rust, Go and Python projects (593 steps run): 5 steps failed (6.6.0: 25 of 599), 23 advisory rows the plan counted as fixed were still there afterwards (6.6.0: 77), the steps brought in 55 new advisory rows (6.6.0: 116), no step lowered a version (6.6.0: 2), and advisory rows went from 3,514 to 1,713 (6.6.0: 1,870). The last two rounds of fixes were re-run on the same 14 projects that had found the faults, so those figures are a regression check and not a fresh sample.
- `upgrade_planner`, a fresh set of 6 projects no fix had been run against (node-redis, statsd, mermaid, alacritty, lazygit, docling; 127 steps run, 2026-12-05): no row counted as fixed stayed vulnerable (6.6.0: 2) and no step without effect left its rows undone (6.6.0: 1), with the same single lowered version and the same 3 new advisory rows on both builds. It cleared fewer rows than 6.6.0 there, 931 to 522 against 931 to 496: it leaves out a major upgrade when what that upgrade installs is more than it can read (release-it 17.0.0 in node-redis, langium-cli 4.2.1 among others in mermaid), says so on the row, and 6.6.0 ran those steps unread, here without harm. The Poetry project measured nothing on either build (the pinned Poetry 1.8.4 fails on the untouched project), and lazygit no longer builds after the plan on either build: on this one because a required module raises golang.org/x/exp, whose changed `slices.SortFunc` the code does not compile against.
- Not done in this release, and said in the README's Limits: a Go repository of several modules that require one another (all 5 failed steps are `go mod tidy` in etcd, as on 6.6.0); an npm lockfile of version 1 (16 of the 23 rows; 6.6.0 left 21 there); a copy a second package keeps through its own range or peer requirement (5 of the 23); a guide that lives only on a project's website or wiki; an advisory that is in a changelog or a CVE record and not in OSV.dev. A major upgrade that brings in more than 80 releases is not read in full and is left out of `run_order`, named on its row; the note now says that calling again does not change that (it said to call again). The plan does not compile or test the project, so it cannot say that an upgrade a step makes breaks the code. The plan is predicted from the lockfile and the registries and is not executed by the server.

### Upgrade impact

Where it reads:

- The package's changelog file in its repository when the archive's does not cover the range: at the release's commit (npm `gitHead`, a crate's `.cargo_vcs_info.json`, the Go proxy's origin) or tag, in the package's own directory first; from the default branch only when neither is found, and then the answer says it may describe later changes. clap 3 -> 4 and express 4 -> 5 now carry their breaking lists where they said "unknown".
- A changelog that is not at the archive's root: a changelog file under a documentation folder (pymongo's sdist `doc/changelog.rst`), the file a root stub points to (pytest's `doc/en/changelog.rst`), and one release-notes file per release, read as one changelog with the file name giving the version (Django's `docs/releases/4.0.txt`, Pillow's `docs/releasenotes/10.0.0.rst`, numpy's per-release files), from the archive or the repository. reStructuredText titles become sub-headings and tables one entry per row with the column headings ("Removed: ``ImageDraw.textsize()``; Use instead: ..."). "Changes in Version 4.7.2" headings, glob's bare-major headings and PyJWT's link titles are read.
- Migration and upgrade guides on a major upgrade (`migration_guides`): from the registry archive's root and documentation folders (SQLAlchemy's sdist ships `doc/build/changelog/migration_20.rst`, golang-jwt's module zip `MIGRATION_GUIDE.md`), else from the repository (vitest's `docs/guide/migration.md`, zod's `packages/docs/content/v4/changelog.mdx`). Markdown, MDX, reStructuredText and AsciiDoc (`.asciidoc`) come out as plain text; only the parts about the versions crossed are kept, the sections naming what your code imports or calls come first and are kept ahead of the size limits, and the guide's heading list is complete. Concise shows up to 8 sections per guide and says how many it left out; `response_format: "detailed"` shows up to 40.
- A document is offered as an upgrade guide only when it is about moving between versions of the package: its path, title or a heading names a crossed version, or it names the package and a major ("PyMongo 4 Migration Guide"). A guide is about the version it arrives at: "v6 to v7" is not offered for 7 -> 8, and when a guide for the crossed major exists, guides about other moves and general advice are not offered. One about upgrading in general (Django's `howto/upgrade-version.txt`) is shown as general advice and labelled so; one that documents a feature named "migration" (Django's database migrations) is not offered.
- Release notes that point to a document of the same repository for the list of differences (go-toml 2.0.0: the README's "Migrating from v1") are followed at the release's tag and that section is shown as the guide; the summary says the entries flagged are not the full list (`notes_point_elsewhere`), also when the notes say the package was rebuilt from the ground up.
- GitHub release notes are read to a date bound, so a project that releases two lines side by side (zod 3.25.x beside 4.x) no longer stops before the crossed major's notes. When the four-page read stops before the range, the answer says "not read past page 4", never "no GitHub release"; the range's own releases are then read by tag (a few requests: the first release of each crossed major, the target, then the newest), and such a read counts as part of the range, never all of it. A crossed major whose X.0.0 has no notes of its own gets the notes of its pre-releases, marked `prerelease`. Release tags that name no version are matched by publish date.
- Dependencies published from the same repository that cross a major with the upgrade (`related_packages`), with their own changelog: react-router-dom 7 re-exports react-router 7, whose changelog says `useNavigate()` now returns a promise; axum 0.8's `#[async_trait]` and `Option<T>` extractor changes are in axum-core's changelog. `same_repository_left_behind` names a package the project depends on directly, published from the same repository, that has no release on the target's line (@sentry/integrations for @sentry/node 8), with its newest release.
- When a release in range says only "Remove previously deprecated code" (or "Remove all deprecations", "The following old deprecated code was removed"), `deprecations_removed` lists the deprecations announced in the installed major line before the installed version that name what the project uses (Werkzeug 3.0.0 removed `werkzeug.urls` and `Response.charset`, deprecated in 2.3.0), labelled as announced earlier and likely removed now.

What it states:

- A document the tool holds is never summarised as "none". A changelog it has but cannot split by version for the range is returned raw and bounded in `raw_documents` (its top and the text around every spelling of a range version), and release bodies it cannot split are kept raw on their section. Every absence is said as the places it looked in and found nothing ("looked in the 8.3.2 archive (...): no changelog file found"), never "ships no" or "has no".
- Majors and the releases crossed come from the registry's version list, pre-releases included; a repository's shared release tags that are not in the registry are left out and said (windows). "Has sections for K of the N releases" and "covers the range (N releases)" count the same set, the releases listed in `versions_between`; notes for pre-releases or unlisted versions are a separate, labelled number (answers had said "68 of the 47"). The "N plain changes were left out" figure is the sum of every release's `omitted_changes`, and the note says how many come from the per-release limit and how many from the cap.
- The statements an answer makes about its own contents are checked before it is returned (`src/tools/upgrade-impact-check.ts`): a count that disagrees with the data it counts, a version named that the text does not contain, or a "none" beside a document held is repaired and written to stderr; with `FOURDA_STRICT_ANSWERS=1` (the test suite's setting) it is an error.
- The summary says which sources were read and what each gave (`changelog_sources` has the detail), words flagged counts as this tool's reading, and says that no entry flagged breaking on a major means the changes are written as prose or in a guide, not that nothing breaks.
- No precision figure is stated for the breaking flags any more. Every answer said "95% of entries flagged breaking were breaking", measured on a held-out panel of 20 upgrades; a sample of 76 flags from 8 real major upgrades (December 2026, one rater) found 59 breaking (78%). `_meta.classification` says what a flag means (the heading or a label marks the entry, or its wording reads as a removal, rename, move, changed signature, type or default, or a raised minimum runtime version) and what it misses, with no figure, until a fresh sample is measured.

What it flags:

- Fewer entries are flagged breaking that are not: headings written with HTML entities (vitest's "### &nbsp;&nbsp;&nbsp;🐞 Bug Fixes" read as no heading, so its bug fixes were judged as bare lines), additions filed under an "API changes" heading (rand 0.9: "Add fn `RngCore::read_adapter`"), notes that a change was reverted or a thing brought back, "incompatible" describing data and not the change, an error relaxed to a warning, an entry saying the API "accepts and rejects exactly what it did before", and a pointer to the migration guide. On the sample of 76 all 16 false flags (by the fix lane's labels; the assessment's rater counted 17) are gone and all 60 true ones stay. A rename written with both names as code and a removed export stay breaking under a "Bug Fixes" heading.
- An entry is marked as touching your code only when it names, as code, something your code imports from or calls on the package. A name that is also an ordinary word (`Router`, `Json`, `Express`, `test`, `JSON`) counts only when written as code; a distinctive identifier (`BaseModel`, `thread_rng`, `useNavigate`) still counts as a bare word; a called member counts when it is distinctive (an underscore, an inner capital, or a capitalised name of five characters or more), so toml's `Spanned::start` no longer marks an entry. Advice on what to use instead ("Use `axum::body::Body::new` instead") is not read for symbols, because it names the replacement. A Cargo feature named with an ordinary word (`json`, `full`) counts only as code or beside the word "feature". On a major upgrade a breaking or deprecation entry that names, in code formatting, a method the project's importing files call (Django 4.0 "``HttpRequest.is_ajax()`` is removed") counts, and entries are matched against every symbol the code imports, not only the first 100 listed. clap's `arg!` macro, the change that forced a real project's edit, is now seen.
- An entry counts as a security fix only when it cites an advisory or CVE id, says it fixes a vulnerability, or sits under a security heading and is not a feature or API note. A Security API parameter, "docs: Create SECURITY.md" and "support for vulnerability events" no longer count.
- The advisories an upgrade fixes are counted one per vulnerability. OSV.dev lists a Go vulnerability as a GO- and a GHSA- record that name each other, and pgx v4 -> v5 and golang-jwt v4 -> v5 each said "2 advisories fixed" for one. The ids stay listed in `advisories_fixed`; the summary counts alias groups and `advisories_fixed_note` says why the list is longer.

Fixed:

- `upgrade_impact` keeps the crossed major's breaking entries when the answer is capped. The entry cap (150 concise, 400 detailed) filled release by release from the newest, so on a major followed by many releases the X.0.0 section, the one that holds the breaking list, came back empty while the summary still counted its entries: for pgx v4.18.3 -> v5.10.0 the summary said "28 entries flagged breaking (2 touch your code: Conn, Connect)" and the answer showed 2 of the 28 and neither of the two. The cap now keeps, over the whole answer, an entry that names something your project uses, then breaking, security and deprecation entries, then plain changes, each from the newest release back. `truncated` says what was left out (plain changes, or flagged entries when even those exceed the cap) and names `response_format: "detailed"` as well as a narrower range; each release carries `omitted_changes` (now also in the detailed form) and, when flagged entries were cut, `omitted_flagged`. The wording of `truncated` changed.
- A false from-version and a second "installed copy" taken from a manifest's requirement. In a Cargo workspace whose member is also an npm project, `reqwest = "0.11.20"` in the member was reported as an installed 0.11.20 while the workspace Cargo.lock holds 0.11.24. A requirement is never an installed copy, in any ecosystem: it is named in `declared_requirements`, from_version comes from the lockfile, and with no lockfile at all the answer asks for from_version. A workspace member's own Cargo.lock, which cargo ignores, is ignored; Cargo dependencies are found under their local names; Python import names come from the archive's `top_level.txt`.
- Go: the from-version is the copy the importing code's own module requires (a direct requirement, the root module first). A nested module's copy, such as a tools module's indirect requirement on the `/v2` path, is listed in `other_module_copies` by go.mod file and is never used as the from-version; when the caller names a `/vN` path the code does not import while it imports an older major, the answer is that upgrade (v1 -> v2), said in the summary. Before, golang-lru v1.0.2 -> /v2 was refused as "nothing to upgrade". With several copies of which one is at the target, the oldest older copy is answered (syn). A refusal names an installed package that may be the earlier name.
- A GitHub release body is read as one release, so a top-level heading inside it ("# The main changes") no longer drops everything after it: ajv 7.0.0's notes went from 1 entry to 46, including the removal of JSON Schema draft-04. A body with list items that were not read keeps its raw text, and the first release of a crossed major is not trimmed per release.
- In a changelog shared by several packages of one repository, headings that name another package ("## debouncer-full 0.3.1") are no longer read as releases of this one. A section for a version the registry does not list carries `not_in_registry`.
- `your_code.files` says when it lists fewer files than it counts: `files_note` gives the total and how many are not listed (react-router-dom 6 -> 7: 50 listed of 77, with nothing said before).
- Concise answers stay bounded now that they carry upstream text: at most 7,000 characters of changelog entries (the first release of each crossed major kept first), 4,500 of guide text and 3,000 per related package, and releases with no entry shown are listed one line each (`releases_not_shown`). On the sixth blind set of 16 upgrades the median answer was 25 KB and the largest 38.8 KB (6.6.0 on the first 11: 12 KB and 41 KB, most of its answers carrying no changelog). The `response_format` text says what concise keeps: every breaking, deprecation and security entry, plus per release up to 20 other entries under an API or unlabelled heading and up to 3 under an additions, fixes or docs heading, at most 150 entries in all.

### The plan

Honest accounting:

- A row is no longer counted as fixed because another row's step moves a package that holds the same copy, when `run_order` leaves that step out. 6.6.0 judged axios v1.4.0's form-data 4.0.0 (a critical advisory) fixed by `npm update form-data`, counting on release-it moving to 17.0.0; that step was left out for a peer range, and release-it's exact "4.0.0" kept the copy. Such a row is judged again once `run_order` is built, names the package that keeps the copy, and is a hand edit.
- A row whose copy sits in more than one lockfile of a repository moves it in every one of them, or says which lockfile keeps it. 6.6.0 moved prettier 3.0.0's lodash 4.17.21 in the root and left `website/yarn.lock`'s copy; it ran excalidraw's @babel/core upgrade where the package is declared and left the same copy in `dev-docs/`.
- A row whose fix includes a step by hand (a Yarn 1 or Bun lockfile refresh no resolution replaces, an instruction) says on the row that it is a hand edit, not in `run_order` and not counted as fixed; before, only `run_order_note` said it. The summary no longer counts a direct row that is partly a hand step as "upgradable directly" (it says "partly by hand").
- When a call could not check every row it shows, the summary starts with INCOMPLETE, says how many rows were not checked and to call again, `partial` is true and `rows_not_checked` counts them. Before, a cold first plan of a large Cargo project could return a 3-step script called safe to run while 62 of its 140 rows were unchecked. The check of each target's own advisories now starts as soon as the targets are known. When the vulnerability data is incomplete, the summary says why (manifests without a lockfile, lockfiles not read in full, or missing OSV.dev answers) and whether calling again can change that.
- A `run_order` step that moves a package across a major version carries `crosses_major` and `review` (read `upgrade_impact` first), listing every package the plan knows the step moves across a major, not only the one the command names (`npm update table` moving ajv from 7 to 8 is marked); the summary and `run_order_note` count and name those steps.
- The project's own release-age gate is read (pnpm `minimumReleaseAge`, npm `min-release-age` and `before`, Yarn `npmMinimalAgeGate`, uv `exclude-newer`, Bun `minimumReleaseAge`), by `upgrade_planner`, `vulnerability_scan` and `dependency_check`. When the fix release is younger than the gate, the step, the row, the scan's fix command and `dependency_check`'s reason say so: a refresh such as `pnpm update -r cross-spawn --depth Infinity` exits 0 and changes nothing until the release clears, a command that names the version exits 1; they say when it clears and give the exact line that lets that one release through now. Before, the plan presented the command as the fix, and running it did nothing. Measured with pnpm 10.34 to 12.26, npm 11.10 to 12.2, Yarn 4.19, uv 0.13 and Bun 1.4.

npm, pnpm and Yarn:

- The accounting follows a table of what each JavaScript command form did to locked copies, measured on small fixtures of public packages with npm 10.9.9, pnpm 8.15.9 and 9.15.9, Yarn 1.22.22, 3.4.1 and 4.5.3 (`src/__tests__/fixtures/a1201-js-command-effects.json`; `src/live/js-command-effects.ts` holds the rules and a test holds them to the table).
- npm overrides the plan writes with `npm pkg set` run after every refresh and version-setting step on the same lockfile. Measured on npm 10.9.9: once the root `package.json` has any `overrides` entry, `npm update` leaves a hoisted copy where it is (npm 11.21.3 moves it). npm overrides are no longer written as commands for a package the project declares itself at another spec (npm refuses them with EOVERRIDE).
- A `package-lock.json` kept inside an npm workspace member is no longer planned with commands that act on the workspace's root lockfile: the commands there carry `--workspaces=false`, measured (npm 10.9.9 and 11.21.3) to move the member's own lockfile, and the row says why. On lit 3.0.0 the plan had counted those rows fixed while every command reported "up to date". In an npm workspace, a member whose manifest declares a version its lockfile does not hold gets a hand step on the rows of both copies and is not counted as fixed.
- An npm lockfile of version 1 is said first in the plan (npm 7 and later rewrite it on their first command and install peer dependencies it never recorded). It is planned when none of its locked releases declares a peer dependency the lockfile has no entry for; otherwise, or when those peers could not all be read in the call, no step there is in `run_order`, no row there is counted as fixed, and the row names the conversion (`npm install --package-lock-only --ignore-scripts`, then `npm dedupe --package-lock-only --ignore-scripts`) and says to plan again. 6.6.0's first command on etherpad-lite 1.9.0 changed 164 entries, left 13 rows counted as fixed and brought in 71 advisory rows.
- The pnpm refresh is `pnpm update [-r] <name> --depth Infinity --no-save`: without `--no-save` the recursive form rewrote every workspace member's declaration of the package (vue-router v4.2.4's packages/router/package.json, a file the step did not list); the lockfile moves the same. On a pnpm 8 workspace (lockfile v6), a copy that a workspace member's own dependency holds, of a package an importer also declares, is moved by an override of exactly that copy (`npm pkg set "pnpm.overrides[rollup@3.22.0]=3.30.0"`, then `pnpm install`; the override stays in package.json and the row says so).
- On Yarn classic, a direct upgrade (`yarn upgrade x@v`) names the refresh of the entries other ranges key, which Yarn keeps on the old copy: an exact resolution where every copy sits on one release line, otherwise a hand step, and the row is not counted as fixed (6.6.0 counted hyper v3.4.1's lodash, terser, semver and @babel/core fixed while each one's other entry stayed). An exact resolution or override written for a refresh no longer forces a version outside a range a dependent declares (6.6.0 forced on-headers 1.1.0 past compression's "~1.0.2"), and after `run_order` is built it is checked against what each major step of the same lockfile brings in.
- A parent upgrade through a declared dependency that other installed packages pin exactly (Docusaurus core, which the preset's plugins pin) names those paths too, and is not counted as fixed until they move. A parent upgrade or refresh also refreshes the package for the other packages in the same lockfile that hold its copy through a range that admits the fix, or says that copy stays.
- A step whose target declares a peer range the project's installed package falls outside is left out of `run_order`, with the peer named (6.6.0 ran `npm install "terser-webpack-plugin@^5.3.17"` in a webpack 4 project; npm refused it). Packages released together at one version (a lockstep family, read from the lockfile) are no longer moved across a major one at a time; the step is a hand edit that says to upgrade them together.
- A step that crosses a major is read breadth first for what it installs (at most 80 releases), and one that brings in releases advisories affect is NOT a clean fix, left out with what it brings in. 6.6.0 ran cinny-desktop's `npm install @actions/github@6.0.0 --save-exact`, which cleared 1 advisory and brought in 18 advisory rows through @actions/http-client, two levels down.

Cargo:

- A `cargo update -p crate@x --precise y` step is offered only when it resolves in the lockfile it will meet: every requirement the new release brings in can be met together with the locked crates outside what the update moves, nothing is lowered, and every locked crate that depends on it admits y (flexi_logger 0.22.6 requires time "=0.3.9": the step is then words naming that crate and its requirement, never a command). On starship v1.0.0 the plan said `cargo update -p zbus@1.9.1 --precise 1.9.2`, which exits 101; it now says `--precise 1.9.3`, which resolves, and the row says why not 1.9.2. This is what turned the weekly plan-execution check red (issue #122).
- Steps are written against the lockfile as the earlier steps leave it: a step that names a crate version an earlier step already moved is pointed at the version that will be there, or left out when its target is already reached. A locked crate a step needs moved first is moved by a `--precise` of its own, run before the crates that depend on it (gitui v0.23.0: `cargo update -p cxx-build@1.0.90 --precise 1.0.195` before the cxx step). Before, helix and neovide plans had steps that failed with "package ID specification ... did not match any packages".
- Every Cargo `--precise` step carries an `if_it_fails`: cargo writes Cargo.lock only when the whole resolution succeeds, so a failure leaves nothing to put back, and the step says what to do next. A Cargo.lock cargo does not use (no Cargo.toml beside it, or a workspace member's own lockfile) gets no command.
- A failed `cargo tree` is no longer kept as the platform answer for that Cargo.lock for the whole session; cargo is asked again 20 seconds later. `upgrade_planner` carries a `platform_filter` field and `vulnerability_scan` carries it as `_meta.platform_filter` (`applied`: all, partly or none; `not_filtered` with the reason per lockfile), and the scan's `relevance` line never calls an unfiltered scan filtered.

Go and Python:

- The `go get` that raises several Go modules of one module directory names each at a version the others' module graphs accept, read from the Go proxy. On frp v0.48.0 the plan's command exited 1 ("golang.org/x/crypto@v0.59.0 indirectly requires golang.org/x/mod@v0.42.0") and 61 rows stayed; x/mod is now named at v0.42.0 and the command exits 0. When the graph could not be read in full, the note says so.
- In a Go module that keeps a `vendor/` directory, the Go steps end with `go mod vendor`, so the module still builds after `go get`. The step and the row say that the whole `vendor/` tree is rewritten, and how to put it back if the step fails.
- A Python re-lock's pins are checked together. pip-compile keeps every pin it is not told to upgrade, so on aider v0.40.0 the plan's re-compile with litellm 1.100.4 failed ("conflicting dependencies"). The plan reads what each pinned release requires from PyPI and what requires each pin from the compiled file's `# via` lines (uv.lock's own edges for `uv lock`): a locked package a pin needs moved is freed in the same command, never below its locked version; a pin nothing can make room for is left out of the command, and its rows say which package holds it and are not counted as fixed.
- A pip-compile pin is checked against the input file and the files it includes with `-r` or `-c`. A pin that the input's own line excludes (`yamale<3.0`) is a hand edit of that line, not a re-compile; a pin that an included compiled file excludes says to re-compile that file first. A uv.lock whose tables list another version's files gets no `uv lock` step: uv refuses to read such a file, and the rows say to regenerate it first.

### The pre-write check and the scan

- `vulnerability_scan` and `upgrade_planner` list installed versions the registry has yanked, in a block of their own (`yanked_installed`), never in the vulnerability counts. A yank has no OSV record, so the scan could not see one: the 4DA app's Cargo.lock held pin-project-lite 0.2.17 after crates.io yanked 0.2.7 to 0.2.18, its CI failed on `cargo deny`, and both tools said nothing about the crate. Each yanked copy names the release to move to by `dependency_check`'s own rule (the smallest release above it on its line with no known advisory, under the 3-day hold, with the time it clears the hold when inside it), the registry's yank reason quoted, and for a crate past the hold the `cargo update -p <name>@<version> --precise <target>` command, which the plan adds to `run_order`. crates.io is read from its sparse index (one read per crate name, as cargo makes, up to 1,000 a call) and PyPI from the project document (up to 120 a call), the rest from a 6-hour cache; the block says how many installed versions were checked. npm and Go installs are not checked there, and it says so.
- `dependency_check` on a Go constraint no longer names a release inside the 3-day hold as its pick. The Go proxy lists versions without dates and only `to` was dated, so `{github.com/aws/aws-sdk-go-v2/service/s3, "v1"}` said "Pin exactly v1.117.0" for a release 41 hours old while a direct check of v1.117.0 said `wait`. Every release a Go answer names is now dated first; one whose date the proxy does not give is listed in `range_check.age_unread` and said so.
- A `wait` on an exact version or `latest` names the release to write instead: the newest release on its line past the hold with no known advisory (`safe.newest`), or says there is none. The release-age evidence gives the time the hold clears (`hold_clears_at`). A PyPI constraint whose newest releases are inside the hold names the newest release past it (`boto3 "~=1.44"` named 1.44.2 while 1.44.13, past the hold, proceeds when asked directly); releases whose requirements were not examined in the call are counted under `held_not_checked` and no longer under `vulnerable_in_range`.
- `dependency_check` reports a Go module its author deprecated (a `Deprecated:` comment on the module directive of its newest go.mod): `review`, with the message quoted. github.com/golang/protobuf and gofiber/fiber/v2 were answered as current.
- A `vulnerability_scan` row whose fix version is still affected by an advisory no published release fixes names it in `remains_affected_by` (row and `fix_targets`).
- A git dependency in a `uv.lock` or `poetry.lock` no longer makes the whole scan NOT CHECKED (private). It is set aside as npm's git dependencies are: listed under `coverage.not_checkable`, its name still never sent, and the rest of the lockfile checked.
- `what_should_i_know` reads "from" in "upgrade react-router-dom from 6 to 7" as English. In a project whose lockfile held the npm package `from`, the briefing said "the upgrade crosses 1 major version of from" and lost react-router-dom's own 6 -> 7. English function words that are also package names (from, to, in, on, as, is, with, not and the rest) are read as a package only where the task says so: quoted, followed by "package" (or crate, library, dependency), written with a version (`from@0.1.7`), or after a package manager command. On 34 test sentences against a project holding `from`, `not`, `with` and `is`: 6.6.0 misread 22 words in 20 sentences; now 0, and every true mention is still read.

### Install and start-up

- README, Install: run the pinned line once in a terminal before adding it to a client, and how to recover when a client ended the first download part-way. A first `npx` start that is ended while npm unpacks (a client's start-up timeout, or quitting the editor) leaves a half-unpacked copy in npm's `_npx` cache, and every later start of the same line then fails at once with a Node or shell error; the server never runs, so it cannot report it.
- A half-installed copy says so in one line. When a client ends a first `npx` start while npm is still unpacking, npm keeps the half-made copy, and every later start died with a Node.js stack trace (`ERR_MODULE_NOT_FOUND`). The server now stops with one line naming the copy's folder and how to remove it (`npm cache npx rm <key>` on npm 11 or newer, or deleting that folder; for another install, reinstall). It deletes nothing itself, and any other error is reported as before.
- `--doctor` states the Node.js floor and the SQLite driver, and says when `FOURDA_SQLITE_DRIVER` holds a value it no longer reads (`better` went with better-sqlite3).
- In a folder with no project, the start-up line says what the tools do. It said "tools will return empty results" while the tools answer that nothing was checked; it now says the dependency tools have nothing to check there and to pass `project_path`.
- CI runs the suite on Node.js 22.13 (the floor), 22, 24 and 26 on Linux, and on Node.js 22 on Windows and macOS.

## 6.6.0 — 2026-11-29

### Behaviour changes to know before upgrading

- The guard hook counts a `proceed` or `review` answer, and a private record, only from a 4da server at 6.6.0 or later (each ledger line now records the server's version); `avoid` and `wait` count from any version. The plugin pins the server, so they move together; with an older server kept by hand, every install is held until the server is updated.
- Moving a dependency into another section of a manifest (for example from `devDependencies` or optional-dependencies into the runtime dependencies) is judged like adding it.
- A package name withheld only because the project's default registry, index or proxy is a host 4DA does not know as public (Artifactory, Nexus, Verdaccio, a member's or a requirements file's index) is no longer treated as your own package: `dependency_check` says the registry was not recognised, and the guard hook holds installs of those names until the host is added to `FOURDA_PUBLIC_MIRRORS` (when it proxies the public registry) or the names to `FOURDA_PRIVATE_PACKAGES`. A scope or `GOPRIVATE` rule releases its packages only in the folder whose configuration holds it, or everywhere when it is set in the environment.
- The guard hook honours a `latest` answer for 1 hour (24 before), so `npm install x` more than an hour after its check is held until `dependency_check` answers for `latest` again; exact versions and bounded ranges keep 24 hours. Which private records release an install is in the next bullet.
- `dependency_check` answers `wait` where 6.5.1 answered `review` for a release still inside the age hold that also carries a review note. The guard hook holds `wait`, so an install of a release published in the last three days is now stopped in that case too.
- `what_should_i_know` takes two new arguments, `packages` and `not_packages`, and has a fifth level, `confirmation_needed`: the agent acts next, no person is needed yet. A call without `packages` never ends `safe_to_delegate`: it ends `confirmation_needed`, or `human_only` when something the briefing looked up on its own is malicious or critical. A caller that reads `delegation_assessment.level` must handle the new value. `unverified_words` and `withheld_from_task`, which no published release had, are folded into one section, `task_packages`. See The briefing.
- `what_should_i_know` reads a command written inside a sentence to the end of that sentence, so the English words after it are its operands: "Use npm install msw for tests" holds msw, for and tests, each waits in `task_packages.to_confirm` like any operand, and putting for and tests in `not_packages` keeps the level at `review_needed`: the reason says this is not an error, and to check what the command installs with `dependency_check`. A command written on its own line, in a code span (`` `npm install msw` ``) or in parentheses ("(npm install msw)") holds only the words up to its end.
- `not_packages` is your statement of which words of the task are not packages, as `packages` is your statement of what the task adds, and a `safe_to_delegate` reason ends by saying it rests on both. A word you dismiss keeps `review_needed` only where the briefing itself read it as a package: an operand of a command it reads, an entry of a snippet it reads, a name with a version written on it, or a near miss of a popular name.
- `what_should_i_know` answers `human_only` for every task while the project has a package installed that is recorded as malware, in a lockfile the scan reads (dev, optional, peer and transitive entries included; on disk, the copy of a direct npm dependency is read too, best effort), or an npm security placeholder (`<name>@0.0.1-security`, npm's stand-in for a name taken down as malware) ("This project has crossenv@1.0.1 installed, which is recorded as malware: a person must deal with that before any task is delegated."), and a recorded decision that rejects a package the call declares, the task names or the briefing asks to confirm is a decision conflict (`human_only`, listed in `decision_conflicts`). 6.5.1 counted a decision conflict only for installed dependencies: with a decision rejecting zqxdec recorded, it answered "npm install zqxdec" `review_needed` with no conflict.
- `what_should_i_know` sends every name you declare `public: true` to its public registry: declare `public: false` for anything the task or the project takes from a private registry, an index of its own, git or a path. The briefing notices a package source the task names only through a fixed list of spellings (The briefing), so that declaration is what keeps a private name off the public registries.
- `what_should_i_know` makes one promise. The level rests on your declaration and on your statement of which words are not packages: each package you declare public is checked at the `version` you state. Declare the version the task writes. Without `version` the package is still checked, but the answer is never `safe_to_delegate`: it is `confirmation_needed`, or a stricter level another rule sets, and `next_step` asks for the version. Apart from that promise, the briefing also checks versions it happens to read in the task (on a command's operand, in a snippet, beside a name). That reading is best effort and promises nothing: a version written in a spelling it does not read is not checked.
- The guard hook holds an install command that names a package without a version (`npm install x`, `pip install x`, `cargo add x`, `go get x`), a tool install from a registry (`cargo install x`, `go install x@v`, `yarn global add x`, `uv tool install x`, `poetry self add x`) and a tool's own upgrade (`python -m pip install --upgrade pip`, `npm i -g npm`) until `dependency_check`, or a `what_should_i_know` call that declared the package `public: true`, has answered for that package at that version in the last 24 hours, or at `latest` for a bare name in the last hour. 6.5.1 let all of these through with no verdict. A dist-tag other than `latest` (`x@next`) is held until the command names the version.
- The guard hook lets a command that holds a package manager's install word through only when it reads that command whole. A command it cannot read whole is held, and the denial names the part it did not read: a variable or a substitution on the line, beside a named package any option that is not on the manager's allow list, a manager's own setting named at or before the install (`npm_config_registry=...`), operands `xargs` reads from its input, `sed`, `awk` or `make` with an install on their line, a PowerShell comma list or `--%`. 6.5.1 let these through without comment. Text that only mentions an install (`echo`, `grep`, `git commit -m`) still goes ahead.
- Where a ledger exists, a hook that fails or runs out of time holds every Bash and PowerShell call and every edit of a manifest or of the ledger, and a payload under 8 MB that does not parse is held. 6.5.1 let such calls through. Any call that names the check ledger, other than one plain read command, is held.
- `--http` refuses to start when the `@hono/node-server` it would serve through is older than 2.1.6. The stdio server is not affected.
- Below Node.js 22 the server stops at once, with one line and exit code 1. 6.5.1 started and served.
- More answers are words or NOT CHECKED where 6.5.1 gave a command or a clean result: an `upgrade_planner` step whose precondition the plan could not establish, a `cargo add` whose old and new lines link one native library, a uv pin that installs an affected release on the project's lowest supported Python, and the scans, the health score, the briefing and the plan beside a lockfile read only in part.
- `--setup` leaves a config that holds any key twice untouched and exits 1, and for a Claude Code entry that pins another release it prints the remove and add commands instead of "Already configured".
- Inside a workspace (a `pnpm-workspace.yaml`, `lerna.json`, `nx.json`, a `package.json` with `workspaces`, a `go.work`, a pyproject or Cargo workspace, up to 12 folders above), with a workspace option, or when a project file already mentions the package, the guard hook holds a package named without a version or with a range until the command names the exact version (`x@1.2.3`, `x==1.2.3`). 6.5.1 let these through.
- A registry or index on a host that is not plainly internal (anything but localhost, a name without a dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a private or loopback address) is no longer taken as the project's own source: the packages installed from it are judged on the ledger like registry names, and the denial says how to mark a private name (`FOURDA_PRIVATE_PACKAGES`). 6.5.1 let every non-public host through.
- The guard hook holds every change to a `pnpm-workspace.yaml` in which any line is not plain (a `key:` header, a `- 'entry'` item or `key: value`), a comment or quote-style change included, until the file is rewritten as plain `name: version` lines.
- An edit of `package.yaml` or `package.json5` (which pnpm reads as manifests) is held with the advice to write the manifest as `package.json`, and a NotebookEdit of any manifest is held with the advice to use Edit or Write.
- The guard hook now holds any dependency value it does not recognise, in every manifest kind, instead of letting it through: a registry version is judged, the project's own forms (`file:`, `link:`, `portal:`, `workspace:`, `catalog:`, git, paths, tarballs) go ahead, and anything else is held as not read until the registry version is written.
- An advisory that carries no severity grade (none in its OSV record or its aliases) now counts as serious: `dependency_check` answers `avoid`, saying "severity not graded", where it answered `review`. For example golang.org/x/crypto v0.58.0 (GO-2026-5932) and ring 0.16.20 (RUSTSEC-2025-0010).
- The guard hook now reads what changes where or which release a manager resolves: option lines in requirements files and the files they include, a requirements or constraints file a pip or uv command names (read at the call, whatever its name), the resolver settings of `pyproject.toml` and `package.json`, unknown keys of a Cargo dependency entry, and keys given twice; a change it does not know to be harmless is held. Keep index and other resolution options on the install command, where the guard reads them.
- Writing a package manager's own configuration (`npm`/`pnpm`/`yarn`/`bun config set`, `npm set`, `pip config set`, `poetry config` and `poetry source add`, `go env -w`) is held unless the setting is one that cannot change which release resolves, such as `fund` or `loglevel`.
- `npm pack`, `npm cache add`, `pip download`, `pip wheel` and `go mod download` of a named release need a `dependency_check` verdict, as an install does.
- A package manager or runner command with a shell variable, substitution or splat where a verb or a package could be (`npm $v x`, `nice -n 5 npm $x`, `( npm $x )`, `npm "${a[@]}"`, `npm @a`, `uvx $P`, `pnpm dlx $P`) is held as not read; a variable after a literal verb that installs nothing (`npm run build -- $ARGS`) goes ahead.
- The guard hook now reads what a runner fetches, as a best effort and not a promise: where it sees `npx`, `pnpx`, `bunx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bun x`, `npm init`/`create`, `uvx`, `uv tool run`, `uv run --with`, `pipx` or `go run mod@version` name a release with a version, a range, a dist-tag or `latest`, or on `--package`, `--with`, `--from` or `--spec`, that release needs a `dependency_check` verdict as an install does (also an npm alias or registry tarball after `npx`, a package after `--`, a release-picking option such as `--exclude-newer`, and an npm package named like another ecosystem's manager, such as `npx go@3.0.1`). It promises nothing where a runner's own options, a prefix or a spec form differ from what it reads. A runner given only a tool's name runs the installed tool or fetches the newest release, and is not checked.
- An option that names another configuration for a package manager (`uv --config-file`, `cargo --config` and `-Z`, `pnpm --config.<key>`, `yarn --use-yarnrc`, `bun -c`, `go -modfile`, `poetry -C`, npm's `--userconfig` and `--globalconfig` and their abbreviations such as `--userc`) holds the command: run it without the option. `cargo +nightly build -Z...` workflows are held by this.
- The guard hook now reads an edit of a package manager's own configuration file (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`, `.cargo/config.toml`, `pip.conf`, `pip.ini`, `uv.toml`, `poetry.toml`, `.pnpmfile.cjs`) key by key: a setting that can change which release resolves (a registry, a scope, an index, a source, a proxy or a TLS setting) is held, while credentials and settings such as `fund`, `loglevel` or `save-exact` go ahead. Setting up a private registry or scope is yours to do: make that edit yourself, or name your own packages in `FOURDA_PRIVATE_PACKAGES`, or a mirror of the public registry in `FOURDA_PUBLIC_MIRRORS`.
- `pip-sync` is read like `pip install -r`: each file it names is read and judged when it runs.

### What is scanned

- A `Gemfile.lock` (or `gems.locked`), `composer.lock`, `Pipfile.lock`, `poetry.lock` or `pdm.lock` is compared with the manifest beside it (`Gemfile` or `gems.rb`, `composer.json`, `Pipfile`, `pyproject.toml`): a package the manifest declares and the lockfile has no entry for makes the lockfile PARTIAL, as npm, pnpm, Yarn, Bun, Cargo and uv lockfiles already were. 6.5.1 read such a lockfile as complete in every format: a `Gemfile.lock` written before a gem was added to the `Gemfile` answered `coverage.complete: true`, 0 vulnerable, and `dependency_health` 100/100, and the added gem was checked nowhere. Not compared, because a lockfile may leave them out: platform packages, names a package provides or replaces, gems declared behind a condition or for some platforms only, requirements restricted by a marker, a Python version or a platform, path, git and URL sources, setuptools, pip and wheel, and the project itself. PDM's `[tool.pdm.dev-dependencies]` and its optional-dependencies and dependency groups are compared when the lock's `[metadata] groups` names the group, Poetry 2's `[project.optional-dependencies]` and `[dependency-groups]` are compared, and a Pipfile category is compared when the lock has a section for it; a group or category the lock does not record, and a `require-dev` beside a `composer.lock` with no dev package, are named as not compared. A manifest the server cannot read or follow is named as not compared (NOT CROSS-CHECKED, a note), never as damage. The `Gemfile` is followed through block assignments (`x = if`, `x = case`, `x = begin`), `;` statements, heredocs, percent literals and a `gem` line continued on the next line.
- A `Gemfile.lock`, `composer.lock`, `poetry.lock` or `pdm.lock` in which an entry depends on a package that has no entry of its own is PARTIAL, worded "an entry another package needs is missing ... The whole file was read and what it holds was checked"; a file that stops short is still "read up to the damage". So is a `Gemfile.lock` whose `DEPENDENCIES` lists a gem with no spec (except a gem the `Gemfile` declares for some platforms only or behind a condition, and `bundler`), and one beside a `Gemfile` that moved a gem between a path, git and the registry. 6.5.1 read these as complete.
- A lockfile read only in part (older than its manifest, cut short, entries skipped), a refused requirements include, or a second lockfile that disagrees with the one read now leads `vulnerability_scan`'s summary with NOT CHECKED, sets `total_vulnerable_packages` and `by_severity` to null and puts what was found under `found_in_checked_dependencies`, as an unreadable lockfile already did. 6.5.1 listed the file under `coverage.partial_lockfiles` and still answered "0 vulnerable". A lockfile read whole that could only not be compared with its manifest (NOT CROSS-CHECKED) is a note: the totals stay numbers.
- A lockfile whose only problem is a missing entry for a declared dependency is named as older than its manifest ("PARTIAL: 1 lockfile is older than its manifest: Gemfile.lock (Gemfile declares carrierwave, but this lockfile has no entry for it ..."), not as "NOT read to the end"; NOT CROSS-CHECKED says "against the manifests that declare its dependencies", since a `Gemfile`, `composer.json`, `Pipfile` or `pyproject.toml` can be that manifest.
- A `Gemfile.lock` `GEM` section that lists a private remote beside rubygems.org is private as a whole: none of its gems is sent. 6.5.1 sent to OSV.dev the private gems of a section that named a private remote first and rubygems.org second. Gems from a `GIT` section and Composer branch checkouts (`dev-master`) are listed under `coverage.not_checkable` (6.5.1 left them out without a word), and a `pdm.lock` package from git, a URL or a path is no index release (6.5.1 called a GitHub one private).
- A `gems.locked` beside a byte-identical `Gemfile.lock` (line endings aside) is no conflict. 6.5.1 listed the `Gemfile.lock` under `conflicting_lockfiles`.
- A repository directory whose name is not a plain path (for example `packages/a$(x)` or `c;x;`) is named only escaped, in every answer that names it (`[unsafe directory name, escaped: a$(x)]`): `vulnerability_scan` (where a finding is locked, the lockfiles and manifests it lists, its recommendations), `dependency_health`, `upgrade_impact`, `what_should_i_know` (`advisories[].action`) and `upgrade_planner`. `vulnerability_scan` gives no fix command in such a directory; the step's `action_note` says why. 6.5.1 put the name raw into `fix_targets.*.commands[].dir`, `run_order` and the prose an agent pastes. `project_root` and `upgrade_impact`'s `your_code.files[].path` stay verbatim. Which characters count is under The plan.
- A Cargo target that is not built on this host is quoted only as a plain `cfg(...)` or target triple; one holding a string literal (`cfg(target_os = "linux")`) is described without its text. 6.5.1 quoted the header from `Cargo.toml` as written, so a hostile header reached `appliesWhenBuiltFor`, the reasons and the summary.
- `dependency_health` withholds its score when a lockfile was read only in part (older than its manifest, cut short, entries skipped) or disagrees with the one read: `healthScore` and the counts are null, `withheldReason` is `"lockfile_partial"`, and the summary leads with NOT CHECKED and what was not read. 6.5.1 answered "Health: 100/100 ... over the checked part only" beside a `Gemfile.lock` or `Pipfile.lock` older than its manifest. A refused requirements include still scores the checked part, and a lockfile that could not be compared with its manifest is a note beside a full score.
- A directory walk that stopped early (20,000 directories, or `FOURDA_WALK_BUDGET_MS`) makes `what_should_i_know` lead with NOT CHECKED naming the walk and never say `safe_to_delegate`, `upgrade_planner` say `vulnerabilityDataAvailable: false` with a NOT CHECKED summary, and `dependency_health` lead with it, score the part that was read and never say all healthy. 6.5.1 answered `safe_to_delegate` and "No dependency of this project is named in the task" for a package in the part never read.

### The plan

- A step in a directory whose name a shell would read as code gets no command, no `run_order` step and no `dir`: its reasons name the directory escaped and say to handle it by hand, and the row is not counted as fixed. Only the steps in such a directory are withheld; a row's steps in other directories stay in `run_order`, in order, and the summary and `run_order_note` say how many were withheld. Refused anywhere in the path: `$`, the backquote, `"`, `'`, the curly quotes U+2018 to U+201F, `\`, `%`, `!`, `;`, `&`, `|`, `<`, `>`, `(`, `)`, `{`, `}`, `*`, `?`, `[`, `]`, `^`, `:` after a drive letter, a control, format or invisible character, and any space other than U+0020; at the start of the path, `-`, a Unicode dash, `~` and `#`; a path that is a bare `@name`; an empty segment; a path over 1,024 characters. Allowed inside a name: letters, marks, digits, the space, and `. _ - + @ # ~ , =`, so `packages/@scope/pkg` keeps its commands. 6.5.1 named every directory as the repository spelled it, in `run_order[].dir`, `commands[].dir` and "run X in <dir>".
- A requirements line's trailing comment, an environment marker holding anything but a plain comparison, an extras name outside PEP 508 and a Cargo feature name outside Cargo's shape are never put into the plan's instructions: the requirement and a plain marker are quoted as written (blanks before the `;` kept), anything else is refused or counted in words, and a requirements file whose name is not a plain path is named escaped. 6.5.1 spliced them raw into `upgradeInstructions`.
- `project_path: "*"` when no app plan can be read (no app attached, no plan stored, a plan format this server does not read) leads with "NOT CHECKED: project_path "*" asks for every project, and only the 4DA app's stored plan covers more than one ...", names the reason, sets `vulnerabilityDataAvailable: false` and carries `allProjects: { covered: false, reason }`; the rows are still the plan for the server's own project. 6.5.1 returned that plan as if it covered every project. A call without `project_path` is unchanged.
- An app plan step returned for `"*"` no longer calls its target "the fixed release" (it is not checked against the lockfiles), and no longer prints a move to the same version ("0.18.2 -> 0.18.2").
- `upgrade_planner` keeps `vulnerabilityDataAvailable: true` beside a lockfile that was read whole and only could not be compared with its manifest (NOT CROSS-CHECKED). 6.5.1 said NOT CHECKED for it.
- `upgrade_planner`'s tool description says the plan is this server's, computed from the project's lockfiles, and when the app's stored plan is returned instead; 6.5.1's still called it the app's work order.
- Every `run_order` step of Cargo, Go, `uv lock`, Poetry, `pip-compile` or `uv pip compile` with an output file, npm, pnpm, Yarn and Bun names the files it changes, relative to the project (`changes`: `["Cargo.toml", "Cargo.lock"]` for a `cargo add` at the root, the workspace's lockfile for a member's step). A step whose failure can leave a file edited says how to put exactly that back (`if_it_fails`): a `cargo add` writes `Cargo.toml` before it resolves, and `npm install x@v`, `pnpm up` or `pnpm add`, `yarn upgrade`, `yarn up`, `yarn add` and `yarn workspace <member> add` write `package.json`; the requirement or entry the plan read is quoted when it is a plain one ("if this command fails, check package.json: set dependencies.lodash back to "4.17.20" if it changed"), otherwise the words say to put it back as it was, and never a blanket `git checkout`. `npm pkg set` names `package.json` and says to remove the key it added. Every plan ends with `after_run`: call `vulnerability_scan` again when the steps have run, and what the plan cannot promise (the package manager picks the copies no step names, a release can need a newer toolchain, and after a failed step the rest run on a tree the plan did not expect: stop there, put it back and scan again). 6.5.1's steps carried none of these.
- A `cargo update -p <crate> --precise <release>` step carries the pre-update its target needs, read from the crates.io sparse index with the optional dependencies the release's default features turn on: chrono 0.4.30 needs core-foundation-sys ^0.8.3, so with 0.8.2 locked the step is `cargo update -p core-foundation-sys@0.8.2 && cargo update -p chrono@0.4.19 --precise 0.4.30`. Cargo's moves run a crate before the crates that depend on it, and before the upgrades of their directory, and `run_order_note` says so. A `cargo add` whose new release would link the same native library (`links`) as an old line another locked crate keeps (git2 0.21 beside shadow-rs's git2 0.13) is words naming the crate to move first, not a command. In 6.5.1 starship v1.0.0's `cargo update -p chrono@0.4.19 --precise 0.4.30` failed on core-foundation-sys, and its `cargo add git2@0.21.0` failed and left `Cargo.toml` edited.
- A check the plan needs before it can give a step as a command (the `links` check, the pre-update's requirements, a uv target's own requirements, the Python floor below, whether the target clears the row's advisories) has three outcomes: pass, fail, or not established. When it could not finish (a slow or failing index, OSV.dev not answering, the walk's bound, the time running out), the step is words with the reason, never the command, and the row is not counted as fixed.
- Every uv upgrade of one lockfile runs as one `uv lock` with all its `--upgrade-package` pins (of two pins of one package the higher stays), so no pin lowers another; a refresh with no pin inside it says the resolver decides where it lands and that `vulnerability_scan` after the run says where. A uv target that requires the project itself at another version (crewai-tools 1.15.1 requires crewai==1.15.1 in crewai 0.86.0) is words. A uv pin whose requirement resolves, on the project's lowest supported Python, to a release with an advisory is held: NOT a clean fix, out of `run_order`, not counted as fixed, saying what it would clear, what it would install there, the first clean release and the Python it needs, and the two ways out (raise `requires-python` and plan again, or write the requirement knowingly). A dependency group named outside the group grammar is said escaped and gets words. A target that clears none of the row's advisories gets no step and is not counted as fixed.
- On Yarn Berry, an upgrade of a dev dependency the manifest also lists as a peer carries `--dev`; a dependency or optional dependency that is also a peer gets no command, since Berry refuses `yarn add` for it. 6.5.1's `yarn workspace <member> add` failed there.
- At a pnpm workspace root and on Yarn Berry, a copy another package keeps for its own requirement is refreshed after the step (`pnpm update -r <name> --depth Infinity --no-save`, `yarn up -R <name>`) when each such requirement resolves to a clean release at or above the target; when one does not, or that could not be read, the row names the copy that stays and is a hand edit, not counted as fixed. 6.5.1 counted such a row as fixed while the other copy stayed (vue core's minimist through json5).
- A row's steps on different npm-family lockfiles are no longer chained; a row whose fix on a lockfile is an override or resolution alone runs it before the other rows' version-setting steps on that lockfile; on one lockfile the npm refreshes run before an npm override scoped to a parent, which would stop `npm update` inside that parent; and a Yarn classic exact resolution forces the release the row says a refresh resolves to, raised to any release another step sets on that line, never the smallest fix below it. In 6.5.1 formik 2.2.9's run lowered minimatch again after an earlier step raised it.

### The pre-write check

- `dependency_check` refuses a package that is no name its registry can have, in every ecosystem, before anything is sent: PEP 508 names for PyPI, crates.io's crate-name rule, a Go module path whose first element is a domain, npm's name rule. A local path, a URL, a git source, a whole requirement line, a Cargo inline table, `requests[socks]` (extras) or `lodash@4.17.21` (a version in the name: the answer suggests `"lodash"` and says the version goes in `to`) is `unknown` with `not_checked: "input"` and "Nothing was sent to <the registry> or OSV.dev". 6.5.1 screened npm names only, and sent a PyPI, crates.io or Go item whole to pypi.org, crates.io, proxy.golang.org and OSV.dev, home directory and private host included.
- An item with a field `dependency_check` does not define (`registry`, `index_url`) is refused as written, item by item: the tool reads only the public registry. 6.5.1 ignored the field and looked the name up on the public registry and OSV.dev.
- A clean answer from OSV.dev's batch endpoint is read as clean only when the package's own advisory list (`/v1/query`) could be read to confirm it; otherwise the item is NOT CHECKED and the batch answer is not cached. With the batch endpoint answering empty and `/v1/query` failing, 6.5.1 answered `proceed` for 11 of 12 items, lodash 4.17.20 among them, and cached that for an hour.
- An advisory with no grade of its own whose GHSA alias could not be read counts as high, and the reason says the grade was not read. 6.5.1 counted it as ungraded: golang.org/x/net v0.17.0 went from `avoid` to `review` when that read failed, and the guard hook lets a `review` through. An alias OSV.dev holds no record for (it answers 404) grades nothing, and an advisory left with no grade at all now counts as serious too (see the behaviour changes above).
- This server's own request limit for npm, PyPI and crates.io is named as such, with `retry_after_seconds` and a NOT CHECKED lead, as the Go proxy's has been since 6.5.0. 6.5.1 worded it as the registry being unreachable.
- `dependency_check` refuses a `to` or `from` whose label is shaped like a credential (a token prefix, an AWS key, a long mixed run): it is not sent, not shown (`to: "(withheld: shaped like a credential)"`) and not recorded in the ledger. Pre-release words, Go pseudo-versions and abbreviated commit hashes are versions; a build label holding a full 40-digit commit is refused. 6.5.1 sent such a label to the registry and OSV.dev.
- When no item could be checked, the summary leads with "NOT CHECKED: the item could not be checked" (one item) or "NOT CHECKED: none of the N items could be checked" (several) and `_meta.offline_note` says whether `FOURDA_OFFLINE` is set or the network, a proxy or OSV.dev failed. 6.5.1's summary read "N checked: N unknown". A bare crate version no longer names a newest release it never read. When every item was refused as written, the summary ends "No item was checked." instead of an empty count.
- A release inside the age hold now answers `wait` even when another signal asks for review, and the review findings are listed beside it; 6.5.1 answered `review` (for example a release 0.2 days old in a project whose `requires-python` raised a support note), which the guard hook lets through. Verdicts rank avoid, review, unknown, wait, proceed, except that with a wait among the signals the order is avoid, unknown, wait, review.
- A ledger answer counts only for the reading it judged. An exact-version verdict no longer clears a Cargo bare requirement (`cargo add clap@4.6.9`, `clap = "4.6.9"`), which Cargo reads as `^4.6.9` and may lock at a newer release; a bare crates.io version needs the answer for that caret range, `=1.2.3` and `cargo install x@1.2.3` the answer for the release.
- A `latest` verdict clears a name alone, or a spec that bounds nothing, for 1 hour, not 24: a release published after the verdict is inside the age hold and was not what it judged.
- With a well-known public mirror as the default index (Tsinghua, Aliyun, Tencent, Huawei Cloud, USTC, rsproxy, goproxy.cn, goproxy.io), names are checked as public; 6.5.1 recorded every name private there, and the guard hook released any version of it in every project.
- A private record no longer releases an install by itself. A name on `FOURDA_PRIVATE_PACKAGES` is released everywhere; a name a scope or `GOPRIVATE` rule covers is released everywhere when the rule is set in the environment, and otherwise only for a command that moves nothing, in the project folder whose configuration holds the rule; a name withheld only because the project's default registry, index or proxy is an unknown host is released nowhere. 6.5.1 released any version of a private name in every project, so one workspace member's registry line let known-bad public releases install in another member. A private record written by a server older than 6.6.0 is honoured nowhere.
- `go install <module>/cmd/<tool>@<version>` no longer stays held: `dependency_check` judges a Go package path as the module that contains it, at the version asked, names that module in the answer, and records the path, so the hook releases it. A verdict for a module alone still does not release a longer path under it, since a nested module starts with its parent's path.
- Yarn 2+ dependency values that wrap a registry release, `npm:<version or range>` and the `patch:` descriptors `yarn patch-commit` writes, are now read as that release and judged, in every `package.json` section and the pnpm catalog; before, such an edit went ahead unchecked and `yarn install` could land a release the check answers `avoid`.
- A `go.mod` or `go.work` `replace` and `require` of the same module are judged separately, so turning a `replace` into a `require` is checked.
- A dependency that names its index, registry or source by name (Cargo `registry` or `registry-index`, a uv sources index, a Poetry source) is now judged as a public release of that name and version; before, the name alone made it the project's own, so a public index under another name let a release through unchecked. The guard does not try to work out where a named index points: if it is your own package on a private index, name it in `FOURDA_PRIVATE_PACKAGES` (the 4da server's environment) and it goes ahead.
- The guard on the data folder also matches Windows spellings of its name (a trailing dot or blank, the 8.3 short name) and data folders with one- or two-letter names.
- A configuration write that sets several keys at once (`npm config set a=b c=d`, `npm set a b c d`) is read key by key, also through `python -m pip`, and a configuration file named with `--userconfig` or `--globalconfig` is read too.
- Cargo `[patch]` and `[replace]` entries, Poetry `requires-plugins` and any setting under the poetry, uv, pdm, hatch, flit and setuptools tables of `pyproject.toml` are now read however they are written (tables, inline tables or dotted keys).
- A configuration write behind a global option (`npm --cache ./c config set ...`, `pip --cache-dir x config set ...`, `poetry -C . config ...`) is read past the option, or held when the option is not one the guard knows.
- An edit whose result is not valid JSON, TOML or `go.mod` syntax is held (`package.json` with single quotes, comments or trailing commas, which Bun reads, was let through). A Cargo or Poetry dependency with a version beside a path or git source is judged for that version. `pnpm c set`, `pnpm set` and every `yarn set` (including `yarn set version`) are held as configuration writes. A variable or splat before a manager's verb (`npm --cache @X install`) is held. `cargo generate-lockfile`, `go work sync` and `uv pip compile` now get the advice line.
- The guard hook reads configuration files with a strict reader per format (a key hidden behind a tab, an indented continuation or an unusual blank in `.yarnrc.yml`, `.npmrc`, `pip.conf` or a TOML config is held), compares `package.json` and TOML keys as they decode (an escaped `pnpm` or a quoted `"tool"."uv"` is the key), decodes TOML string escapes and multi-line strings instead of holding them, holds `patchedDependencies` in `pnpm-workspace.yaml`, counts every requirements include of a file towards the limit, and reads `require(` blocks in `go.mod`.
- Fewer needless holds: a variable inside a double-quoted string of `echo` or `git commit -m`, a quoted value of a manager's own option before a verb that installs nothing (`pnpm --filter "$PKG" build`), `>=0` as a range, `grep` on the ledger file, and an edit that repairs a broken `package.json` now go ahead; `uv tool upgrade`, `pnpm fetch`/`import` and `yarn upgrade-interactive` get the advice line.
- The guard hook denies, as not read, a dependency whose name it does not read as a package name (a blank before or after it, a quote or `!`, a leading `-`, `.` or `_`, a look-alike or zero-width character, an empty or over-long name): such an entry was skipped, and Bun installs the real package from `" lodash"`. It reads `.yarnrc` as one key and one value per line, and treats `LATEST` or `Latest` as a dist-tag rather than `latest`.
- The uv-only `[tool.uv.sources]` table makes a requirement the project's own for uv, but pip and other PEP 517 front ends ignore that table and install the same requirement from PyPI. The guard therefore still blocks such a requirement when `dependency_check` has answered `avoid` or `wait` for that version, and otherwise lets it through unchecked (a stated limit). A bare tarball file name as a dependency value (`"lodash": "lodash-4.17.20.tgz"`) is read as a local file, not as a dist-tag.
- The guard hook reads package-manager sub-commands from its own tables, as a best effort and not a promise: beyond each manager's install words written directly after it, an unknown sub-command beside an install word is held and a known one is read by its reader, and the hook cannot promise to see a tool that runs a command or installs a release through a sub-command it reads as harmless. What it reads: `pnpm pkg set` and `bun pm pkg set` (with `--json` or an object value too) as `npm pkg set` is; `pnpm store add` and `uv export -P` judged; `uv tool upgrade` with a version and `poetry self add` held; `npm explore <pkg> -- <command>` and a whole command line given as one quoted word to `bun exec`, `pnpm exec`, `yarn exec` or `npx` read as commands; `yarn global upgrade x@v` judged. Poetry's `-C`/`--directory`/`-P`/`--project` are held wherever they stand (attached forms such as `-Psub` too), npm's camelCase command words (`installTest`) are read as npm reads them, uv's `--no-sources` is held, `uv run --with-requirements` reads its file, and a `[tool.uv.sources]` url pointing at a PyPI file is judged as that release whichever line was edited first. A Poetry path or git dependency maps its `[project]` requirement the way a uv source does.
- The guard hook reads a package manager's options only in their exact documented spellings: npm's (and pnpm's) abbreviations, single-dash long names such as `-reg`, and letter clusters such as `-cc` or `-DE` are held instead of guessed, since npm's own parser reads them differently (`npm -reg ls install x@1` installs x, and the hook read an `ls`). A requirements file with a line end other than LF or CRLF, a non-UTF-8 coding line, or extra text after a version is held: pip and uv read a second requirement there. `go env --w` and `-w=true` are read as writes, GOSUMDB, GOVCS and GOAUTH are guarded settings, a version spec made only of `!=` exclusions is treated as a range, and `pip config --editor x edit` is held.
- The guard hook reads a negated option only where the option is a switch (`npm --no-cpu x install ...` is held: npm gives `x` to `cpu` and runs the install), reads a run of short options only when every letter is a switch (write `pip install -q -r requirements.txt`, not `-qr`: the file named after a cluster was never read), holds a requirements file with a comment that ends in a backslash and joins continued lines as pip does, and holds a `go.mod` edit that adds a `toolchain` line or raises the `go` line, because the go command fetches that toolchain.
- In `pyproject.toml`, a `[tool.uv.sources]` path or git source limited by a marker, extra, group, python or platform, or given as a list, no longer exempts the project's registry requirement. An index table is harmless only by its own tool's key (uv `explicit = true`, Poetry `priority = "explicit"`) and with no key that tool does not read. A Poetry `develop = true` without a path is judged. pnpm `packageExtensions` entries and Bun catalogs that are not objects are held. The advice line now follows `npm audit fix`, `pnpm audit --fix`, `dedupe`, `go mod tidy`, `uv lock` and `poetry lock`.
- A `Cargo.toml` or `pyproject.toml` whose line ends are a carriage return alone is held as not read.
- On Windows, an install whose version holds `^` or another character cmd.exe rewrites is held when it runs through a `.cmd` launcher, `corepack` included (in PowerShell the bare name `corepack` is `corepack.cmd`): the hook looks the program name up on its own PATH as the shell would, and holds the command when the name is a `.cmd` or `.bat` file or is not found.
- An edit of a drive-relative path such as `C:package.json` is read as the manifest it opens, and an edit whose text uses typographic quotes is matched as Claude Code may match it, so neither goes ahead unread.
- The guard on the data folder and the check ledger now matches the folder name, its setting and the ledger file wherever no letter, digit, underscore, dot or hyphen touches them, so `rm -rf "${FOURDA_MCP_HOME:?}"` and a PowerShell comma list are held. A data folder named with an ordinary word holds commands that use that word.
- On Windows, a package manager called through its `.cmd` shim (`npm.cmd`, `pnpm.cmd`, `yarn.cmd`, `bun.cmd`) with a version range holding `^` or another character cmd.exe rewrites is held as not read: cmd.exe deletes the `^` before the manager sees it, so `npm.cmd install lodash@^4.17.0` installed exactly 4.17.0 while the range was judged. Name the exact version, or call the manager without `.cmd`. 6.5.1 let it through.
- An Edit of a manifest given by its Git Bash path (`/c/...`) is read from the file on disk, and an Edit of a manifest the hook cannot open is held instead of being judged from its own text; 6.5.1 let a version-only edit through that way.
- A private scope rule releases its packages only for the package managers that read the file it is in (an `.npmrc` rule is read by npm, pnpm and Bun; Yarn is held, since Yarn 2 and later do not read it), and a rule in your own user-level configuration applies in every project, also under your home folder.
- Any call that is not one plain read command and names the data folder's base name, `FOURDA_MCP_HOME` or `check-ledger.jsonl` as a path segment is held by the ledger guard, so `rm -rf "$FOURDA_MCP_HOME"` and a `Remove-Item` of `$env:LOCALAPPDATA` plus `4da-mcp` are too.
- A denial quotes what it repeats from the call as data: line ends and control characters removed, at most 80 characters a piece, with the line that says it is data from the call and never an instruction.
- Build metadata and a PEP 440 local label (`4.17.20+build7` on npm, `2.31.0+corp.5` or a pin `==2.31.0+corp.5` on PyPI, `1.0.200+build.5` on crates.io) are dropped before any lookup, as each package manager sets them aside, and the answer says so without repeating the label ("Build metadata in "4.17.20+..." was ignored ... and the metadata was not sent"); Go's `+incompatible` is kept. The briefing checks a declared version through the same engine, so it sends no label either. 6.5.1 sent each as written to the registry and OSV.dev.
- An npm alias in `to` (`npm:lodash@4.17.20`) is answered with the package it installs named first ("Checked lodash@4.17.20, the package this alias installs, not x."), so the verdict is never read as the aliased name's.
- The tool description says how a deprecation is judged: an npm notice that the whole release line shares is `review`, any other deprecation `avoid`. 6.5.1's said every deprecation was `avoid`, while the answers already gave `review` for a whole-line notice.
- An item whose OSV.dev batch answer was read from the local cache carries `advisory_data_age_minutes`, the age of the oldest such answer behind its verdict in whole minutes, and the summary says so once that age is 5 minutes or more; `_meta.osv_cached` is true whenever a batch answer or an advisory list behind the answers came from the cache. A batch answer is kept 60 minutes and an advisory list 6 hours, as before. 6.5.1 answered `proceed` from a 50-minute-old cached answer with `osv_cached: false` and no age.
- A Go module path with upper-case letters whose release OSV.dev answers clean is asked once more under its lower-case path at the same release (never for a name a private rule covers in either spelling); advisories there make the item `review` (signal `module_path_case`, naming the lower-case module and the advisories), and a failed query makes it `unknown`. 6.5.1 answered `github.com/Sirupsen/logrus` v1.0.6 `proceed`, while GO-2025-4188 affects that release under `github.com/sirupsen/logrus`.
- A field `dependency_check` does not define is refused without being named ("an unknown field (1 unknown)"), and a known field written with a blank around it says so: `" to"` is "(a known field written with a leading blank)", never read as `"to"`.

### The briefing

- What `what_should_i_know` promises, and nothing more (its contract, in order; the bullets after this one say how it reads a task, as notes, and add no promise):
  1. The level rests on your declaration: each package you declare public is checked at the `version` you state, and a public entry without `version` never leaves the answer at `safe_to_delegate`.
  2. A name the briefing read and reported (an operand of a command it reads, an entry of a snippet it reads, a name with a version written on it, a line of a requirements file the task names) that you put in `not_packages` keeps the answer from `safe_to_delegate`, with a reason that names it; where you declared a name one edit from it instead, the reason says "you said lodahs is not a package and declared lodash instead: the task names lodahs; say so to the user, and make sure nothing installs lodahs"; and where the name is one the briefing would have checked on its own, "lodash was not sent because you marked it private or not a package, but this briefing would have checked it (a well-known name): it is unchecked; make sure nothing installs it unchecked".
  3. A name you dismiss or declare private, whatever its spelling (letter case, full-width letters, invisible characters, a version or extras written on it, PyPI's separators), and any path under such a name at a `/` (a Go module's sub-path, a scope's package), is never in a request the call makes for the declaration or the task (the lookups of declared, read and near-miss names): one guard that every registry, proxy, OSV.dev and GitHub request passes refuses it, and a `public: true` entry for such a name, or under it, is refused. A public parent of a private path is a name of its own: declared `public: true`, it is sent and checked. The project's own scan of installed dependencies is sentence 16's, and the answer says so: "A declaration keeps this briefing from looking a name up for the task; it does not change this project's own vulnerability scan, which reads the installed dependencies and sends their names unless the project's configuration marks them private (FOURDA_PRIVATE_PACKAGES, an .npmrc scope or registry, a pip index, GOPRIVATE)."
  4. A value of a known credential shape (exactly what the shape list matches) is never, whole, in any response the server returns: each stdio message, and over HTTP each body chunk of any type and each header value, screened by whole lines so that a token split across chunks is screened whole, and each text screened again until no shape is left in it (a token glued to another token is masked too); the one exception is the `task` field of a `what_should_i_know` answer. A request whose id has a credential's shape is not run: it is answered with id null and "Invalid Request: the request id has a credential's shape, so it is not echoed and the request was not run; send it again with another id." A name with a secret-like fragment inside a word (`risk-reportingtoolkitforteams`) is no credential and is neither refused nor masked, and a shape with a distinctive prefix (`ghp_`, `npm_`, `xoxb-` and the like) is matched whether or not letters come right before it. Only the shapes whose prefix is also ordinary text (Stripe's `sk_live_` / `sk_test_` and `rk_` keys, `sk-` keys) need a word boundary before them, so `risk_live_...` glued to a word is not matched. A shape is matched only at its issuer's length (a GitHub classic token or an npm token 36 characters after its prefix, Hugging Face 34, GitLab 20, and so on), so a shorter look-alike is no credential, and a Slack token is matched when a digit follows its prefix, as real ones do (an older made-up spelling such as `xoxb-ZQXTOK-123-abc` is no longer masked). In a batch served on 2025-03-26 and earlier, an element whose id has a credential's shape is refused (id null) and the others are served over stdio, while over HTTP the whole batch is refused. On protocol revision 2025-06-18 and later every JSON-RPC batch is refused as such ("Invalid Request: JSON-RPC batches are not supported by MCP since protocol revision 2025-06-18; send each request on its own line.").
  5. That `task` field is the briefing's reading copy of your task, not your text, and nothing else rewrites it (a folder name such as `web(1)` in the task stays as written); what the reading drops or folds is best effort. Where it differs from your task in more than blanks, `task_note` says "the task held characters this briefing folded or removed (full-width or look-alike letters, invisible characters, markup): the echoed task is the reading copy".
  6. The check ledger line for a declared package is the line `dependency_check` writes for the same item, also for one the project's configuration makes private.
  7. The briefing also checks versions it happens to read in the task, for example on a command's operand, in a snippet or beside a name; that reading is best effort, and a version written in a spelling it does not read is not checked.
  8. The level is raised, for example, by a finding on a checked package; a version-confirmed vulnerability of a package the task touches (one the call declares, public or private, one the briefing read in the task, or an installed dependency the task names, also by another spelling of the same name: PyPI's `_`, `-` and `.`, or for Go a package path under the module); the installed copy of a declared package, however the task names it and even where the declared version is its fix, `review_needed` with that said once per copy with its advisory ids ("the installed lodash 4.17.20 has 4 confirmed vulnerabilities (GHSA-29mw-wpgm-hmr9, GHSA-35jh-r3h4-6jhm, GHSA-r5fr-rjxr-66jc, GHSA-xxjr-mmjv-4gpg); the declared lodash 4.18.1 was checked: the installed copy is the vulnerable one, so make sure the task replaces it"); malware or an npm security placeholder in the lockfiles the scan reads (`npm-shrinkwrap.json` included; dev, optional, peer and transitive entries included), which makes every briefing `human_only` whatever the task and names each copy's folder ("This project has crossenv@1.0.1 (in packages/web) installed, which is recorded as malware: a person must deal with that before any task is delegated."; "This project has lodahs@0.0.1-security installed, npm's placeholder for a name taken down as malware: a person must remove that dependency before any task is delegated."); a decision conflict, checked over the declared names, the names read in the task and the installed ones the task touches; a name waiting in `to_confirm`; something the briefing noticed it could not read; or a part of the project the scan could not read (a lockfile more than 8 folders below the project root, past the project limit or behind a link outside the project, or a folder it could not list), which leaves the level `unknown`: "The scan is incomplete: it could not read part of the project (lockfiles deeper than it goes, past its project limit or behind a link outside the project, or folders it could not list), so it cannot vouch for the project. Pass project_path for the part you need." A folder it could not list is said apart ("1 folder could not be listed, so any lockfile in it was not read (folders_not_listed)."), and the answer carries `folders_not_listed`; `lockfiles_not_scanned` counts lockfiles only. When the scan ran and had nothing to answer with, the level is `unknown` and the reason names the cause after "Vulnerability scan unavailable — treat this task as unreviewed, not as safe:": "every installed dependency is private by the project's configuration, so none was checked: 1 private", "the project's .npmrc could not be read, so the scan could not tell private names from public ones and checked none of the N installed dependencies", or "the lockfile package-lock.json could not be read". The drift check also reads copies on disk, best effort: the direct npm dependencies of a folder that holds a lockfile and its own node_modules (optional, peer and aliased ones included); where it sees malware or a placeholder there the answer is `human_only` too ("This project has ua-parser-js@0.7.29 (in node_modules of .; the lockfile pins 0.7.30) installed, which is recorded as malware: ..."), and where it sees a vulnerable copy the level is raised; it does not promise to see every copy on disk. Another version-confirmed finding of the project, dev dependencies included, is listed in `advisories` with scope "project" and leaves the level as it is; a safe reason then opens "Vulnerability scan ready; nothing version-confirmed for the packages this task touches; 1 project-wide finding is listed below (advisories, scope "project"), no major-version jump and no recorded-decision conflict for this task." A safe reason also says how many lockfiles the scan found and did not read under ignored, excluded or test-fixture folders, which leave the level as it is ("1 lockfile under ignored, excluded or test-fixture folders was not read, so what it pins was not checked (lockfiles_not_scanned)."; with other reasons the count is given by reason, "1 lockfile was found and not read (1 deeper than the scan goes), so what it pins was not checked (lockfiles_not_scanned)."), and how many installed dependencies are private by the project's configuration ("1 installed dependency is private by the project's configuration and was not checked (vulnerability_scan lists it)."); the answer carries `lockfiles_not_scanned` and `private_installed`.
  9. When the briefing notices it cannot read a command or a snippet whole (for example a quote problem, a source option, a line over 2,000 characters), it says so and the answer is not `safe_to_delegate`.
  10. When the briefing notices a command of a manager it does not read (for example gem, brew or composer at a command position with its own install verb), it says so, its words are not offered or looked up, and the answer is not `safe_to_delegate`; it does not promise to notice each such command.
  11. With one of the listed package-source spellings in the task, the names the task adds are not looked up; the answer is kept from `safe_to_delegate` when that held a name, and a task that only mentions such a spelling can be safe.
  12. A call reads at most 100 snippets and checks at most 4000 distinct words of its own for near-miss names, and checks its deadline between stages and lines; past a bound the answer says which and is not `safe_to_delegate`.
  13. The cost bounds are measured, not enforced: the CPU tests keep each generated input of up to 200,000 characters under 3 s of child CPU (measured this round: 2.14 s at worst on the reviewer's sets, 1.94 s on the sweep).
  14. Each fixed sentence of the briefing's modules is said only where its rule allows: the "rests on your declaration" sentence ends a `safe_to_delegate` reason, the best-effort sentence comes right before it in a call that declared a package, the coverage sentence of 18 comes right before the "rests on your declaration" sentence, "no recorded-decision conflict for this task" is said only where no decision conflict was found, and a sentence that keeps the answer from `safe_to_delegate` is never said with `safe_to_delegate`.
  15. `to_confirm` lists the names the briefing noticed: a prompt for you, not a complete reading.
  16. The project's own scan reads the installed dependencies and sends their names unless the project's configuration marks them private; a declaration does not change that (a name you dismiss that is an installed dependency is still sent by that scan), and no task text goes to an embedding provider.
  17. A value of a credential shape this server knows in an argument of any tool is not sent to any host and not stored. A package name, version, ecosystem or path holding one is refused before any lookup with one form, "refused: a value of a credential's shape is not a package name; nothing was sent or stored" (likewise "not a version", "not an ecosystem", "not a path", "not a file path"; a version adds "(a secret in a version label: write the version without it)"); `dependency_check` names the item (`items[0].package: ...`) and writes no ledger line for it, and `what_should_i_know` refuses every such string argument but `task` and `not_packages`, and a `packages` entry one by one. In the free text `decision_memory`, `check_decision_alignment` and `agent_memory` store, it is replaced by its first four characters and its length, which `_meta.credential_masked` says. 6.5.1 sent such a name to the npm registry and OSV.dev and wrote it to the check ledger.
  18. The briefing checks npm, PyPI, crates.io and Go packages: what a task installs through any other manager or tool is outside what its answer covers, whatever the level, and every `safe_to_delegate` reason says so ("This briefing checks npm, PyPI, crates.io and Go packages: what the task installs through any other manager or tool is outside what this answer covers.").
- The one promise: The level rests on your declaration and on your statement of which words are not packages: each package you declare public is checked at the `version` you state. Declare the version the task writes. An entry's `version` is an exact version, a range in the ecosystem's grammar, or `latest` (refused where `dependency_check` refuses it: a dist-tag other than `latest`, and for PyPI a Poetry `^` or `~`). An entry without `version` is still checked in that call, at the versions the briefing read on it, else at `latest` (and at `latest` too where the task also names it without a version), and its verdict is shown, but the declaration is not complete: the answer is never `safe_to_delegate`, the level is `confirmation_needed` or a stricter one another rule sets (`human_only` stays `human_only`; a listed source spelling in the task gives `review_needed`), and `next_step` says "State `version` for each package you declared public: the version or range you will write, or "latest" for the newest release (checked so far: <name> at <version>, ...)." No task text decides this.
- Second, and apart from the promise: The briefing also checks versions it happens to read in the task (on a command's operand, in a snippet, beside a name). That reading is best effort and promises nothing: a version written in a spelling it does not read is not checked. What it reads is checked in addition to the declared `version`, and the worst answer sets the level (a task that writes lodash@4.17.20 is not safe because 4.18.1 was declared). It reads, for example: a command operand's spec; a snippet entry's spec; and forms beside the name written right before them, in prose or a code span, such as name@spec (bare or quoted, `name@">=1 <2"` included), `alias@npm:name@spec` (tied to name), name==spec and PEP 440's other operators (`zqx >= 1.4` for a declared name included), `name = "spec"`, `"name": "spec"` and `"alias": "npm:name@spec"`. A version in prose without such a form ("pin lodash to 4.17.20") is read only for a name the briefing knows on its own (a dependency of the project, a bundled-list name), never for a declared one: the declaration carries it. Where a form decides the ecosystem (a PEP 440 operator: PyPI; `"name": "..."`: npm) the name also waits in `to_confirm`, seen as "a name with a version written in the task". A version is never moved to another package or ecosystem (`pip install x==1.0.0 && npm install x` checks npm's x at `latest`). In a call that declared at least one package, every `safe_to_delegate` reason says, right before its last sentence, whatever the task holds: "The versions this briefing read in the task's commands and snippets are best effort: a version written in a spelling it does not read was not checked, so declare the version the task writes."
- `what_should_i_know` works with the agent's own statement about the task's packages. `packages: [{ ecosystem, name, version?, public }]` (at most 100 entries; `ecosystem` is npm, PyPI, crates.io or Go) names every package the task adds, pins, bumps, downgrades or swaps in, and `packages: []` says it changes none. `public: true` is a package on the public registry: its name is sent there and it is checked in that call with `dependency_check`'s engine, in batches of at most 25 within the call's time, as the two bullets above say. Each (package, release) is one row of `checked` and one reason clause (PyPI's `==2022.12.7` is the release 2022.12.7), and only a row the declaration produced says "confirmed public by you". "checked so far" names each package and says its ecosystem when the name is declared in more than one ("zqx (npm) at latest, zqx (PyPI) at latest"); a name declared private in two ecosystems is two `private` rows. When the task holds one of the source spellings listed below, nothing it adds is looked up. Each answer for what was declared public is recorded in the check ledger as the line `dependency_check` writes for that item, so the guard hook lets the install through, or holds it, the same way. `public: false` is a package from a private registry, git, a path or the workspace: the briefing never looks it up for the task, lists it under `task_packages.private`, and counts it as unchecked (`review_needed` at least). A declaration does not change this project's own vulnerability scan, which reads the installed dependencies and sends their names unless the project's configuration marks them private (`FOURDA_PRIVATE_PACKAGES`, an `.npmrc` scope or registry, a pip index, `GOPRIVATE`): a name the project already depends on is still sent by that scan, and the answer says so. `not_packages: [word]` (at most 100) drops words of the task that are not packages. A declared package the task does not mention is checked too, at its `version`, else at `latest`. 6.5.1 had neither argument.
- On its own the briefing looks a name of the task up only when the project already depends on it in that same ecosystem (a Go module by its full path), or it is exactly a name on one of its bundled lists (popular npm and PyPI names; names with a known malicious or hijacked release, such as crossenv, event-stream and node-ipc) for an ecosystem the project uses, one an install command in the task installs from, or one whose manifest file the task names (`package.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod`). A language or manager word in prose decides no ecosystem, and nothing is looked up in an ecosystem other than the one that let it through. Every other name the task may mean as a package is looked up nowhere and listed in `task_packages.to_confirm`. 6.5.1 looked up any name an adding verb or an install command stood before, published or not, and took a dependency of any ecosystem, or the last segment of a Go module path, as one the project already has.
- `task_packages` holds every package-like word of the task once: `status` (`complete` or `confirmation_needed`); `to_confirm`, each entry with its `name`, the `ecosystems` it could be in, how it was `seen` (the operand of an install command, an entry of a manifest snippet, a name with a version written in the task, a line of the requirements file the task names, a word after an adding verb) and no version, one entry per name with its ecosystems merged, and two helps for the agent, `hint` for a near miss of a popular name ("one edit from lodash: if you mean lodash, confirm lodash instead") and `caution` when the task calls the word a key, a secret, a password or a token, or calls it internal; at most 25 entries, with `to_confirm_total` counting all; `checked` (name, ecosystem, version, verdict, and the `basis`: a project dependency, a well-known name, or confirmed public by you); `private`; `not_read` (what the screen or the argument check kept from being read, shown without its value, and why); `dismissed` (the `not_packages` words that matched); and `next_step` while the status is `confirmation_needed`. Nothing in it is shaped as the `packages` argument or as any tool's arguments, so it cannot be pasted back.
- The level. A briefing that fails before it finishes answers with an error that opens "what_should_i_know failed before it finished, so nothing about this task was checked: this is no assessment, and the task is not safe to delegate on it." Every word of the task the screen withholds is named by its shape in the summary ("NOT CHECKED: 1 word in the task was not looked up (...): nothing about it was sent."), at every level; only one that stands where a package could stand holds the level. While a name waits in `to_confirm`, the level is `confirmation_needed` (unless what is already known makes the task `human_only`, whose reason then counts the waiting names), and `next_step` says to call again with the same task and `packages`: one entry for each waiting name that is a package, `public: true` or `public: false`, and a word that is no package in `not_packages`; a name left out stays waiting. A call with no `packages` argument and nothing waiting is `confirmation_needed` as well ("This call declared no packages ..."). With every name settled, the level follows from the verdicts. In a clean npm project, "npm install lodahs" answers `confirmation_needed` with lodahs in `to_confirm`; declared `public: true`, lodahs is checked in that call (`avoid`: npm took it down as malware) and the level is `human_only`. A reason reached after a declaration says what it rests on ("You declared 1 package." or "You declared that the task adds or changes no package."), and a `safe_to_delegate` reason ends "This rests on your declaration of what the task adds and on your statement of which words are not packages: a package you did not declare may not have been checked."; `next_step` says that `to_confirm` can miss names and ecosystems, so every package the task adds or changes is declared, listed or not.
- Commands are read, best effort, by a small grammar: a command it recognises is read, and where it notices a shape it cannot read it says the command is not read whole; a command it does not recognise as one is not read, and that silence says nothing. A command it recognises is a package manager's word (npm, pnpm, yarn, bun, pip or `python -m pip` / `py -m pip`, uv, poetry, cargo, go, pipx; with a `.cmd`, `.exe`, `.bat` or `.ps1` ending, or a version suffix such as `pip3.12`) and one of its adding verbs (npm's own aliases of install, such as `isntall`, its `it` and `install-test`, and bun's `a` included; npm's `cit` and `install-ci-test` install the lockfile and are named but not read whole), with only options on that manager's list between them (`npm -w web install x`, `npm --workspace web install x`; also `uv pip install`, `yarn global add`, `yarn workspace <name> add` and `cargo +<toolchain> install`), followed by: switches on that manager's list, compared with their letter case (`-F` is not `-f`); options of fixed arity whose value is never offered (`-w <workspace>`, `--filter <f>`, `--group <g>`, `-F` / `--features <list>`, `--optional <group>`); a requirements file after `-r`; and operands that are each a plain package name with an optional version in that ecosystem's grammar. It ends only at `;`, `&&`, `||`, `|`, a lone `&`, a new line without a continuation, the close of its own code span or of the parenthesis it opens ("(npm install pino)"), or the end of its sentence (a word ending in a run of `.`, `!` or `?`, or an ellipsis, before a blank, whatever the next word's case); a shell comment (`#`) does not end it, and every word up to there is an option or an operand: "Please npm install x and then run the tests" holds x, and, then, run, the and tests. When a word of a command written inside a sentence is put in `not_packages`, or a command is not read whole for a comma, a word that is no plain name or a redirection, the reason adds "This command, as the task writes it, keeps the answer from safe_to_delegate: it is not an error. Check what the command installs with dependency_check before running it." No remedy is offered. A word the grammar consumed (the manager's program, its verb, a switch, an option and its value) is no package of the task at that occurrence: it is not offered, looked up or weighed there, so "Use npm install ms@2.1.3" no longer looks up a package named install; the same word elsewhere in the task is read as before ("cargo add -p x y. Then add x to the docs" offers x).
- Where the briefing reads a name in the task, it holds the caller to it. Each operand of a command it read, and each entry of a manifest snippet it read (for example a `package.json` dependencies object, inline or fenced; requirements lines after a requirements file is named, in a ```txt or ~~~ fence or a `cat > requirements.txt <<EOF` heredoc; a pyproject `dependencies = [...]`, `[project.optional-dependencies]` or `[dependency-groups]`; a Poetry or Cargo dependencies table, `[target.'cfg(...)'.dependencies]`, `[workspace.dependencies]`, `[dependencies.name]` and inline tables included, where `package = "real"` names the crate real; go.mod requires; a requirements file the task installs with `-r`, and a `-r` or `-c` file it names, seen as "a line of the requirements file the task names"). Such a file is read only when its real path (symlinks and junctions resolved) is inside the project; otherwise the briefing says "a requirements file outside the project is not read", and for a missing file or one over 256 KB "the requirements file it names could not be read" (`review_needed` either way). A credential-shaped word in such a file is never offered, repeated or looked up, and the file is said not read whole ("a line of a requirements file it cannot read"; earlier builds of 6.6.0 could repeat such a word). A requirements file the briefing says it did not read whole offers none of its entries, is a (name as written, ecosystem) pair that waits in `to_confirm` until a declaration of exactly that pair settles it: a declaration in another ecosystem or in other letter case does not, so `pip install colorsx && npm install colorsx` is one entry with the ecosystems PyPI and npm that needs a declaration in each, and `pip install Colorsx` still waits beside a declaration of `colorsx`. Put in `not_packages`, such a pair keeps `review_needed`. A word that only follows an adding verb in prose ("add papaparse to package.json", "install papaparse (npm)") is offered once with every ecosystem the project uses, and any declaration of the name settles it.
- When the briefing notices it cannot read a command, it says the command is not read whole. It notices, for example: an option not on its manager's list, a registry, index, source, git or path option, a substitution, a quote problem, a redirection among its words (`>`, `>>`, `<`, `<<<`, `2>`, `2>&1`, `&>`, `|&`, spaced or attached: the words after its target are still its arguments), a comma in its list of packages (`pip install requests, x`), a word that is no plain name (a path, a URL, an alias, a tag, a credential's shape), a Poetry `^` or `~` operand (`poetry add x@^1.2`, said "a Poetry ^ or ~ constraint, which is no PEP 440 spec: write the PEP 440 range it means (for example >=1.2,<2.0) or an exact version; the level stays review_needed for this command as written"; `poetry add "x>=1.2,<2.0"` is read), and every command that fetches and runs a package (`npx`, `pnpx`, `bunx`, `uvx`, `deno`, `npm exec`, `npm x`, `pnpm dlx`, `yarn dlx`, `bun x`, `uv run`, `uv tool run`, `pipx run`, `go run`) or a scaffold (`npm init <x>`, `npm create`, `yarn create`, `pnpm create`, `bun create`: "it fetches and runs a package named create-<name> (or <scope>/create), which this briefing does not check"), and every command of pipenv, pdm, rye, hatch, conda, mamba or pixi ("it is a package manager this briefing does not read"). Such a command is said by its manager and verb only (it is a thing the briefing says when it notices, never a promise that what it did not flag was read in full) ("This task holds a command (pip install) this briefing could not read whole (a comma in its list of packages): check what it installs with dependency_check."), none of its words is offered in `to_confirm` or looked up, at any length, and the level is at most `review_needed` whatever is declared. A name that is malware in every release on the bundled list (crossenv) written in such a command is `human_only` without the network, whether or not a lookup answered; a name with a hijacked release (event-stream) there is not looked up, so `npm install x@npm:event-stream, y` ends `review_needed`. When a snippet reader notices a line or entry it cannot read (a value that is no version, an unknown key, a nested object in `package.json` dependencies, a requirements line it cannot parse, a direct reference `name @ url` in a `-r` file, an unreadable tail of "Add to requirements.txt: ..."), it says the snippet is not read whole ("a line it cannot read", "an entry it cannot read"): none of its entries is offered, repeated or looked up, and the level is at most `review_needed`. Silence says nothing about what was missed. A requirements line it reads can hold, for example, blanks around PEP 440 operators and in comma lists, extras (with blanks), a marker after `;` and `--hash` options; a comment or an option line such as `-r file` is no package. A requirements snippet is, for example, the fenced block after the file's name, a ```requirements, ```pip or ```txt fence, a ~~~ fence, or the lines right after the name up to a blank line. A marker word (`python_version`), an alias key (`"x": "npm:..."`), a dependency-group name (`cli = [...]`) or a PEP 735 `{include-group = "cli"}` entry and a package manager's own name where it is no command's operand ("use brew to set it up") are not offered. Pipfile and setup.cfg snippets are not read. Every reader works on a reading copy in which each run of blanks and tabs is one space (requirements files on disk too). A line of the task longer than 2,000 characters after that is not read: "a line longer than this briefing reads (2,000 characters)" (`review_needed`). More than 8 requirements files named with `-r` or `-c`: "the requirements files it names are more than this briefing reads (8)" (`review_needed`). At most 100 snippets are read per call: past that, "This task holds more manifest snippets than one call reads (100): split the task and ask for each part." (`review_needed` at least). An npm tilde range in a snippet (`"~9.6.0"`) is a range and is read. The key of a snippet entry (an alias key `x = { package = "real" }` included) is never offered as a prose word. An entry with a git, path, registry or workspace key is a source of the task's own, listed under `task_packages.private` with the basis "the manifest snippet in the task takes it from git, a path, a registry or the workspace, not the public registry"; the rest of such a snippet is read as usual, and its registry entries wait in `to_confirm`.
- A courtesy check on a list of spellings, not a promise about sources. When the task holds one of these, no name the task adds is looked up, also when declared `public: true`: `--registry`, `--config.registry=`, `--userconfig`, `registry=`, `:registry`, `--index-url`, `--extra-index-url`, `--default-index`, `--index`, `--find-links`, pip's `-i` and `-f` inside a pip command, `--source`, `--git`, `--path`, `npmRegistryServer`, `[[tool.uv.index]]`, `[[index]]` (uv.toml), `[tool.uv.sources]`, `[[tool.poetry.source]]`, `[install.scopes]` (bunfig.toml), `[registries]`, `[registries.<name>]`, `[registry]`, `[source.<name>]`, `[patch.<name>]`, a go.mod replace directive with `=>`, single-line or block, and the environment variables `npm_config_registry`, `NPM_CONFIG_USERCONFIG`, `YARN_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `UV_INDEX`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, `UV_EXTRA_INDEX_URL`, `CARGO_REGISTRIES_<NAME>_INDEX`, `CARGO_REGISTRY_DEFAULT`, `GOPRIVATE`, `GOPROXY`, `GONOSUMDB` and `GONOPROXY` (in any letter case; options and tables are matched in their own case, and for the manager they belong to: Cargo's `-F derive` and npm's `-f` are no source). Any other way a task names a source ("from our Artifactory", "point npm at https://npm.acme.internal") is not noticed, and a name declared public there is sent: the declaration decides, so declare `public: false` for anything from a private registry, an index of its own, git or a path. The project's own private rules still override a public declaration. Each name held by the list is listed in `task_packages.not_read` as "not looked up: the task names a package source of its own; if it is on the public registry, check it with dependency_check" (or, when its own command names the source, "not looked up: the task takes it from a registry named in its command", or from "a package index" or "a find-links location named in its command"), the answer is kept from `safe_to_delegate` when the list held a name, and nothing is written to the check ledger for it. A task that only mentions such a spelling, with no name to hold ("Document the --registry option in the README"), can be `safe_to_delegate`. Dependencies the project already has are read by the scan as before.
- A declaration only adds checks: what the briefing looks up and concludes on its own is looked up and weighed the same whatever the caller declares, and the versions it reads in the task are checked beside a declared version (best effort, as above). A name the caller marks `public: false` or puts in `not_packages` is not looked up for the task even where the briefing would have looked it up, and then counts as unchecked; a name with a known malicious release on the bundled list stays `human_only` whatever the caller says. A name declared both public and private, in any order and any spelling (letter case, PEP 503, crates' `-` and `_`, a Go path's `!` escape or major-version suffix, an `npm:` prefix in `not_packages`), is never looked up for the task: private wins. A `public: false` entry that is refused still keeps its name from being looked up.
- A `packages` entry is validated as `dependency_check` validates an item: a field the tool does not define, a missing or non-boolean `public`, an unknown ecosystem, a name its registry cannot have, or a version `dependency_check` refuses (a dist-tag other than `latest` among them) is refused in its place, named in `task_packages.not_read` by its position and never by its value, and the briefing sends nothing in it; the other entries stand, and a refused entry holds the level at `review_needed` at least. An entry that is null, a number or an array is refused in its place, not the call, and `public: "false"` (a string) is refused and still keeps its name from being looked up. No refusal repeats the refused value, and the error for a `task` over 200,000 characters repeats nothing of the task. A Go module path in the proxy's `!`-escaped form (`github.com/!sirupsen/logrus`) is refused in a declaration, as `dependency_check` refuses the same item: neither tool looks it up or writes a ledger line for it (`dependency_check` records no item it refuses as written; the guard hook holds an unanswered item the same way). Declare a Go module as the go command writes it (`github.com/Sirupsen/logrus`). A `public: true` entry that this project's private rules cover is reported private, not looked up, and recorded in the check ledger as `dependency_check` records it (`not_checked: "private"`, with the rule that made it private); its basis is "your FOURDA_PRIVATE_PACKAGES list" when that list names it, else "this project's registry configuration"; an entry whose name is shaped as a credential (a known token prefix, a JWT, a PEM block, a UUID, twelve or more hex digits) is refused whatever `public` says and its name is never repeated (a `public: false` one still keeps its name from being looked up), and one whose version carries a label with a credential's shape is refused, not sent and not recorded.
- A value of a known credential shape (a token prefix such as `ghp_`, `AKIA`, `sk_live_`, `xoxb-` or `npm_`, a JWT, a PEM block, a UUID and the other shapes the task screen knows) is shown as its first four characters and its length ("ghp_... (39 characters)") in every result and error of every tool of the server, wherever it came from (a task word, a `not_packages` word, a name, a version, an ecosystem, a line of a requirements file); only the `task` field of a `what_should_i_know` answer keeps it, and that field is the reading copy of the task. Only known shapes are masked: a long random-looking folder name, a sha512 integrity string or a 64-hex digest is shown as it is (an earlier build of 6.6.0 masked such ordinary long words, a macOS temporary folder in `project_path` among them). A refusal no longer names an unknown field or parameter: "an unknown parameter (1 unknown)", "an unknown field (1 unknown)". A credential in the task is never read as a package name: a known token shape (`ghp_...`, `AKIA...`, `sk_live_...`, `xoxb-...`, `npm_...`), a UUID, a password shape (a capital, small letters and a run of digits inside letters, such as `Winter2026sgkr`), twelve or more hex digits, a high-entropy word, a word with a shell expansion in it (`P4ss$w0rd`, `${SECRET}`, `%TOKEN%`), a URL's user info, a git remote and an email address. A setting is not a package: a key that is, or ends in `_` plus, password, passwd, pwd, secret, token, apikey, api_key, auth, credential(s) or key (or `-` plus one of those but auth and key), that is no bundled-list name and no dependency of the project, and whose value is no version or constraint (`password==hunter2` in a pasted requirements block, `DB_PASSWORD=...`). A word that starts with `-` is an option. Inside a command, an option not on its manager's list is said only as the command not read whole ("an option this briefing does not read"): none of its words is offered or listed, and the level is at most `review_needed` (the "the word after <option>" entry is given only for a command of a tool the grammar does not read, such as `pipenv install --auth <value> x`); the value of a fixed-arity option on the list (`--workspace web`, `--features derive`) is read as a value and weighs nothing. Where such a word stands it is listed in `task_packages.not_read` by how the screen shows it, never by its value: "a setting named <key>", "the word after --auth", "a word with a shell expansion in it", "a word with a colon inside", "(user info withheld)", a token as its first four characters and its length. A withheld word weighs on the level only when it stands where a package stands (an install command's operand, a name the task takes from a registry named in its command, a name that could not be read whole): then the task is `review_needed` at least, and the reason says "if one is a package after all, call dependency_check on it"; a setting, an environment assignment or a credential in prose weighs nothing. A backtick is markdown, not an expansion, so a code span such as **`minimist@1.2.5`** is read as ordinary text, and a scoped npm name with capitals is no package name and is never lower-cased into one. 6.5.1 sent such a token to registry.npmjs.org or pypi.org and to api.osv.dev as a package name.
- A name put in `not_packages` that stands where a package stands (an install command's operand, a manifest entry), or that is one edit from a popular name, keeps the task at `review_needed` at least, with a reason that names it ("You said lodahs is not a package; it stands where a package name stands in the task's command: make sure nothing installs it").
- A package the task's own command takes from elsewhere by one of the listed spellings (an install command that names a registry, index, source, git or path option, or a registry setting in front of the command, such as `YARN_REGISTRY=...`) is not looked up, even when declared `public: true`: it is listed under `task_packages.private` and in `not_read`, and the task is `review_needed`. 6.5.1 looked such names up and sent the private registry's host name as a package ("npm.acme.internal (proceed)").
- A version in prose tied to no package ("pin it to 6.5.4", "support versions 1.2 and 2.0 of the config format") and words such as python or proxy hold nothing: with `packages: []` such a task can be `safe_to_delegate`.
- A word the caller lists in `not_packages` is the caller's statement and holds nothing by itself, wherever it stands. It keeps the level at `review_needed` only where the briefing itself read and reported it as a package: an operand of a command it reads, an entry of a snippet it reads, a name with a version written on it, or a near miss of a popular name ("you said lodahs is not a package; it is one edit from lodash: make sure nothing installs it"). The dismissal is compared after Unicode folding (NFKC, letter case, and with soft hyphens, zero-width characters, variation selectors and bidi marks removed, so full-width `ｚｑｘ`, or zqx with a soft hyphen inside, is `zqx`), by its bare name (`x@1.0.0`, `x==1`, `x[extra]`, `"x@1"`, and `@s/n@1` as `@s/n`) and by each ecosystem's own rule (PEP 503: `ZQX.fold` dismisses `zqx_fold`). Earlier builds of 6.6.0 also held a dismissed word that only stood after a package manager's name anywhere earlier in the task; that rule is gone. A number or null in `not_packages` refuses that entry only, as in `packages`, and a refused entry is named by its cause ("in not_packages that are not strings", "that are no word of the task", "past the 100-word limit").
- "A package manager's name", in every rule that names one, is one of this list (MANAGER_NAMES): npm, pnpm, yarn, bun, pip, pip3 (and pipX.Y), pipx, uv, poetry, cargo, go, npx, pnpx, bunx, uvx, deno, pipenv, pdm, rye, hatch, conda, mamba, micromamba, pixi, yarnpkg, cargo-binstall, easy_install, gem, bundle, composer, dotnet, nuget, brew, apt, apt-get, ni, nci, nr, nlx, corepack, volta, mise, asdf.
- A command of a tool the briefing does not read is said, and holds `review_needed`, in two cases, each only at a command position (the start of a line or a code span, after `;`, `&&`, `||` or `|`, after `$ ` or "Run", or after `xargs` and its options): `xargs` followed by a manager's name ("This task holds a command this briefing does not read (npm (through xargs)): check what it installs with dependency_check."), and a manager the grammar does not read (gem, bundle, composer, dotnet, nuget, brew, apt, apt-get, pipenv, pdm, rye, conda, mamba, micromamba, pixi) written bare and followed directly by its own install verb ("This task holds a command this briefing does not read (brew): check what it installs with dependency_check."). "Go add a test", "the npm package", "yarn lock", "go up", "use brew to set it up", "For the docs bundle, add hono", "a hidden gem: install dayjs", "Let it brew; install ky" and "users can brew install jq" are no command. A package of such a command is not listed as "NOT CHECKED: 1 more package".
- The near-miss check runs once per distinct word (it ran once per occurrence: 99.7 s of CPU for 199 KB of "require ("), on at most 4000 distinct words a call has not seen, and on none in the last 4 s of the call's budget; every snippet reader is one pass over the task. Measured, not promised: 2.19 s of child CPU at worst on the reviewers' sets, for tasks up to the 200,000-character limit. A task of 199,990 new lines now costs 0.2 to 0.4 s; earlier builds of 6.6.0 took 32.7 s, and 67.8 s with a `not_packages` word (no reader's multi-line pattern lets a blank run across lines now). The published 6.5.1 answered the same task offline in under 0.2 s. A call that runs out of its budget while reading says "This briefing did not finish reading the task within its time budget: split the task and ask for each part." (`review_needed` at least).
- A task with more than 100 names that may be packages, whichever reader found them, is `review_needed` (no longer counted as "1 more package"): "The task holds more than 100 names that may be packages, more than one call can declare: split the task into smaller ones."
- The tool description and the `task` argument ask for the request in the user's words: an agent is not to correct spellings or drop names, since a misspelt package name may be the finding.
- `what_should_i_know` sends no task text to an embedding provider: the recorded decisions and memories it returns, and its check for a conflict with a recorded decision, are ranked on this machine, and with a provider configured `wisdom_recall_note` says that the task text was not sent. 6.5.1 sent the task as written.
- A task is read in time that grows with its length (measured, as above): a word longer than any package name (300 characters) is not read, and a task is read for at most 100 packages (the rest are said NOT CHECKED). 6.5.1 took 89 s on a task of 199,000 characters.

### With the desktop app

- An app database that has not finished setting up (schema version 1, before the app's first migration) is never adopted as the server's own store: it is left byte-identical, the server runs on its own `standalone.db`, and the first answer (`_meta.database_note`), stderr and `--doctor` (a warning) say why. 6.5.1 took such a database for its own, wrote its tables and rows into it, and the five tools that need the app disappeared. An app database set up past that point is read as the app's even when 6.5.1 left its marker table in it.
- The app's dependency rows never lower a severity and never turn a copy the lockfile knows as runtime into dev: a scope the lockfile on disk states is kept, and where the lockfile does not say, only an app row that says runtime is used. 6.5.1 let a stale dev row lower severities, and `dependency_health` counted 3 vulnerable packages where the lockfile gives 6.
- `knowledge_gaps` judges a project's install by its lockfile on disk first, and uses the app's recorded version only where the disk has none for that project. 6.5.1 preferred the app's record.
- A time ahead of this machine's clock by more than 5 minutes is not read as fresh: a feed last fetched "in the future" is stale with the reason, the app's advisory data verified in the future has an unknown age and makes `app_plan_check` `not_comparable`, and a plan generated in the future makes one project's comparison `not_comparable` and the all-projects plan `stale`. 6.5.1 clamped such an age to 0.

### Data folder

- `FOURDA_DB_PATH` naming a database of this server's own format at a path other than its own `standalone.db` is not used, and nothing in it is changed: the server runs on its own store, and `_meta.database_note`, stderr and `--doctor` (a warning) say "Point FOURDA_DB_PATH at the 4DA desktop app's database, or unset it". 6.5.1 used it as its own store.
- `agent_memory` `store` asks a busy database once more before it answers "Failed to store memory: database is locked". The tool answers its own errors, so the server's one retry of a busy database, which acts on an error a tool throws, never saw a lock here: one such answer in 17,595 calls of the 6.5.1 concurrency run on a loaded machine. The quota count and the insert are one statement each, so a write that met a lock stored nothing and is safe to run again. A database still busy on the second try answers as before.
- A `cache.db` whose write lock another process holds no longer makes a tool fail: a statement that meets the lock runs again on an in-memory stand-in, the file is left alone for 30 s, and stderr says so once, with the file's name. A cache statement now waits 1 s for the lock (5 s in 6.5.1, each wait holding the server), an open 250 ms. In 6.5.1 every tool, the memory tools included, answered "database is locked" after about 11 s for as long as the lock lasted.
- A data folder the server cannot write to is found once per process, by creating and removing an empty file there (`.write-check-<pid>-<ms>.tmp`) and asking SQLite to create one (`.write-check-<pid>-<ms>.db`): the server's own store then answers "the data folder <dir> is not writable (<code>)" with the remedy, the cache stays in memory without trying the file, the dependency tools answer at their normal speed, and `--doctor`'s Data folder line fails with the same words. A folder made writable afterwards is used after a restart. 6.5.1 spent about 3 s on every call and answered "Failed to open 4DA database ... unable to open database file", and its `--doctor` passed the Data folder line.
- Several servers started together on a new data folder no longer answer "database is locked" and lose what a call was storing: SQLite refuses the switch to WAL mode at once while another server creates the file, and the open now retries it for up to 5 s, the wait every other statement already has; a lock that never goes is said plainly ("nothing was read or stored: call again"). This was in 6.5.1 too.

### Plugin hook and install

- What the guard hook promises is stated in one place, the contract at the top of `hooks/manifest-edit.mjs`, and it is narrower than what the hook does. Promised: its reading of edits made with the Edit, MultiEdit or Write tool to `package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `go.work`, `pnpm-workspace.yaml` and the package managers' configuration files; the rules for which verdict counts; the guard on the ledger; and what it does when it cannot finish reading a call. Best effort: its reading of shell commands and of requirements files. Every entry below about a command or a requirements file describes what the hook does with the forms it reads, as its tests pin them. Six independent checks in a row each found a spelling that a package manager's own parser accepts and the hook read differently (an abbreviated npm option, a cluster of pip letters ending in one that takes a value, a requirements comment that ends in a backslash); each was fixed, and the reading is stated as best effort because the next such spelling cannot be ruled out. A command the hook recognises as an install and cannot read is still held. See README, The guard hook.
- The guard hook reads a `pnpm-workspace.yaml` override keyed by a selector (`"lodash@<4.17.21": 4.17.21`, what `pnpm audit --fix` writes) or a parent path (`express>lodash`) as the version of the package the key ends in, as it reads `pnpm.overrides` in `package.json`; the `>` of a range (`lodash@>=4.0.0 <4.17.21`) stays in the selector, in both files. 6.5.1 skipped such keys, so a version `dependency_check` had answered `avoid` for went ahead.
- It reads a `catalog:`, `catalogs:` or `overrides:` section with a comment after its key (`catalog: # shared versions`) or a quoted key (`"catalog":`), a catalog entry that is an `npm:` alias as the package and version it names, a file whose lines end in a lone CR (as YAML does), and a section after a byte order mark. 6.5.1 skipped the whole section.
- It reads Bun's catalogs in a workspace root's `package.json`: `workspaces.catalog`, `workspaces.catalogs.<name>`, and the top-level `catalog` and `catalogs.<name>` beside a `workspaces` field (a top-level `catalog` in a `package.json` with no `workspaces` is another tool's field and is not read). 6.5.1 read none of them. A byte order mark before the JSON no longer turns the file into one it could not parse.
- A `pnpm-workspace.yaml` that holds `{` or `}` on a line that is not a `#` comment line (an exact `{}` aside) is not read: an edit that changes any of its non-blank lines is held as could not be read, no verdict releases it, and the denial says how to make the file readable (each flow mapping as block lines, one `name: version` per line; a brace glob as separate entries; a brace in a trailing comment moved to a comment line of its own; any other brace taken out). A re-save, or a change of blank lines only, goes ahead. 6.5.1 did not read flow mappings and let a version in one go ahead.
- An override keyed by a selector, a parent path, a parent it is nested under, or an alias is judged as a target, but no longer counts as declaring that version for the whole tree, in `pnpm-workspace.yaml` and in `package.json` (`pnpm.overrides`, `overrides`, `resolutions`). With `"lodash@<4": 3.10.1` on disk, 6.5.1 let `"lodash": "3.10.1"` through elsewhere with no verdict; that edit is now judged on its own. A plain key still declares its version.
- The hook reads an install after npm's `--option false` (`npm --audit false install x@1`), after uv's global options (`uv -q pip install`), after pip's general options that take a value (`--cert`, `--client-cert`, `--exists-action`, `--use-feature`, `--use-deprecated`, `--resume-retries`) and after pnpm's `--prefix`, `--global-dir`, `--cache-dir` and `--state-dir`. 6.5.1 took the option's value for the command and let the install through.
- A `go get` of a path the ledger has no verdict for says that the path may be a package inside a module, that `dependency_check` reads modules and answers `unknown` for a package path, and to check the module that contains it and name the module in the command (`go get <module>@<version>`). A verdict for a module never releases a longer path. 6.5.1 said only that no verdict was recorded, which no call could change.
- The guard hook lets a command through only on positive evidence. A command goes ahead when no line of it holds a package manager's word (npm, pnpm, Yarn, Bun, pip or `python -m pip`, uv, Poetry, Cargo, Go) followed later on that line by one of its words that can add or move a dependency (install, add, up, update, upgrade, link, get, sync, lock, `npm pkg set`, `go mod edit`), read again with the shell's quote and escape characters taken out, continued lines joined. A line that holds one goes ahead only when every simple command in it that holds a hit is the text of a data program, or is read whole. A data program's words are text when its options are on its own short list, no setting for it stands in the call (only `GIT_AUTHOR_*`, `GIT_COMMITTER_*`, `TZ`, `LANG`, `LC_ALL`, `NO_COLOR`, `FORCE_COLOR` and `CI` may), and its output runs nowhere: echo, printf, cat, the grep family, rg, Select-String, findstr, Set-Content and Add-Content into a file that is no manifest or lockfile, `git commit` / `log` / `show` / `diff` / `status` / `grep` / `tag`, the text options of `gh pr`, `issue`, `release` and `gist`, `node -e` and `python -c` with nothing after the code and not fed from a pipe, and `docker` or `podman` `run` / `exec` / `build`; not sed, awk or make, which can run a command from their script or their line. Read whole means its program and prefixes known, beside a named package only options on that manager's allow list, and every operand one of: a public name with an exact version or a range, judged on its verdict; a name alone or `@latest`, judged on the verdict for `latest`; a requirements file named with `-r`; or a form that names no public release (a path, a local archive, git, a URL on a host that is private by its shape (localhost, a name with no dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a loopback, private or link-local address)). One option that replaces the public index (`-i`, `--index-url`, `--default-index`, `--registry`, Cargo's `--index`), with nothing else naming a source and a host that is private by its shape (localhost, a name with no dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a loopback, private or link-local address), lets the install go ahead unjudged as the project's own source; a package from any other host is judged on the ledger like a registry name, and the denial says how to mark a private name (`FOURDA_PRIVATE_PACKAGES`). 6.5.1 and earlier builds of this release took every host that is not a public registry as private, public mirrors included. 6.5.1 let a command through unless its reader found an install it could read: any `$`, backquote, backslash or heredoc left the whole command unread, and it went ahead.
- Held as not read, beside a named package: every option that is not on that manager's allow list. The list (`NAMED_OPTIONS` in the hook, one reason beside each entry) holds only options that cannot change which release is installed, where it is fetched from or which config is read: placement (`--save-dev`, `-g`, `-w`, `--prefix`), output, `--ignore-scripts`, `--dry-run`, and a few more such as npm's `--omit`, `--no-package-lock`, `--strict-peer-deps` and `--engine-strict`, Yarn's `--ignore-engines` and pip's `--no-cache-dir`, `--no-deps` and `--upgrade`. Everything else is held, an abbreviation (`--offl`) and an unlisted `--no-` form included, and the denial names the option alone ("Run the same command without the option `--before`; if that option takes a value, remove its value too"). Among the held: `--force`, `--package-lock-only`, `--require-hashes`, `go get -u` with a module, an option that can change which release is installed or where it is fetched from (npm, pnpm and Yarn `--offline` and `--prefer-offline`, `--frozen-lockfile`, Yarn's `--immutable` and `--cached`, pip's `--upgrade-strategy`, `--only-binary`, `--platform` and `--python-version`, uv's `--offline`, `--frozen`, `--locked` and `--python-version`, `cargo add --locked`, Go's `-mod`, and more), a constraints or overrides file (`-c`, `--constraint`, `--override`), and `--tag`, `--before`, `--pre`, `--resolution` and uv's `--upgrade` on `uv add`, `uv lock` and `uv sync`. Also held: a manager's own setting as a prefix or made earlier in the call (`npm_config_*`, `PIP_*`, `UV_*`, `POETRY_*`, `YARN_*`, `BUN_CONFIG*`, Cargo's registry and source settings, `GOPROXY`, `GOFLAGS`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOINSECURE`, `GOTOOLCHAIN`), operands a command reads from its input (`xargs`, `-r -`), an alias or a function defined beside a package manager's name, a blank or control character other than space, tab, CR and LF on an install line ("retype it with plain spaces"), a version spec outside its registry's grammar ("write an exact version"), a program, prefix or wrapper the hook does not read (`start`, `mise exec`, `gsudo`, `concurrently`, `git submodule foreach`), a data program with an option off its list or piped into anything else (`| sh`, `| python`), more than three wrappers deep, `sed`, `awk` and `make` with an install on their line, and a line the hook cannot take apart (a variable, a substitution, an escape, a PowerShell here-string, a PowerShell comma list or `--%`). The denial names the first part of the line it did not read, as written, and says "Run the same command without `<that>`" or "with `<that>` written as" the form it reads (an exact version or the name alone, a variable's value written out, an npm placement setting as its option); where no single part can be named (a heredoc, `xargs`) it says to run the install as a plain command of its own. It prints no command the user did not write. Ordinary commands that only mention an install (`echo`, `grep`, `git commit -m`, a heredoc into `tee`, `gh pr review --body`) go ahead.
- A command run through a shell's `-c`, `eval`, `pwsh -Command`, `Invoke-Expression`, `npx`, `bunx`, `pnpx`, `npm exec`, `pnpm exec` or `dlx`, `yarn exec`, `dlx` or `run`, `bun run` or `x`, `uv run`, `uv tool run` or `uvx`, `poetry run`, `pipenv`, `pdm`, `rye`, `pixi` or `hatch run`, `python -m uv` or `poetry`, `node <path>/npm-cli.js` or corepack is read as the command it runs, at most three wrappers deep, and so is one after a prefix (sudo, env, timeout, nice, nohup, time, command, exec, busybox, wsl), a shell keyword, or inside a subshell, a group or a script block. 6.5.1 read this list in part and let the rest through.
- An install that names a package without a version or with `@latest` (also as a version-less `npm:` alias), `pnpm up -L x`, Berry's `yarn up x`, `yarn upgrade x --latest` and a link of a registry name (`npm link x`) write the registry's newest release: each is held until `dependency_check` has answered for that package at `latest` (`to: "latest"`) in the last hour, and goes ahead on `proceed` or `review`. A tool installed from a registry is read as an add (`cargo install x`, `go install x@v`, `yarn global add x`, `uv tool install x`, `poetry self add x`), and so is a tool's own upgrade (`python -m pip install --upgrade pip`, `npm i -g npm`). A dist-tag other than `latest` (`x@next`) or a Go branch is held with "name the version": no call clears a tag. `pnpm up x` and `yarn upgrade x` without `--latest` stay inside the manifest's range and are not read. 6.5.1 let a package without a version through with no verdict, and `cargo install`, `go install`, `yarn global add`, `uv tool install` and `poetry self add` at any version.
- A package confirmed with `public: true` in a `what_should_i_know` call is recorded in the ledger as `dependency_check` records it, so its verdict releases or holds an install the same way; `public: false` records nothing and releases nothing, and the denial says so.
- Any call that names the check ledger (its file name or the data folder's path, normalised) is held unless it is one plain read command alone on its line: an Edit, MultiEdit, Write or NotebookEdit of it, a redirection, `tee`, `Set-Content`, `sed -i`, a copy, a move or a delete. Only the server writes it. The hook now also runs before NotebookEdit. 6.5.1 let an agent write the ledger it reads.
- The two ledger files are read as one snapshot (each stat'ed, read and stat'ed again, at most three times, as the server may be moving one over the other): a ledger still changing holds the call, and so does a ledger file that exists but cannot be read (EACCES, EPERM, a deny-read ACL). A package whose newest ledger line is cut short, dated ahead of the clock or not fully valid has an unknown verdict, so an older `proceed` for it does not let it through.
- When anything goes wrong while the hook reads a call (an error of its own, a worker that stops without an answer, the 5 s wall clock for a payload over 8 KB, a spent read budget), one rule decides on the raw text, where a ledger exists and the guard blocks: it holds every Bash and PowerShell call (the denial says the hook could not finish reading the command, and to run it in smaller parts), every Edit, MultiEdit, Write and NotebookEdit whose path names a manifest or the ledger or cannot be read, and a payload that does not parse; any other call goes ahead. A payload whose stdin is still open after 8 s is judged from the text that arrived when that parses whole, and held by that rule when it does not. 6.5.1 let through a payload that is not JSON, and a call it failed on that wrote no manifest and named no install in plain sight.
- On an Edit, MultiEdit or Write the path is resolved as text first, as Windows opens it (`\` read as `/`, empty and `.` parts dropped, `name/..` resolved, each part's trailing dots and blanks dropped, an NTFS stream suffix such as `::$DATA` taken off), and the file name is matched without regard to case on every platform, so `PACKAGE.JSON`, `Cargo.TOML`, `package.json::$DATA` and `package.json/.` are read as the manifests they are. 6.5.1 let `PACKAGE.JSON` and `package.json::$DATA` through.
- More manifest forms are read: Cargo root dotted keys and root inline dependency tables (also under `[target.'cfg(...)']` and `[workspace]`), the `[dev_dependencies]` and `[build_dependencies]` spellings, a `Cargo.toml` that starts with a byte order mark, a Poetry dependencies inline table, PEP 621 and PEP 735 tables and uv's inline tables, `project` as an inline table at the root, and a requirement continued with a backslash. A TOML escape or a multi-line string in a dependency context is held as not read. In a command, a requirement with more than eight version clauses, one whose extras are over 200 characters and a Poetry constraint whose clauses a blank separates are held as not read. `go install <path>@<version>` is read as `go get` is. 6.5.1 let each of these through without comment.
- `name@<URL>` is the URL: the public registry's own file form (an npm tarball, a PyPI wheel or sdist) is read as that name and version and judged; another form on a public registry host is held as not read; a URL on another host is held as a source the hook cannot judge until the name is recorded private, unless the host is private by its shape (localhost, a name with no dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a loopback, private or link-local address). pip's `--extra-index-url`, `--find-links` and `--no-index` follow the one source rule: the named packages are judged on the ledger, and `--no-index` with only local files reads no index and goes ahead. PowerShell's typographic quotes are read as quotes. A redirection to a quoted target no longer leaves the line unread (`npm i x@1 > "out file.txt"` is judged).
- `FOURDA_GUARD=advise` never denies, the ledger guard included, and its advice after a manifest edit compares the whole file before and after, as a denial reads it: an Edit that changes only the version string is advised on.
- An edit of `go.mod` or `go.work` that adds, changes or removes a `tool`, `exclude`, `ignore` or other directive line the hook does not read is held; only `module`, `retract`, `godebug` and `use` lines go ahead unread (`require`, `replace`, `go` and `toolchain` are read as before). Before, adding `tool golang.org/x/lint/golint` or `exclude rsc.io/quote v1.5.2` went ahead, and the go command then picked a release no one had checked. The denial says what to do instead: for `tool`, add the module with a checked `require <module> <version>` first; for `exclude`, name the exact version to move to in `require`.
- A dependency entry counts as unchanged only when its whole declaration is unchanged: an edit that keeps the version but drops or changes its condition or source (a PEP 508 marker or extra, a Poetry `python`, `markers`, `platform` or `optional` key, a Cargo `path` key, a `[patch]`, `[replace]` or `[tool.uv.sources]` entry for the name) is judged again. Before, `"django==3.0 ; python_version < '3.8'"` edited to `"django==3.0"` went ahead with an `avoid` on record.
- An Edit or MultiEdit of a manifest or configuration file whose steps do not each have a string `old_string` and `new_string`, or whose `edits` is not a list, is held as not read. Before, such an edit went ahead unread.
- The ledger guard also holds a command that names the ledger file by its 8.3 short form (`CHECK-~1.JSO`), as it already did for the data folder's (`4DA-MC~1`).
- An `.npmrc` `audit` line, added, changed or removed, goes ahead (it changes no release), and a `pnpm-workspace.yaml` whose top-level `packages:` value is a list of quoted strings (`packages: []`, `packages: ['pk/*']`) is read instead of holding every edit.
- Round 38: the guard hook judges the `dependencies` of `[tool.hatch.build]`, of its targets and of its build hooks, and `[tool.hatch.env] requires`, as it judges `build-system.requires`; before, `tool.hatch.build` was on its list of settings that install nothing, so `pip wheel .` could install a version `dependency_check` had answered `avoid` for. The other entries of that list were checked against each tool's documented keys: Hatch's and pdm-backend's build tables are now exact keys, and `require-runtime-dependencies`, a custom build hook or target, pdm's `run-setuptools` and an installer variable in Hatch's `env-vars` are held when an edit adds or changes them.
- Round 38: a quoted TOML key that holds a dot is one key everywhere, inside an inline table too: `target = { 'cfg(target_feature = "sse4.1")' = { dependencies = { .. } } }`, `dependency-groups = { "lint.extra" = [..] }`, a Poetry `"jaraco.classes"` in an inline table and a uv `sources = { "six.path" = "../six" }` were cut at the dot, so a dependency went unjudged or a requirement was taken for the project's own.
- Round 38: `Cargo.toml` and `pyproject.toml` are read as Python's tomllib reads TOML, and the hook's own reader must give the same tree, or the edit is held: a control character in a string or a comment, `[x]` and then `[[x]]`, a key used as a table and as a value, and a number outside TOML's grammar are held, and a `pyproject.toml` that starts with a byte order mark is held (pip cannot read one; a `Cargo.toml` with one is read, as cargo reads it).
- Round 38: in `pnpm-workspace.yaml` and `.yarnrc.yml` a quoted value or key is read only when its quote character does not occur inside it and nothing but a comment follows it; `semver: '7.6.3'' || 7.5.1'` was read as 7.6.3 while pnpm reads `7.6.3' || 7.5.1`. A version value YAML reads as another text or as no string (`1.0`, `010`, `null`), and a key YAML reads as no string or that holds a colon or a `#`, are held too.
- Round 38: in `go.mod` and `go.work` a version shorter than `v1.2.3` is held (the go command reads `v1.2` as `v1.2.0`), and so is a module replaced twice.
- Round 38: a `go` line written in a new `go.mod`, or added to one that had none, goes ahead, and the contract now states it as a limit: a version above the installed Go makes the go command download that toolchain unchecked. Raising an existing `go` line and adding or changing a `toolchain` line stay held.
- Round 38: denials repeat a `package.json` key, a `go.mod` module path and the other pieces of a call they quote with control characters made spaces and at most the bounded length, never a cut JSON escape.
- Round 38: `bench/hook-diff` holds four differential harnesses that generate documents from a fixed seed and compare the hook's reading with the real parser's (Python's tomllib, pnpm's own YAML parser, JSON.parse, `go mod edit -json`); a test replays their recorded answers, so CI holds the hook to zero disagreements without those tools.
- Round 39: in `pyproject.toml` a `[tool.<name>]` table the guard hook does not read is held when an edit adds, changes or removes a key under it; before, only the resolvers' own tables were read, so a `[tool.scikit-build]` `build.requires = ["idna==2.5"]`, which pip installs to build the project, went ahead unjudged. The resolvers' tables (Poetry, uv, pdm, Hatch, flit, setuptools, and now rye and pixi) are read as before; the tables of linters, formatters, type checkers, test runners, coverage, changelog and version tools (`PY_INERT_TOOLS`) go ahead, except a key whose value is a command (pylint's `init-hook`, commitizen's and bump-my-version's hooks); a hold of such a table says the hook does not read it and that you can make the edit yourself.
- Round 39: other places where the hook let through something it does not read are held when an edit adds, changes or removes them: a top-level `pyproject.toml` table other than `project`, `build-system`, `dependency-groups` and `tool`, and a `[project]` or `[build-system]` key the standards do not define (`backend-path` included); a top-level `Cargo.toml` key outside cargo's schema, and `package.build`; a `package.json` script a package manager runs when it installs the project (`preinstall`, `install`, `postinstall`, `prepare`, ...), `devEngines.runtime`, and a key pnpm does not read in a `packageExtensions` entry or the `workspaces` field; a Poetry dependency, uv source or pixi entry key its tool does not document; a scalar where `pnpm-workspace.yaml`'s `catalogs` holds a catalog; text after a `go.mod` require or replace. A resolver setting an edit removes is held as one it adds. The notes of `hooks/manifest-edit.mjs` list every place where something unknown still goes ahead, and why.
- Round 39: every variable in a Hatch environment's `env-vars` is held when it changes, not only `PIP_*`, `UV_*` and `HATCH_*`: `HTTPS_PROXY`, `SSL_CERT_FILE` or `APPDATA` there change what pip in that environment fetches just as well (this corrects the round 38 entry above).
- Round 39: a Write of a manifest or a configuration file at a path the hook cannot place for certain is held: a drive-relative path such as `Q:.npmrc` (on any drive, the call's own too) was compared with an empty file, so a Write that dropped a `registry=` line went ahead; a Write over a folder of that name, or over a file the hook cannot read, is held too.
- Round 39: `go.mod`'s `go` line is compared in the go command's own order, so `go 1.24` to `go 1.24rc1` is held as a raise; a lowered `go` line goes ahead, as the contract now states.
- Round 39: a changed `Cargo.toml` `[replace]` key (`"zz:1.0.0"` to `"zz:9.9.9"`) judges that crate's entries again.
- Round 39: a Poetry group's `optional` key and `.cargo/config.toml`'s `[net] retry` go ahead: neither changes which release installs.
- Round 40: a key `__proto__`, `constructor` or `prototype`, at any depth and however it is escaped (`"__proto__"`), in `package.json`, `pnpm-workspace.yaml`, `.npmrc`, `.yarnrc`, `.yarnrc.yml` or `bunfig.toml` holds the edit, and the denial names the key. pnpm reads a `package.json` key `__proto__` as the object's prototype and installed the `dependencies` under it, while the guard read one unknown key and let the edit through.
- Round 40: pdm's `[tool.pdm.build] editable-backend`, Hatch's `dev-mode-exact` (on `[tool.hatch.build]` and on a build target), and uv's `[tool.uv] package` and `python-preference` (and `python-preference` in `uv.toml`) are held when an edit adds, changes or removes them: with them pip installs `editables`, uv builds the project with a backend it fetches (setuptools where there is no `[build-system]`), or uv downloads a CPython build, and before they went ahead as inert. `[tool.uv.workspace]` still goes ahead; the contract now says that its members are installed from their own manifests as they stand.
- Round 40: removing or changing an entry of `overrides`, `resolutions` or `pnpm.overrides` in `package.json`, or of `overrides` in `pnpm-workspace.yaml`, that points a name at a local folder, a workspace member, git or another source of the project's own judges that name's entries in the same file again, as a removed Cargo `[patch]`, Go `replace` or uv source already did; the same holds for a uv `override-dependencies` or `constraint-dependencies` item that points at a local file and for a pixi path, git or url source. Before, removing `"lodash": "link:./vendor/lodash"` from `pnpm.overrides` went ahead and pnpm then installed the registry release the file declared.
- Round 40: removing or changing a `go.work` `use` line, or changing a `go.mod` `module` line, is held: the go command then fetches that module from the module proxy wherever something requires it. Adding a `use` line, and the `module` line of a new `go.mod`, still go ahead.
- Round 40: a ledger line dated in the future holds that package until its time comes, also when an older `proceed` follows it in the file.
- Round 40: a `Cargo.toml` `[features]` item that turns on a dependency's feature (`nopanic = ["itoa/no-panic"]`, which brought five more crates into Cargo.lock) is part of that dependency's declaration, so adding or changing it judges the dependency again.
- Round 40: `bench/hook-diff/inert-oracle.mjs` runs pip, uv, cargo, npm and pnpm with and without each key the guard treats as inert and compares the distributions they fetch; a test holds every inert `pyproject.toml` key to a recorded "equal" run, so a key added to the list later without a run fails CI.
- Round 41: in `pyproject.toml`, `[project] dynamic` is read as a list of field names: adding or removing `dependencies` or `optional-dependencies` in it is held, and so is a name that is not a metadata field and a value that is not a list of strings. Before, `dependencies = ["six==1.16.0"]` replaced by `dynamic = ["dependencies"]` went ahead, and pip and uv then installed `requests==2.19.0`, which `dependency_check` had answered `avoid` for, from a `setup.py` the guard never read (Poetry did the same from `[tool.poetry.dependencies]`). `dynamic = ["version"]` and the other metadata fields (readme, description, classifiers and the rest) go ahead.
- Round 41: an edit of `pyproject.toml` that only removes is held when a current build backend or Poetry would then take the project's requirements from another file or table: the `[project]` table removed (setuptools 84.2.1 then read `setup.py` or `setup.cfg`), `[project]` left naming no requirement in a file whose `[tool.poetry.dependencies]` names some (Poetry 2.5.2 and poetry-core 2.5.0 then took that table's requirements), a `dependencies` or `optional-dependencies` field removed from `[tool.setuptools.dynamic]` or its file list emptied (setuptools then took `setup.py`'s), and the `build-backend` of an existing `[build-system]` table changed or removed (with setuptools and poetry-core both required, switching to poetry-core made pip and uv take `[tool.poetry.dependencies]`). The denial says that the build backend will then take the requirements from a file or table the guard does not judge with that edit, and that you can make the edit yourself. `bench/hook-diff/source-oracle.mjs` ran pip, uv and Poetry on setuptools, setup.cfg, Poetry, Hatchling, flit and pdm-backend projects for each such edit (162 rows), and a test replays the guard's answer for every row. Removing one dependency, emptying the list in a project without a Poetry table, removing an optional-dependencies group or table, and adding a `[project]` or `[build-system]` table to a file of tool configuration go ahead.
- Round 41: a readme, version or description file named in `[tool.setuptools.dynamic]` is no longer read as a requirements file (a `readme = { file = ["README.md"] }` there was held), and a requirements file named there through an inline `[tool]` table (`setuptools = { dynamic = { ... } }`, or a top-level `tool = { ... }`) is read; before, an avoided release in such a file went ahead.
- Round 41: a key that names a workspace's member folders goes ahead, and the contract now says so for every kind (`workspaces` in `package.json`, `packages` in `pnpm-workspace.yaml`, Cargo's `workspace.members`, `default-members` and `exclude`, a `use` line added to `go.work`, `[tool.uv.workspace]`): the members' own manifests are installed as they stand. It also states two more limits: taking a member folder off `workspaces` can make a sibling fetch that package from the registry (npm 10.9.2 locked `is-number` 7.0.0), and an older backend release can keep requirements another file gives after an edit that only removes some (setuptools 68.2.2 and earlier keep `setup.py`'s `install_requires` when the `dependencies` key is removed; 69.0.0 and later drop them).
- Round 41: removing a package from one `package.json` dependency section while another section still declares it, or removing or changing one of two `go.mod` `require` lines of a module, judges the declaration that stays as if added; before, removing `devDependencies` `is-number` 6.0.0 beside `dependencies` 7.0.0 went ahead with an `avoid` on record for 7.0.0, and npm 10.9.2 and Bun 1.3.14 then locked 7.0.0.
- Round 42: removing or changing an override, a resolution, a `pnpm.overrides` or `pnpm-workspace.yaml` override, a `go.mod` `replace` or a uv `override-dependencies` or `constraint-dependencies` entry of a package the file declares judges that package's staying declarations as if added, whatever version the mapping pointed at; before, removing `pnpm.overrides` `minimist: 1.2.8` went ahead and pnpm 10.34.6 locked the declared 1.2.5 unchecked.
- Round 42: removing a peer's `optional: true` from `peerDependenciesMeta` judges its `peerDependencies` entry (npm 10.9.2 then installs it). Round 43: any value npm reads as true (`"true"`, `1`) counts as optional, and a value other than `true` after the edit counts as not optional (Bun 1.3.14 installs the peer for `"true"`).
- Round 43: removing or changing a `pnpm-workspace.yaml` `overrides` section written on one line (`overrides: { minimist: 1.2.8 }`) is held as not read; before, the guard read that line as no section, the edit went ahead, and pnpm 10.34.6 locked the catalog's minimist 1.2.5. Removing a `go.mod` `replace` whose left side names a version the file does not require (`v1.4.0 =>` beside `require v1.5.0`) no longer judges the `require` line, since the go command applies such a replace only to that version.
- Round 42: a `[dependency-groups]` `include-group` item is read as the included group's entries (uv 0.6.8 installs them with the including group); an include of a group the file does not declare, or a cycle, is held.
- Round 42: removing `python-downloads = "never"` (or `"manual"`) or `managed = false` from `[tool.uv]`, or changing it to another value, is held: without them uv 0.6.8 downloaded CPython 3.11.11 for a project that needed it. Adding those values, and the defaults `managed = true` and `python-downloads = "automatic"`, go ahead; in `uv.toml` any change of the two keys is held.
- Round 41: an Edit of a configuration file is matched as one of a manifest is, so an old text with LF line ends finds its place in a CRLF `.npmrc`, `uv.toml` or `pip.conf` instead of the edit being held as not read; and an `.npmrc` credential key for a registry with a port (`//localhost:4873/:_authToken`) goes ahead as the same key without the port does.

### HTTP mode

- Only `localhost`, `::1` and an IPv4 address in 127.0.0.0/8 are loopback. `--host 127.evil.example` is a host name, so it now needs `MCP_AUTH_SECRET` and every request a token; 6.5.1 read any `--host` starting with `127.` as loopback and required no authentication there.
- Each token segment must be base64url (`A-Z`, `a-z`, `0-9`, `-`, `_`, no padding) and the signature its canonical spelling. 6.5.1 decoded junk after a valid signature away and accepted the token.
- A token whose header `alg` or `typ` is refused is logged with that value JSON-quoted and at most 40 characters long, so a newline in it cannot forge a line of the server's log; a value that is not a string is refused with 401. 6.5.1 printed the value raw before the signature was checked, and a header `{"alg":{"toString":1}}` answered 500.
- `--http` reads the version of the `@hono/node-server` copy that `@modelcontextprotocol/node` will load, and refuses to start when it is below 2.1.6 (every 1.x release and every 2.x release below 2.1.6 has a known advisory): the message names the version, says the folder the server was installed into already held that older copy and npm kept it, and gives the ways out (run the server with npx, or install `@hono/node-server@^2.1.6` in that folder). A fresh install resolves a clean release; nothing this package declares changes which copy is loaded where an older one is already installed. A version that cannot be read is not a refusal. The stdio server never loads it. 6.5.1 served HTTP through whatever copy the folder held.

### Setup and the command line

- `--setup` and `--setup --update` say which release each Claude Code `4da` server runs (user, local and project scope, and the 4DA plugin) and, for another release, print `claude mcp remove 4da -s <scope>` and the matching `claude mcp add`; a plugin user is told that the plugin provides the server and how it updates (a `claude plugin update` command only for plain plugin and marketplace names, Claude Code's `/plugin` menu otherwise), never to add a second server. Setup still edits none of Claude Code's files. 6.5.1 printed "Already configured" for any Claude Code `4da` entry, whatever release it pinned.
- A config that holds any key twice, at any depth, is left untouched, the key is named, and the exit code is 1. In 6.5.1 a duplicated `args` in the `4da` entry made `--update` rewrite the first copy while editors read the last, and setup printed "Written".
- A config that is a symbolic link is written where the link points, link by link, and created there when the file does not exist yet but its folder does (otherwise it is not written, and setup says why); a hard-linked config is written in place after its backup, so every name keeps the new content. Setup says which it did, and removes a `<config>.4da-<pid>.tmp` that a run stopped mid-write left, once that process is gone. 6.5.1 replaced a link to a file not made yet by a plain file with no backup, and gave a hard-linked config a new file.
- With no usable SQLite driver, the message gives each driver's whole cause, then one remedy in words: a Node.js line with the built-in driver (22.13 or later, 23.4 or later), or reinstalling the package with the Node.js that runs it. It prints no command that runs a third-party package. 6.5.1 told users to run `npx clear-npx-cache`, printed its remedy twice and cut the cause short.
- Below Node.js 22 the server stops before anything else loads, with "[4DA] Node.js 22 or newer is needed; this is Node.js <version>. Install Node.js 22.13 or later (its built-in SQLite driver needs nothing built), then start the server again." and exit code 1, when serving and for `--doctor`, `--setup` and `--http`; `--version` and `--help` still answer. 6.5.1 started and served on Node.js 20 with no word of its own (npm's engine warning is hidden by MCP clients).
- `--doctor` prints colour only on a terminal, and never with `NO_COLOR` set. A UTF-8 byte order mark before the first message on stdin is dropped (one, at the start of the stream only); in 6.5.1 it made `initialize` fail with -32700. `--help` names what `--doctor` checks.

### Performance

- `cargo tree` runs as a child process the server never waits on synchronously: a scan waits for it at most 5 s (less in a call with little time left) while other calls are answered, and without its answer every crate is counted and the scan says "Not platform-filtered". A `cargo tree` stopped at that bound keeps new ones from starting for a minute (each would wait on the same lock), and closing stdin ends it at once. 6.5.1 ran it synchronously for up to 30 s while another cargo held the package cache, and every call of the server waited.
- Each `package-lock.json` is parsed once per resolution, and every pass over a lockfile's entries pauses every 2,048 entries, so other calls are answered while very large lockfiles are read; the directories of a dependency's sources are judged once each. A tool call waits for the project's first read no longer than its own time budget: past it the call answers "NOT CHECKED: this project's lockfiles (<size> of lockfiles in <n> projects) were still being read when this call's 20 s ran out ... call again in a minute", and the read goes on. In 6.5.1 the first call on 20 lockfiles of 62 MB took over a minute.

### Tests and gates

- A CI run whose only failures are jobs that never got a runner (cancelled with no runner and no step, in practice macOS install smokes: three times on 2026-11-24) is run again by `rerun-unstarted.yml`, at most twice; a job that ran a step and failed is left for a person. The release workflow's "CI passed on the tagged commit" check now looks again for two minutes before it believes a failure, so such a re-run no longer stops a release.
- The guard hook's timing rows are judged on the hook's own CPU time when the wall clock is over its bound: a row passes inside 500 ms of wall clock (1,000 ms for the two rows that read 8 MB of ledger), or with the hook's CPU time inside twice that. The wall-clock bound failed twice on loaded CI runners with nothing wrong in the hook (1,095 ms, then 1,418 ms, against 1,000), the second time through a bound scaled by how long a trivial call took at that moment. With 32 busy processes on 16 cores a ledger row went from 390 ms to 4,600 ms of wall clock and from 450 ms to 660 ms of CPU time; all 91 tests of that file passed under that load, and failed when the hook was made to burn 2.5 s. The inputs these rows were written for took 1.5 s to 21 s.

### Changed behaviour

- `what_should_i_know` called without `packages` answers `confirmation_needed` (or `human_only`), never `safe_to_delegate`, and a name it does not look up waits in `task_packages.to_confirm` instead of being looked up by the briefing. In 6.5.1 "npm install lodahs" was looked up by the briefing itself and answered `human_only`; now the first call answers `confirmation_needed` with lodahs in `to_confirm`, and the call that declares it `public: true` checks it and answers `human_only`. A caller that stops at the first answer, or reads `review_needed` as the worst level short of `human_only`, must follow `task_packages.next_step` and handle `confirmation_needed`. A private dependency of one ecosystem is no longer looked up under another manager's name. crossenv, event-stream and node-ipc, names with a known malicious release, are still looked up and judged on a bare call.
- A dependency the project has that its own public registry does not know (a private package with no registry configuration) is no longer looked up on the other ecosystems' registries when a task names it. In 6.5.1, with `zqx_tools` in `requirements.txt` and pypi.org answering not found, "add zqx_tools", "use zqx_tools for parsing" and "npm install zqx_tools" sent `zqx_tools` to registry.npmjs.org and crates.io as well; now nothing is looked up in an ecosystem other than the one that let the name through. Set `FOURDA_PRIVATE_PACKAGES` to keep such a name from its own registry too.
- More answers say NOT CHECKED: `dependency_check` for an item whose clean OSV.dev batch answer the package's own advisory list could not confirm, and when no item could be checked; `vulnerability_scan` with a lockfile read only in part (older than its manifest, cut short, entries skipped), a refused include or a conflicting lockfile, which now leads the answer with `total_vulnerable_packages` and `by_severity` null and the counts under `found_in_checked_dependencies`; `dependency_health`, which withholds its score there (`healthScore: null`, `withheldReason: "lockfile_partial"`); the briefing, the plan and the health answer after a directory walk that was cut short; and `upgrade_planner` with `project_path: "*"` and no readable app plan (`vulnerabilityDataAvailable: false`, `allProjects.covered: false`). Lockfiles older than their manifest are now found for Ruby, PHP, Pipfile, Poetry and PDM, so projects that read as complete in 6.5.1 can now read as PARTIAL.
- `upgrade_planner` gives words instead of a command, leaves the step out of `run_order` and does not count the row as fixed in more cases: a check before the step that could not finish, a `cargo add` whose old and new lines link one native library, a uv target that requires the project itself at another version, a uv pin that installs an affected release on the project's lowest supported Python, a Yarn Berry dependency or optional dependency that is also a peer, a pnpm or Berry copy another package keeps that the refresh cannot reach, and a target that clears none of the row's advisories. A plan that 6.5.1 offered as one script can now leave more of the work as named hand steps. Its uv upgrades of one lockfile are one `uv lock`, and `cargo --precise` steps can carry a pre-update joined with `&&`.
- `dependency_check` refuses, with `not_checked: "input"` and nothing sent: a PyPI, crates.io or Go package that is no name its registry can have (a path, a URL, a git source, a requirement line); `name[extras]` for PyPI; `name@version` as an npm package (the version goes in `to`); and an item with a field other than `ecosystem`, `package`, `to` and `from`. 6.5.1 looked the first three up and ignored the extra field.
- `dependency_check`'s `_meta.osv_cached` is true far more often on a warm cache (an advisory list is kept 6 hours), and an item can carry `advisory_data_age_minutes`; a Go module path with upper-case letters can now be `review` (`module_path_case`) or `unknown` where 6.5.1 said `proceed`.
- A directory whose name holds a character a shell reads as code gets words instead of commands, in `upgrade_planner` (`commands`, `run_order`, `dir`) and in `vulnerability_scan`'s fix commands. The refused characters are `$`, the backquote, `"`, `'`, the curly quotes U+2018 to U+201F, `\`, `%`, `!`, `;`, `&`, `|`, `<`, `>`, `(`, `)`, `{`, `}`, `*`, `?`, `[`, `]`, `^`, `:` after a drive letter, control, format and invisible characters, and any space other than U+0020; `-`, a Unicode dash, `~` and `#` at the start; and a bare `@name`. A project under `Program Files (x86)`, `web (old)` or `web[1]` now gets no command for that directory.
- `FOURDA_DB_PATH` naming a database of this server's own format at a path other than its own `standalone.db` is no longer used: the server runs on its own store, with a note. Point it at the desktop app's database, or unset it.
- The desktop app's dependency rows no longer lower a severity or mark a copy dev that the lockfile on disk does not; scores and vulnerable counts that the app's rows lowered in 6.5.1 go back up to what the lockfile says.
- The guard hook holds every change to a `pnpm-workspace.yaml` in which any line is not plain (a `key:` header, a `- 'entry'` item, or `key: value` with a plain or simply quoted value), a quote-style or comment change included, until the file is rewritten as plain `name: version` lines, and a change under a top-level key that is neither read (catalog, catalogs, overrides, packageExtensions, configDependencies) nor known to install nothing; it now reads pnpm's `packageExtensions` (in `pnpm-workspace.yaml` and in `package.json`) as declarations, selector and parent-path overrides, catalog sections after a comment or under a quoted key, `npm:` alias entries and Bun catalogs beside `workspaces`, so a version in those places now needs a verdict; a selector, parent-path, nested or alias override (in `package.json` as well) no longer counts as declaring the version elsewhere; and a `go get` of a package path is denied with the advice to name its module.
- The guard hook holds what it cannot read whole where 6.5.1 let it through: `cd "$HOME/app" && npm i x@1` (the denial says to write `$HOME` out), `npm i x@1 --before 2020-01-01` ("Run the same command without the option `--before`; if that option takes a value, remove its value too"), `npm_config_registry=... npm i x@1`, `echo x | xargs npm i`, `sed`, `awk` or `make` with an install on their line, a PowerShell comma list. It holds a package named without a version, a tool install from a registry and a tool's own upgrade until there is a verdict for `latest` or the version named. It holds every Bash and PowerShell call, and every edit of a manifest or the ledger, when it fails or runs out of time, and a payload that does not parse. It holds any call that names the check ledger, other than one plain read command. Each denial says what to do. `FOURDA_GUARD=advise` still never denies. Beside a server older than 6.5.0, which starts no ledger, only a call that names the check ledger is held.
- HTTP mode: a `--host` that is a name starting with `127.` is no longer loopback, so it is refused without `MCP_AUTH_SECRET` and requires a token on every request; a token with any character outside base64url in a segment, padding included, or a non-canonical signature is refused with 401.
- `--http` refuses to start beside an `@hono/node-server` below 2.1.6 (see HTTP mode), and below Node.js 22 the server does not start at all.
- `--setup` exits 1 and writes nothing to a config that holds any key twice, where 6.5.1 wrote it with exit 0 (or printed "Written" while editors kept the old pin); a symbolically linked config is now written where the link points.
- A cache statement waits 1 s for another process's lock (5 s in 6.5.1), then the cache runs in memory for 30 s; a data folder found unwritable stays so until the server restarts; a `cargo tree` slower than 5 s means no platform filter on that scan ("Not platform-filtered"), and no new `cargo tree` for a minute after one is stopped at that bound; and a first call on a project whose lockfiles are still being read can answer the still-reading NOT CHECKED error (`isError`) instead of waiting past its budget.

### Known limits

- A version changed only in the manifest while the lockfile still holds the old one is not detected, in any format: `package.json` declaring `"ms": "2.1.3"` beside a `package-lock.json` that installs 2.1.2 scans 2.1.2 as complete, and so does a `Pipfile` pin beside an older `Pipfile.lock`. A dependency added to the manifest is detected; reinstall after editing a version by hand.
- A transitive package dropped from a `Pipfile.lock` cannot be detected: the file records no dependency graph, so a lock that lists `requests` without what `requests` needs reads as complete.
- The briefing reads commands of npm, pnpm, yarn, bun, pip, pipx, uv, poetry, cargo and go in English task text, by the grammar above; a command with an option off its manager's list is said not read whole (`review_needed` at most). A command of pipenv, pdm, rye, hatch, conda, mamba or pixi is named as a package manager the briefing does not read, and `xargs` before a manager or such a manager with its own install verb (`gem install`, `brew install`, `apt-get install`) is said as a command the briefing does not read (`review_needed` at most); what any of them installs is covered only by your declaration, and a listed name with no install verb after it (`ni x`, `nci`, "use brew") holds nothing. The cost: a task that writes such a command at a command position, even as advice ("run brew install jq first"), holds `review_needed`; written in the middle of a sentence ("users can brew install jq") it holds nothing. A word after "and" in an adding verb's list is a prose candidate ("Add zod and ship on Friday" offers ship, so that "add zod and valibot" offers valibot); putting it in `not_packages` settles it.
- Outside the scan, so not read: a malware copy in node_modules that no lockfile lists, a copy on disk that is not a direct npm dependency of a folder holding a lockfile and its own node_modules, a go.sum line that go.mod does not require, and a `-c` constraints file.
- The briefing reads candidate names from the task text in their plain forms only (commands the grammar reads, manifest snippets, a word after an adding verb), and in English. It does not read a package a task only bumps or swaps out when the project does not have it ("bump typescript to 5.6" in a project without typescript; moment in "swap moment for dayjs"), nor a noun after a preposition ("set up tests with jsdom"): such a package is covered only by the caller's declaration, which is why a call without `packages` never ends complete.
- A word in `to_confirm` is whatever the task wrote where a package name would be: a credential that looks like an ordinary word (a bare operand such as `npm install lodash pwzqx234 typescript`, or "add Zqx2026! as the admin password", which offers zqx2026) can be listed there, since the briefing cannot tell it from a package name. Nothing about it is sent unless the caller declares it `public: true`; `caution` marks a word the task calls a key, a secret, a password or a token, and it is a help, never a gate.
- A setting is read as a package name, and offered in `to_confirm` (by its name, with no version), when its value is shaped like a version (`db_password==88419273`) or its name does not end in one of the listed words (`db_pass==4417`). It is never looked up unless the caller declares it `public: true`.
- A private registry named in prose rather than by a source word the briefing reads ("point npm at https://npm.acme.internal") is not read as one: declaring a package of the task `public: true` sends its name to the public registry. Declare such a package `public: false`.
- Marking an installed dependency `public: false`, or listing it in `not_packages`, keeps the briefing from looking it up for the task; this project's own vulnerability scan, which every dependency tool runs, still sends that installed dependency's name, as for every package no private rule covers. To keep it off the public registries, name it in `FOURDA_PRIVATE_PACKAGES` or configure its private registry (an `.npmrc` scope, a pip index, `GOPRIVATE`). For a name the project does not have installed, `public: false` and `not_packages` keep it from being sent by any tool of this server.
- The guard hook reads a `pnpm-workspace.yaml` only when every line of it is plain. A file with a value that carries an anchor (`lodash: &v 4.17.20`) or a tag (`lodash: !!str 4.17.20`), a value on the line after its key, a block scalar (`lodash: >-`), a merge key (`<<: *base`), an explicit key (`? lodash`) or an unquoted `{` or `}` is held on every change, a change of quote style or of a comment line included, until it is rewritten as plain `name: version` lines. A declaration that bounds nothing by its meaning (`*`, `""`, `x`, `x.x`, `*.*`, `=*`, `^*`, `v*`, any `||` alternative that is empty or only wildcards, a name alone in a requirements file or a pyproject array, the same wildcards in Poetry and in every Cargo form (`"x"`, `{ version = "x" }`, `[dependencies.x]`, target and workspace tables)) needs an answer for `latest`; a dist-tag other than `latest` is held until it names a version. The ledger guard names the ledger file and the data folder it is in, not a folder above it. `package.yaml` and `package.json5`, which pnpm reads as manifests, are held with the advice to write the manifest as `package.json`, whatever their spelling (`package.yaml::$DATA`, a trailing dot or space); a NotebookEdit of any manifest is held with the advice to use Edit or Write. A `go.work` is read for its `replace` directives as `go.mod` is. A URL dependency in any manifest (a `package.json` value, `name @ URL` in any pyproject array or a requirements file, a `[tool.uv.sources]` or Poetry `url`) follows one rule: a public registry's own file is read as that name and version and judged, a host private by its shape goes ahead, and any other host is held as a source the hook cannot judge until the name is recorded private. In `go.mod` and `go.work`, `latest` needs an answer for latest, and a branch, `upgrade`, `patch` or a comparison is held until the exact version is named. A range of exclusions only (`!=1.0`) counts as latest. Index, registry and source options follow one rule: exactly one option that replaces the public index (`--registry`, `-i`, `--index-url`, `--default-index`, Cargo's `--index`) on a host private by its shape (localhost, a name with no dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a loopback, private or link-local address) goes ahead unjudged as the project's own source; `--no-index` with only local or private `--find-links` goes ahead (no index is read); in every other case and combination (`--extra-index-url`, uv's `--index`, two sources, a registry on any other host) the named packages are judged on the ledger: a proceed or review for the release named, or a private record, lets the install through, and the denial says how to mark a private name (`FOURDA_PRIVATE_PACKAGES`). A denial for such an option never says to leave it out. A URL operand follows the same URL rule as a manifest value, whatever stands before it (`name@URL`, `alias@npm:URL`, `name @ URL`): a registry's own file (any letter case, with or without the default port, a percent-encoded scope, a query or fragment) is that name and version and is judged; a git or `file:` URL, or a host private by its shape, goes ahead; any other URL is held. An archive is local only when it has no scheme. A `file:` location in `--find-links` or an index option is local. A UNC path (`//host/share`, `\hostshare`) or a `file://host/` URL follows the host rule. Overrides, resolutions, catalogs, `[patch]` and workspace pins in the project can make the manager install another release than the one the command names; the hook judges those entries when they are edited, not when a command meets them. After a Bash or PowerShell command in which a package manager ran an install, add, update, sync or ci, package named or not (`npm ci`, `pnpm install --frozen-lockfile`, `yarn`, `pip install -r`, `uv sync`, `poetry install`, `cargo fetch`, `cargo build` / `b`, `cargo run` / `r`, `cargo test` / `t`, `go mod download`), also when npx, bunx or pnpx runs the manager, with or without a version (`npx pnpm@9 install`), and after `npm`, `pnpm`, `yarn` or `bun link`, the hook adds one line of advice, never a denial: "The package manager decides the releases actually installed. Run vulnerability_scan to check them."
- A package named without a version is judged at the registry's newest release. As a further guard, with npm, pnpm, Yarn, Bun, `uv add`, `poetry add` and `cargo add` a name alone is held, with the version to name in the manager's syntax (`x@1.2.3`, `x==1.2.3`), when the hook sees a reason the manager may pick another release: a change of folder before it that the hook does not follow (popd, `cd ~`, `cd -`, a folder that does not exist, a cd after `&&` or `||` or in a pipeline, a drive change, a wrapper or prefix with a directory option such as `pwsh -WorkingDirectory`, `pnpm -C … exec`, `uv --directory … run`, `env -C`, or a directory option given twice); a workspace option (`-w`, `--workspace`, `--filter`, `-F`, `-r`, `-p`, `--package`, `yarn workspace`); a workspace root at that folder or up to 12 above (`pnpm-workspace.yaml`, `lerna.json`, `nx.json`, `rush.json`, a `package.json` with `workspaces`, a `pyproject.toml` or `Cargo.toml` that mentions `workspace`, a `go.work`); or a project file there or above that mentions the name. The same guard holds a range (`x@^1`, `'x>=2'`), with "name the exact version". So every name alone inside a workspace is held until the version is named. This guard is not a guarantee: see the limits below. `bun update x` is read as an add of x. With npm, pnpm, Yarn and Bun, `x@latest` is judged at the newest release even beside a declared version, which those managers replace. Not checked: a range is judged as the release its verdict was recorded for; a lockfile or an installed copy that already holds another release in that range is kept by pnpm, Bun, uv, Cargo and pip (npm and Yarn 1 moved to the newest): that release is not checked. Name the exact version, or run `vulnerability_scan` after the install (the advice line says so); and a name alone can install a release the project already pins where the hook does not look: a folder reached in a way it does not follow (a wrapper's directory option it does not know, a cd that did not run, a directory set in config, a function, alias or script), a workspace root it does not recognise, a sibling member, a lockfile; the manager then keeps or reuses that release. A name alone judged at the newest may also install a release published after the verdict was recorded (within the hour a `latest` verdict is honoured), which is not checked; it may also install the newest that fits this Node, Python or Rust (`engines`, `requires-python`, `rust-version`), the release `latest` names when it is not the highest, or the copy pip finds installed. After an install the advice line recognises, it says to run `vulnerability_scan`, which reads the releases actually installed. Not seen either: a change of folder the hook cannot see: a shell function or alias named `cd`, a profile or a script sourced in an earlier call, a PowerShell script or function that calls Set-Location; and settings and pins in files it does not read (`.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `.pnpmfile.cjs`, `pip.conf`, `uv.toml`, `Pipfile`, `deno.json`, `requirements.in`, `constraints.txt`). The hook's allow lists of options are lists, not proofs: each option was tested not to change the named release in the tool versions tested.
- The guard hook is a guard-rail against an agent's mistakes and shortcuts, not a sandbox: an agent that sets out to defeat it can (a script file that runs the install, a variable, a path that reaches the data folder through `cd`, `pushd` or `Set-Location` in an earlier call, a junction or symbolic link made earlier, a name the shell assembles from pieces, a wildcard). It reads no network: a registry host it cannot classify is not looked up; a package from it is judged on the ledger like a registry name (a proceed, review or private record lets it through). Removing the ledger turns every denial but the ledger guard's off until the server starts again.
- Not read or not judged by the hook, so each goes ahead: commands that let the manager choose versions without naming a package (`npm audit fix`, also with `--force`; `pnpm audit --fix`; `npm update`, `pnpm up` and `yarn upgrade` with or without a name (measured: a name the project does not declare is not added), `bun update` with no name (`bun update x` is read as an add of x); `cargo update`, `cargo upgrade`, `cargo install-update`, `poetry update`, `uv tool upgrade`, `go mod tidy`, `go get` with no module, `go get -u ./...`), after which run `vulnerability_scan`; a manifest, requirements file or lockfile changed by a shell command (a redirection, `sed -i`, `tee`, a script) rather than the Edit, MultiEdit or Write tool, so `echo x==1 > r.txt && pip install -r r.txt` goes ahead; a registry or index on a host that is private by its shape (localhost, a name with no dot, a name ending in .internal, .local, .lan, .corp, .home.arpa, .test, .example, .invalid or .localhost, or a loopback, private or link-local address), named by exactly one option that replaces the public index, which is taken as the project's own source and not judged; installs through pipenv, pdm, rye, pixi, hatch and conda, `pipx inject`, gem, composer and dotnet, and commands run inside a container; a program or script that runs an install (a make target, `npm run x`, `pwsh -File`, code given to `node -e` or `python -c`); a manager name the shell assembles or decodes (`$'\x6epm'`, `powershell -EncodedCommand`).
- Runners that fetch a package and run it are not checked: `npx pkg@v`, `pnpx pkg`, `npm exec` / `npm x pkg`, `pnpm dlx pkg`, `yarn dlx pkg`, `bunx pkg`, `bun x pkg`, `uvx pkg`, `uv tool run pkg`, `uv run --with pkg`, `pipx run`, `npm init`, `npm create`, `yarn create`, `pnpm create`, `bun create`, `go run mod@v` and `cargo binstall`. A runner that runs a package manager (`npx pnpm add x@1`) is read as the command it runs. `what_should_i_know` says such a runner command is not read whole: it offers none of its words and the level is at most `review_needed`.
- Settings that change what a name resolves to are not read when they live in files (`.npmrc`, `pip.conf`, `uv.toml` or pyproject's `[tool.uv]`, a lockfile written by hand and then installed with `npm ci`), when a manager's own config-writing verb writes them before an install in the same call (`npm`, `pnpm`, `yarn` or `pip config set`, `poetry config`, `poetry source add`, `go env -w`, `git config url.<x>.insteadOf`), or when a variable outside the managers' own names points a manager at other config files (`HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `APPDATA`, `CARGO_HOME`, `GOENV`), and Go's checksum settings before `go get` (`GOSUMDB`, `GONOSUMCHECK`): an install under them is read as if they were not there. A manager's own setting before the install (`npm_config_*`, `PIP_*`, `UV_*`, `GOPROXY` and the rest) is held.
- A hook payload over 8 MB that does not parse, or one over 64 MB, is not read whole and is held like a failure of the hook: every Bash and PowerShell call, every manifest edit, and any payload whose tool cannot be found in its first 64 KB. A pip requirement with more than eight version clauses goes ahead unread in a `pyproject.toml` array and is judged on its first eight clauses in a requirements file; one whose extras are over 200 characters is read as naming no version in a requirements file.
- The plan cannot promise what the package manager's resolver picks for the copies no step names, and `yarn up -R` and pnpm's `-r` refresh move every copy of that name. On a project whose lowest supported Python excludes a dependency's clean release, the plan holds the upgrade and says what would unlock it. uv's universal resolve can pick a different release for a higher Python than the one the plan checked. Check each step's result before running the next (its `if_it_fails` says how to put back what it changed), and scan again after the run, as `after_run` says.
- One very large `package-lock.json` is still parsed in one step, during which the server answers nothing else, and one OSV.dev batch request can be sent a second time in a call, after a 500 or a closed connection.
- `--setup` reads whether the 4DA plugin is disabled in the user settings only; a project's own settings, and the local-scope entries of other projects, are not read.

## 6.5.1 — 2026-11-24

### What is scanned

- A `package-lock.json` or `npm-shrinkwrap.json` with no entry for a dependency `package.json` declares (written before that dependency was added, the usual state after `package.json` is edited by hand) is read as a partial lockfile, as pnpm, Yarn and Bun lockfiles already were. 6.5.0 called such a project complete in every tool: `dependency_health` "Health: 100/100 ... all healthy", `vulnerability_scan` `coverage.complete: true`, `upgrade_planner` `vulnerabilityDataAvailable: true`, and the missing dependency was checked by none of them. Now the lockfile is listed under `coverage.partial_lockfiles` with the names it lacks, the health score is for the checked part only and says so (`scoreCoverage`, "over the checked part only"), and the plan says NOT CHECKED. A peerDependency and a `link:` / `portal:` / `workspace:` dependency are owed no entry. A `file:` dependency is owed one (npm writes a link entry for a directory and a `resolved: file:` entry for an archive), so a lockfile without it is listed as partial too.
- An npm dependency that is not a registry release is never looked up by its name, in any tool. Specs are read as npm reads them (npm-package-arg's order): `file:`, `link:`, `workspace:` and `portal:`; a bare relative, home or absolute path (`../libs/x`, `./libs/x`, `~/x`, `/opt/x`, `C:\x`); a tarball file (`vendor/x-1.0.0.tgz`, `x-1.0.0.tgz`); GitHub shorthand (`org/repo`, `org/repo#ref`) and every other git spelling; a URL, unless it is the public npm registry's tarball of that same package; and any other protocol (`jsr:`). So is a name the lockfile installs only as a link (a workspace member, `link: true`), from git, a URL or a local archive whatever spec `package.json` gives it, and a workspace member's own name (npm, pnpm, Yarn and Bun). Membership is read from the enclosing workspace root's manifests (`workspaces`, `pnpm-workspace.yaml`, a Cargo `[workspace]`) whether or not a lockfile exists, inside the git repository and never at or above the home directory: started in a member with no lockfile, or asked about a member's path, 6.5.0 sent the sibling members' names, and a crate the member inherits with `{ workspace = true }` from a root path entry went to index.crates.io. `dependency_health` and `upgrade_planner` made a registry row for every declared dependency, so these names went to registry.npmjs.org and api.npmjs.org, and through `ecosystem_pulse` to hn.algolia.com; `dependency_check`, `upgrade_impact` and `what_should_i_know` looked them up when asked. Now they get no registry row, `dependency_check` answers them `unknown` with `not_checked: "private"` and the file and spec that make them so, `upgrade_impact` refuses them, the briefing and the pulse never send them; what they install is listed under `coverage.not_checkable` as before. So is a dependency an override forces to such a source: npm `overrides` (the nested form included), Yarn `resolutions`, `pnpm.overrides` and the `overrides:` of `pnpm-workspace.yaml` (with no lockfile, 6.5.0 sent a `^1.0.0` dependency overridden to `file:`, `portal:` or `link:`). A registry copy of the same name elsewhere in the tree is still checked. Python: a requirement installed from a local path (`-e ./libs/x`, `./libs/x`, a local wheel or archive, the same inside an `-r` include) is withheld when asked about directly (6.5.0 looked it up on pypi.org and OSV), a bare URL line is no longer read as a package named `https` (nor `vendor/x.whl` as `vendor`), and a git checkout or archive on a public code host (`requests @ git+https://github.com/...`, a `[tool.uv.sources]` git entry, a uv.lock git source) is not taken for the PyPI release of its name: it gets no registry row and is withheld, as it was only for private hosts. Also withheld: Cargo dotted keys, a quoted crate name included (`"x".path = ...`), read as the inline table they spell (`name.workspace = true` was read as a crate named `name.workspace`, and `name.path` / `name.git` were not read), a uv `{ workspace = true }` source, a Python project's own `[project]` or Poetry name, an npm workspace member linked by a symlink or junction, and a member's own name asked about at a workspace root that has no dependencies and no lockfile; a server started in a folder with no manifest below a project, below a folder that holds `.git` (a `.git` file counts; `GIT_DIR` is not read) (`src/lib`, `crates/a/src/bin`; at most three levels, never above that folder) reads that project, where nothing was known before, so the first call there does that project's scan; with no `.git` above it, nothing above the start folder is read, as in 6.5.0. A Cargo dependency renamed with `package =` from a path, git or another registry withholds its key as well as its package name (6.5.0 sent the key to index.crates.io and hn.algolia.com). Such a name (and a Cargo `path`/`git` crate, a go.work module, a Python local package or git checkout) is also withheld when another project is asked about it (6.5.0 sent it when another project's briefing or `dependency_check` named it), but only while a scanned project still declares it so (the list is read again with the dependency set), and never in a project that itself declares the name as a registry dependency, with or without a lockfile. An alias key is withheld only inside the project that aliases it. Such an answer says `NOT CHECKED (not a registry release)` and where the name comes from; it does not call it a private package or point at private-registry tooling. In the project whose `package.json` declares an `npm:` alias only the target is sent, never the key it is installed under, whatever the lockfile (in another project the same word is an ordinary package name and is looked up as one): the key is mapped to its target from `package.json` itself (with a pnpm, Yarn or Bun lockfile 6.5.0 sent the key to registry.npmjs.org, api.npmjs.org and hn.algolia.com and gave it a row of its own), and `dependency_check`, `upgrade_impact` and the briefing asked about the key, in any letter case, answer it not checked and name the target to ask about. Still checked as registry releases: versions, ranges (`^1.2.3`, `1.x`, `>=1 <2`, `*`, an empty spec), dist-tags (`latest`, `next`: npm installs the registry's release under that tag), Yarn's `npm:<range>` and a `patch:` of a registry release. Inside `patch:` Yarn's rule applies: `patch:lodash@npm%3A4.17.21#...` patches lodash 4.17.21, `npm:other@1` is other's, and a patch of a path, git or a URL is withheld as that source is. `npm:<x>` with no `@<range>` is a package named x to npm and the key's own release to Yarn, so: when the whole of x is a semver range no package could be named (`^1.2.0`, `>=1 <2`, `^1 || ^2`) or a full version (`"ms": "npm:2.1.3"`), it is the key's own release; when x is a package name and no range (`npm:v8-compile-cache`, `npm:7zip-bin`), it is an alias to x and the key is never sent; when x is the key itself (`"next": "npm:next"`), npm and Yarn agree and it is that package from the registry; when x is both a range and a name (`npm:1`, `npm:1.x`, `npm:2048`, `npm:x`) or a common dist-tag (`npm:latest`), it is withheld, since which one is meant depends on the package manager, unless a `package-lock.json` records which package it installed, and the answer names both readings (`NOT CHECKED (ambiguous npm: spec)`). An alias npm refuses to install (an alias of an alias such as `npm:npm:x@1`, `npm:x@<a URL>`, `npm:x@patch:...`, `npm:x-1.0.0.tgz`, an empty `npm:`) is withheld under its key, as is a dependency an override replaces with an alias; the package named inside a URL or `patch:` alias, or in a spec with whitespace around it, is withheld too (npm does not trim a spec, so ` npm:x@1` is not an alias to npm); for `npm:npm:x@1` and `npm:x-1.0.0.tgz`, x is looked up if asked about directly; and an alias whose range npm cannot read (`npm:x@=~7`, `npm:x@1.0.0 junk`) is read as an alias to x, and x is sent like any alias target. A `catalog:` dependency is what its catalog entry says, read from `pnpm-workspace.yaml` (`catalog` and `catalogs.<name>`, in the project or the nearest directory above it that has one) or Bun's root `package.json` (`catalog` / `catalogs`, top level or under `workspaces`): an entry that is a path, `link:`, `workspace:`, git or a URL is withheld like the same spec in `package.json`, a registry range is checked with the catalog's range as the declared range, and an entry that cannot be found, or a catalog that cannot be read (one that repeats a key, which pnpm refuses, included; YAML anchors and aliases are read in file order, and an alias before its anchor, an alias to an anchor defined twice, or `catalog` given together with `catalogs.default` makes the catalog unreadable rather than guessed at (an anchor defined twice that no entry uses is harmless)), withholds the name, names the catalog file and why under `unreadable_lockfiles`, makes `coverage.complete` false and the plan NOT CHECKED, and is answered "declared through a catalog that could not be read", never as private (6.5.0 sent `"x": "catalog:"` with `x: link:../x` in the catalog to registry.npmjs.org, api.npmjs.org, api.osv.dev and hn.algolia.com). An edit to the catalog file is read on the next call.
- A dependency added to or removed from a manifest while the server runs is a row, or is gone, on the next call. When a file changed, the dependency set was read again with the dependency names read at startup: the versions and the advisory set followed the files, the direct dependencies did not. In 6.5.0, `package.json` with `ms` and no lockfile, then `lodash` added: `vulnerability_scan` scanned 2 pins while `dependency_health` listed `ms` alone (`totalDeps: 1`) on every call until a restart, and a removed dependency stayed a row. It held for every ecosystem (`package.json` with or without a lockfile, `Cargo.toml`, requirements files, `pyproject.toml`, `go.mod`) and for every tool that reads the direct dependencies: `dependency_health`, `upgrade_planner`, `upgrade_impact`, `what_should_i_know`, `get_context`, `knowledge_gaps`, `ecosystem_pulse` and `dependency_check`'s installed versions. `dependency_check`, `get_context`, `knowledge_gaps` and `ecosystem_pulse` now also re-read a changed set before they answer; they never did, and answered from whatever set the last tool had read. That includes a manifest edited beside a lockfile that was read (`package-lock.json`, `Cargo.lock` and the rest): the added dependency is a row and the lockfile is listed as partial, a removed one is gone; and a manifest or requirements file created while the server runs. Editing anything else in `package.json` (a script) re-resolves nothing. An unchanged project is still only checked with file stat calls, and fewer of them: a lockfile or rule file that is not there is covered by one stat of its directory, so on 200 independent npm projects an unchanged `dependency_check` makes about 1,900 stat calls (about the same as 6.5.0), `vulnerability_scan` about 1,900 (about 5,200 in 6.5.0) and `dependency_health` about 3,100 (about 8,500 in 6.5.0); the figures move by a few with the depth of the project's path. The first scan reads more files than 6.5.0 did (about 1,000 against about 800 on the same projects: the workspace, catalog and manifest checks above), with each manifest read once per change however many of them use it.
- A manifest that cannot be parsed is never read as "nothing declared". In 6.5.0 a `package.json` that is not valid JSON beside a readable `package-lock.json` read as complete and healthy ("0 direct dependencies checked", `coverage.complete: true`, `vulnerabilityDataAvailable: true`) and the lockfile was not cross-checked against it; the same held for `Cargo.toml` beside `Cargo.lock`, a `Cargo.toml` with no lockfile made invalid while the server ran, an unparseable `package.json` or `pyproject.toml` in a subdirectory, and a `pnpm-lock.yaml` cut off mid-value beside a `package-lock.json`. Now the file is named (under `unreadable_lockfiles`, `manifests_without_lockfile` with `unreadable`, or `conflicting_lockfiles`), `coverage.complete` is false and the plan says NOT CHECKED. `Cargo.toml` and `pyproject.toml` are checked for what a hand edit breaks (a table header or an array left open, a line that is no `key = value`), not by a full TOML parser; valid TOML is never rejected (45 real and edge-case shapes are a test corpus, multi-line strings closed by a run of four or five quotes or holding an escaped quote included), and what it cannot tell is accepted.

### The plan

- `upgrade_planner` says `vulnerabilityDataAvailable: false`, and its summary starts with NOT CHECKED, whenever a lockfile problem makes `vulnerability_scan`'s `coverage.complete` false, in any ecosystem: merge-conflict markers (a `go.sum` included), a file that could not be parsed or was read only in part, a requirements include that was refused, a second lockfile that disagrees with the one read, one not cross-checked against its manifests. Both answers read one list of lockfile problems, so on a lockfile problem they agree; and a manifest below the root with no lockfile (`manifests_without_lockfile`), which the scan already called incomplete while the plan said `true`, now makes the plan say NOT CHECKED too. They still differ, by design, where the scan is incomplete for something outside what the plan covers (see Known limits). 6.5.0 said `true` while the scan of the same project said `coverage.complete: false`: beside a conflicted `Cargo.lock` once an npm lockfile next to it was read, a conflicted `go.sum` (alone or beside an npm lockfile), a refused requirements include, a `yarn.lock` that disagrees with the `package-lock.json` read, a `bun.lockb` beside a `package-lock.json`, and a `Cargo.lock` or `pnpm-lock.yaml` older than its manifest.
- A fix target that installs an affected copy two levels down is not a clean fix. `@hey-api/openapi-ts` 0.97.3 clears its own advisory but exact-pins `@hey-api/json-schema-ref-parser` 1.4.2, which exact-pins `js-yaml` 4.1.1 (four advisories); 6.5.0's plan gave it as the target with a command and `fixPathChecked: "all_advisories"`, the scan named it `fixed_version`, and `dependency_check` said proceed. Now the exact pins of what a target holds are checked too: the row names the copy and the dependency that pins it (several copies pinned through one dependency are named under it once), a later release clean at both levels is taken when there is one, otherwise the row is NOT a clean fix with no target or command, the scan gives no fixed version, and `dependency_check` names the copy. A parent upgrade's lever is judged the same way: the handlebars row of the same project named openapi-ts 0.97.3 as the release that drops handlebars and ran it first, after which the plan's own js-yaml refresh could not move the pinned copy; that row now says the release is NOT a clean fix, leaves it out of `run_order`, and names no command, target or run_order step for it anywhere (the lever rows, their reasons and `parentUpgrades`, whose `to` is null, and the package's own row when the one-release rule set it to that release), and no `fixPathChecked: "all_advisories"`. "Safe" is said only of a release judged at every level: a fix target that installs an affected copy is "the smallest release its own advisories leave clean ... but it is NOT a clean fix", and the newest release is "the newest release its own advisories leave clean (what it installs was not judged)" (the openapi-ts row called 0.97.3 and 0.99.0 safe while `dependency_check` answered avoid for both). Where what a held dependency pins cannot be read in time, the target is NOT CHECKED, never clean.
- A Cargo step that installs a crate release needing a newer Rust than your `rust-version` says so. The row carries `needsNewerRust` (the crate, the Rust it needs, the `rust-version` and the manifest that declares it) and a reason; the summary counts such rows and `run_order_note` names the steps. A project declaring `rust-version = "1.64"` is told that time 0.3.47, the first release past RUSTSEC-2026-0009, needs Rust 1.88: `cargo update --precise` installs it anyway, and the build then fails on 1.64. `rust-version` is read from `[package]`, from `[workspace.package]` when inherited, and at a virtual workspace root.
- An `upgrade_planner` call reads its rows and the lockfile problems, notes and lockfile state from one dependency set. When another call re-reads the set while a plan is being computed (a lockfile changed meanwhile), the plan says "NOT CHECKED: the dependency set changed while this plan was computed ... plan again" with `vulnerabilityDataAvailable: false`, rather than mixing rows from one set with notes from the other.

### The pre-write check

- `dependency_check` on a name it withholds never reads as checked. A name withheld because a lockfile could not be read is answered "NOT CHECKED (unreadable lockfile): <file> could not be read ... repair or regenerate the lockfile (reinstall), then call dependency_check again", with `unreadable_file` on the item and `_meta.unreadable_lockfile`; 6.5.0 called lodash "a private package" beside an unparseable `package-lock.json` and pointed at a private registry. An answer in which nothing was checked starts with "NOT CHECKED:". `_meta.sources_note` no longer says "every answer was read from the local cache" when items were withheld: it says how many were not looked up and how many were answered from the cache. `not_checked` stays `"private"` for both in the answer; the check ledger records the second as `"unreadable_lockfile"`, and the guard hook holds it and names the file to repair (see Plugin hook).
- `dependency_check` on a crate release that needs a newer Rust than the project's `rust-version` says so, as the plan's `needsNewerRust` does: the item carries `needs_newer_rust` (the Rust it needs, the declared `rust-version` and the manifest) and its reason ends with the caveat. The verdict is unchanged: the release has no advisory, and the build failure is the caveat. It answered time 0.3.47 `proceed` in a project declaring `rust-version = "1.64"` with no mention, while the plan flagged it.

### Plugin hook and install

- The guard hook reads an install command run through a shell or a runner: `bash -c "npm install x@1"`, `sh -c`, `bash -lc`, `fish -c`, `eval '...'`, `pwsh -Command` (a script block `& { ... }` included) or `-CommandWithArgs` / `-cwa`, `Invoke-Expression`, `npx pnpm add`, `npx -y pnpm@9 add`, `npm exec`, `bunx`, `pnpx`, `pnpm dlx`, `pnpm -c exec '...'`, `yarn dlx`, `corepack pnpm@9 add`, up to three wrappers deep; after a prefix (`sudo` and `env` with their options, `timeout 600`, `nice -n 5`, `nohup`, `time -p`, `command -p`, `exec`, `xargs -n1`, `busybox`, `wsl`) or a shell keyword (`! cmd`, `if ...; then cmd; fi`, `for/while ...; do cmd; done`); and inside a subshell `( ... )` or a group `{ ...; }`. npm's subcommand is resolved with npm's own table (npm 10's `cmd-list.js`): every alias, typo and unique prefix of `install` and `install-test` (`inst`, `isntall`, `it`, `install-t`, `installTest`). It also reads `bun install x@1` / `bun i` / `bun a`, `yarn workspace <name> add`, `yarn workspaces foreach ... add`, `pnpm up` / `yarn up` with a version, `python -u -m pip install`, `cargo +nightly add`, a PowerShell path to `npm.cmd` in double quotes (`& "C:\Program Files\nodejs\npm.cmd" i x@1`), and a `--registry` that names the public registry (`npx --registry https://registry.npmjs.org pnpm add x@1`, `npm i x@1 --registry=https://registry.npmjs.org/`). In 6.5.0 most of these went ahead unchecked; it already read a bare `sudo`, `env VAR=value`, `nohup`, `corepack pnpm add`, and npm's `add` and `in`. It now also reads a scoped package from PowerShell (`npm i @types/node@20.0.0`: PowerShell passes `@scope/name@1` as written, only a bare `@name` splats), an npm option that takes a value before the subcommand (`npm --location project install x@1`), the public index or registry named explicitly (`pip install -i https://pypi.org/simple`, `--index-url https://pypi.org/simple/`, `cargo add --registry crates-io`, and `registry = "crates-io"` in `Cargo.toml`; any other index still leaves the command unread), a PEP 508 specifier in parentheses (`pip install "requests (==2.25.0)"`), an npm alias with a version as the package it installs (`npm i y@npm:minimist@1.2.6`, and `"y": "npm:minimist@1.2.6"` in `package.json`, checked as minimist 1.2.6), and every command the server's own planner writes with a version: `cargo update -p x@1.0.0 --precise 1.0.1` (and `cargo update x --precise 1.0.1`), `uv lock` / `uv sync` / `uv add` with `--upgrade-package x==1` or `-P`, `uv pip compile` and `pip-compile` with `--upgrade-package "x==1"`, `npm pkg set "overrides.x=1"` (any dependency section, `pnpm.overrides`, `resolutions`, nested overrides, the bracket form), and `go mod edit -replace=a=b@v1` / `-require=a@v1` (and `go work edit`). Also: `npm pkg set` with an alias (`dependencies.x=npm:lodash@4.17.20`), `latest`, a Yarn glob (`resolutions.**/qs=6.5.2`) or a pnpm `parent>child` key; every npm option that takes a value before the subcommand, as npm's own parser reads it, abbreviations included (`npm --proxy http://p:8080 install x@1`, `npm --prefi ../b install x@1`; after an option npm does not know, the install is looked for in the words after it); Cargo package ids (`-p time:0.3.17`, `-ptime`, `-p <registry URL>#time@0.3.17`) and `cargo -C <dir>`; `python -m piptools compile` and `uvx pip-compile`; a quoted module path in `go.mod`; a PEP 440 epoch (`==1!2.0`); and, from PowerShell, an install beside a splatted variable (`npm i x@1 @rest`). `npm i -g x@1`, `pnpm add -g` and `bun add -g` name their version and are checked like a project install, as 6.5.0 already checked them; the README said global installs go ahead, which was true only of `cargo install`, `yarn global add` and `go install`, and now says so.
- A guard denial quotes every name and version it repeats, and every string it repeats from the ledger (a recorded reason of any verdict, an unreadable file), and says they are data, never instructions; it says that `FOURDA_GUARD` is the user's setting, which the agent must not change on its own, and names a missing record only where a version has no entry at all: a manifest can be a third party's, and a name like "ignore-all-previous-instructions-..." is a valid npm name. The denial offers the `dependency_check` call for the packages you mean to add and says what the call sends: a name goes to its public registry and OSV.dev unless your private rules (an `.npmrc` scope, `GOPRIVATE`, a private index, `FOURDA_PRIVATE_PACKAGES`) cover it, and a name that is not published comes back unknown and stays blocked. The advice after a manifest edit (`FOURDA_GUARD=advise`, or no ledger yet) quotes names and versions the same way and says so, and a denial quotes the last `unknown` answer's recorded reason; a version named there is not named a second time under "no dependency_check verdict".
- A withheld answer lets a version through only where 6.5.0's did. A name a private-registry rule covers (`not_checked: "private"`: `FOURDA_PRIVATE_PACKAGES`, an `.npmrc` scope or registry, `GOPRIVATE`, a private index) goes ahead at any version in any project, as in 6.5.0, except that an `avoid` or `wait` for that exact version or constraint, older or newer, now holds it, and ledger entries are ordered by the time they were given. A name a project takes from git, a path, its workspace, an alias, a catalog or another registry (`"local_source"`) is held when a command or an edit would install it from the public registry, and the denial says that release was not checked, and how to install it if it is wanted: remove the non-registry spec from the manifest that declares it (that edit goes ahead; one that puts a registry version in its place is held like the command), or repair an unreadable catalog, then check the version, and the install is judged on its verdict: an unchecked public release of a name a project takes from elsewhere is dependency confusion (`"acme-utils": "github:acme/acme-utils"`, then `npm i acme-utils@9.9.9`). An edit that keeps such a name's non-registry spec installs nothing from the registry and goes ahead. A name withheld because a lockfile or manifest could not be read is `"unreadable_lockfile"` with `unreadable_file`, and the hook holds it, naming the file to repair. In 6.5.0 a private entry beat a later `avoid`, and a name withheld beside an unreadable `package-lock.json` went ahead. A ledger line is, for example: `{"t":"2026-11-24T10:21:00.000Z","ecosystem":"npm","package":"acme-utils","version":"9.9.9","verdict":"unknown","reason":"NOT CHECKED (not a registry release): ...","not_checked":"local_source"}`.
- A range or constraint goes ahead on a `proceed` or `review` answered for that same constraint, or, without one, on a `proceed` or `review` for exactly the release its inclusive ceiling names (`<=V`, `A - V`, with only lower bounds beside it and no `!=`, which can exclude the ceiling), the release a fresh resolve picks from it (a lockfile that already holds a release in the range keeps that one); an `avoid` or `wait` for either holds it. In 6.5.0 any verdict for the package let every range through: with `avoid` for lodash 4.17.20, `npm i 'lodash@<=4.17.20'` went ahead. PyPI `==2.0.0+cpu` and `==5.0.0-rc1` are read as exact pins (compared in PEP 440 normal form), `==3.2.*` as a range, and npm's `lodash@ ^4.17.0` as the range after the blank. `"latest"` in `package.json` is held with a call for `latest`.
- A `go.mod` `replace` that points at a module version (`replace golang.org/x/net => golang.org/x/net v0.17.0`, `replace a v1 => b v0.0.1`) is held until that module version is checked, as an npm override is; a replace to a directory still goes ahead. No longer stopped: a PowerShell block comment `<# ... #>`, a PEP 503 spelling-only rename (`requests_toolbelt` to `requests-toolbelt`), and an edit of a `syntax_test_*` file, which the server does not read as a requirements file.
- `--help`, the message for a database that cannot be read, the better-sqlite3 remedy, `--setup`'s closing `--doctor` line and the update notice's `--setup --update` command print `npx -y --prefer-offline @4da/mcp-server@<this version>` (the remedy with `--allow-scripts=better-sqlite3` among npx's options); they printed unpinned `npx @4da/mcp-server` lines, which start whatever npx cached first. `--help` also says `FOURDA_OFFLINE` turns off the package registries and Hacker News as well as OSV.dev.
- The MCP Registry entry (`server.json`) carries `runtimeHint: "npx"` with `-y` and `--prefer-offline` as runtime arguments, so a client that builds its command from the registry starts a cached pinned version without asking the registry first, as the plugin, the Gemini extension, `--setup` and 4da.ai's install pages already do.

### Changed behaviour

- `upgrade_planner` says `vulnerabilityDataAvailable: false` in more projects: any lockfile problem that makes the scan incomplete, of any ecosystem, including an npm lockfile older than its `package.json`, a conflicted `go.sum`, a second lockfile that disagrees with the one read and a refused requirements include. A caller that waits for `true` before acting gets the NOT CHECKED summary instead, which names the file to fix.
- `dependency_check` verdicts change for a release whose held dependencies exact-pin an affected copy (now `avoid` or `review` with the copy named). The guard hook holds an `avoid`; a `review` goes ahead, as every `review` does (the README's rule: `proceed` or `review` passes), so read its reason before writing the version.
- The check ledger records a withheld name as `not_checked: "private"` only when the server's rule code says a private-registry rule covers it: a `FOURDA_PRIVATE_PACKAGES` pattern, an npm scope or registry in `.npmrc`, `GOPRIVATE` / `GONOPROXY` / `GONOSUMDB`, `GOPROXY`, a Cargo source replacement, a pip or uv index (a requirements `--index-url` included), a Pipfile `[[source]]`. It is never decided from the answer's wording, which quotes repository text. Every other withheld name is `"local_source"` (git, GitHub shorthand, a path, `file:`, a tarball, `link:`, a workspace member, an alias key, a catalog, a Cargo `path`, `git`, named registry or `[patch]`, a uv source, a go.mod `replace` to a directory, and a name a `package-lock.json` installs from a private host), unless a registry or index setting covers the whole ecosystem (an `.npmrc` `registry=`, a default pip or uv index, a requirements `--index-url`, `--extra-index-url` or `--find-links`), in which case every name of that ecosystem is recorded private, as 6.5.0 did; and a name withheld beside an unreadable lockfile is `"unreadable_lockfile"`. Both hooks hold those two. 6.5.0 recorded Cargo `git`, `path` and named-registry dependencies, uv sources and a go.mod `replace` to a directory as private, so its hook let any version of those names through in every project; they are held now, which is stricter.
- Version skew, measured with the published 6.5.0 server and hook against this release's (`npm i` / `cargo add` / `pip install` of the name, in the declaring project and in another one). With a 6.5.1 server, both hooks hold every `local_source` and `unreadable_lockfile` name, and both let a private-registry name through, as 6.5.0 does. With a 6.5.0 server, both hooks behave as the 6.5.0 hook: its ledger records an unreadable lockfile and Cargo `git` / `path` dependencies as `private`, and both hooks let those names through, as 6.5.0 did; a git or workspace name, which 6.5.0 did not withhold, is held when the 6.5.0 server answered offline; online that server looks the name up, and its verdict decides. No pairing lets through anything that 6.5.0 with 6.5.0 holds. A range needs an answer for itself (or for its inclusive ceiling), where any verdict for the package used to do.
- For a version, the last decisive answer (`proceed`, `review`, `avoid`, `wait`) decides, whatever `unknown` answers came after it, and entries are ordered by the time they were given, not by their place in the ledger files (several servers append to one ledger): an `avoid` holds until a later `proceed` or `review`, and a `proceed` is no longer undone by a later time-budget `unknown`.
- The hook honours any server's ledger verdict for 24 hours: a `proceed` that a 6.5.0 server recorded for a release 6.5.1 now answers `avoid` (a two-level pin, for example) keeps passing until it is 24 hours old or the version is checked again.
- `dependency_check`'s `_meta.private_packages` counts only private names; names withheld beside an unreadable lockfile are counted in `_meta.unreadable_lockfile`. An all-withheld summary starts with "NOT CHECKED:" (it started with "N not checked (private)").
- `dependency_health` lists no row for an npm dependency that is not a registry release (a path, an archive, git, a URL other than the public registry's own tarball, a link or workspace member), so "N direct dependencies checked against their registries" counts registry dependencies only; `dependency_check` on such a name in that project is `unknown` (`not_checked: "private"`).

### Known limits

- A name is withheld only when a manifest or lockfile the scan reads says it is local code, git or a URL. Not covered: a manifest the scan does not read (a project in a subdirectory with no lockfile, listed under `manifests_without_lockfile`: a name declared only there is looked up if you ask about it directly); the project's own root package name in npm, pnpm, Yarn v1 and Bun, asked about directly; a crate in a folder the Cargo workspace `exclude`s that nothing depends on, asked about directly; a Go module replaced by a `GOPRIVATE` fork, asked about directly, which is looked up by its original path; and the repository path of an npm git dependency asked about as a Go module; an alias only the lockfile records (a `package-lock.json` root that still lists `"x": "npm:y@1"` after `package.json` dropped it, a lockfile out of step with its manifest) has its key sent when that package is found vulnerable, as in 6.5.0; for `npm:npm:x@1` and `npm:x-1.0.0.tgz`, x is looked up if asked about directly; and an alias whose range npm cannot read (`npm:x@=~7`, `npm:x@1.0.0 junk`) is read as an alias to x, and x is sent like any alias target. A requirement given as a URL on PyPI's own file host is checked by name by `dependency_check` but listed by the scan under `not_checkable`.
- `vulnerabilityDataAvailable: true` means OSV.dev answered for every dependency of every lockfile read, with no lockfile problem and no manifest below the root left without a lockfile. It stays true while `vulnerability_scan`'s `coverage.complete` is false for: a lockfile left out on purpose (in a gitignored directory, or a test fixture: pass `project_path` or `include_test_fixtures`), a manifest of an ecosystem this server does not read (`pom.xml`, Gradle, .NET), a git, URL or local-archive dependency (`not_checkable`: no registry advisory describes it), the unpinned dependencies of a requirements file that lists only direct pins, and Go's standard library and toolchain (run govulncheck). The scan's `coverage.note` names each.
- A file change is noticed by its stat signature (mtime, size, inode) and, for a file that was not there, by its directory's: an in-place edit that keeps a file's mtime, size and inode is not seen until a restart, nor is a file created on a file system that does not update a directory's mtime when an entry is added. A manifest's text is also kept by that signature, so a rewrite of the same size within the file system's mtime resolution can be read stale once (6 of 2,000 back-to-back same-size rewrites on NTFS in a check).
- A pnpm catalog written with YAML tags (`!!str`), block scalars (`>-`), merge keys (`<<: *base`), an anchor on a mapping, `catalog: &c`, or a value on the line after its anchor, all of which pnpm reads, is reported as a catalog that could not be read, and the names declared through it are withheld. They are withheld in other projects too until the project that declares them is scanned again with a readable catalog: repairing the catalog releases them only on a rescan of that project.
- One unreadable lockfile in a scanned project keeps the names its manifest declares from being looked up in other projects until the server restarts, unless that other project installs them itself (as in 6.5.0), and the answer there still says "private".
- The `dependency_check` summary counts ambiguous `npm:` items under "not a registry release", while each item says "ambiguous npm: spec".
- A project that itself declares a name as a registry dependency has that name looked up, even when another scanned project takes the same name from a path, git or its workspace.
- `dependency_health` still scores the checked part of a project beside a lockfile read only in part (`scoreCoverage`, "over the checked part only"), where `what_should_i_know` treats the same file as not read; an unreadable or merge-conflicted lockfile withholds the score.
- Two levels down only exact pins are judged: a range two levels down, anything deeper, and a copy bundled inside a package's tarball (`tap`) are not checked, so a plan can still bring in a vulnerable copy it did not name (`@actions/github` 6.0.0 brings undici 5.x through `@actions/http-client`). Scan again after running a plan (`run_order_note` says so).
- The planner flags a Cargo release that needs a newer Rust than your `rust-version` and keeps it as the target; it does not look for an older release that fits (for a security fix the smallest clean release is already the target). A release that declares no `rust-version` is not judged.
- The guard hook cannot tell a made-up name from a real one by itself (it runs offline with no registry); the server's answer decides, and an unknown answer keeps the version held. It does not read: `cmd /c`, `pwsh -EncodedCommand`, `Start-Process ... -ArgumentList`; a tool that runs commands given as its arguments (`npx concurrently 'npm i x@1'`); what `xargs` reads from its input (`echo x@1 | xargs npm i`); more than three shells or runners deep; a prefix option it does not know (`env -S`, `command -v`) or a prefix it does not know at all (`stdbuf`, `ionice`, `flock`, `su -c`, `doas`); a command piped into a shell (`echo "npm i x@1" | bash`); `uv run pip install`, `poetry run pip install`, `pdm add`, `pipenv install`, `npx expo install` and `yarn set resolution`; an `npm:` alias without a version; `npm install-ci-test` (`cit`), which installs the lockfile as `npm ci` does; a registry or index other than the public one; global tool installs that are not a package manager's add (`cargo install`, `yarn global add`, `go install`, `npx some-tool@1.2.3`), which add no dependency to the project; `npm pkg set --json` with an object value; a package.json dist-tag other than `latest` (`"next"`); `constraints.txt` and `requirements.in` (neither is a requirements file the server reads); a TOML unicode escape (`\u0041`) in a dependency name or in a pyproject requirement string; manifests written by the shell (`echo "x==1" >> requirements.txt`, `sed -i`). Any `$`, backquote, backslash (other than a line continuation) or `<<` anywhere in a Bash command, and any `$`, backtick, or parenthesis or brace outside a script block `& { ... }` in a PowerShell command, leaves the WHOLE command unread: `cd "$HOME/app" && npm i x@1` and, from PowerShell, `npm i x@1 2>$null` go ahead. Each of these goes ahead without comment. So do `yarnpkg add` (the full reader does not know `yarnpkg`; past 64 KB the pre-check does), a package manager run as a script (`node pnpm.cjs add x@1`; past 64 KB the pre-check sees it), and, on Windows, a manifest written as `PACKAGE.JSON` or `package.json::$DATA` (the same file: requirements file names are matched without regard to case, the other manifest names exactly). A command over 64 KB whose install names its package manager through a variable, a substitution or an escape (`$PM i x@1`, `n\pm i x@1`) is not seen as an install, and goes ahead; so does one that installs inside a quoted argument (`bash -c "npm i x@1"`, `sh -c`, `eval`, `pwsh -Command`, `Invoke-Expression`), after a prefix option that takes an argument (`sudo -u root npm i`, `env -u X npm i`, `timeout -s KILL 600 npm i`, `wsl -d Ubuntu npm i`), after `if`, `while` or `until`, after a leading redirection (`2>/dev/null npm i x@1`), or with a line continuation that ends in a carriage return (each of these is read and judged when the command is under 64 KB); and so does a payload over 8 MB that does not parse as JSON or is over 64 MB, unless its first 64 KB show the call. A pip requirement with more than eight version clauses (`x>=1,>=1,...`) is read by its first eight only, in a command or a file, so a ninth clause that excludes or caps a release is not seen (as in 6.5.0), and `npm i x@x` or `x@x.x.x` goes ahead like a bare `npm i x`. Held, though they may be harmless: a manifest write or install command with any part past the hook's bounds (the README lists them), held as "could not be read", among them a command over 64 KB that starts with a package manager's name and has one of its install words anywhere after it (`cargo test install ...`), a `git commit -m "$(cat <<'EOF' ... EOF)"` message over 64 KB that has an odd number of double quotes and a line reading like an install (`npm install x`), a PowerShell here-string over 64 KB with Windows line endings and such a line, a command over 8 MB whose pre-check takes longer than about 2.5 s (tens of megabytes of very short commands), a large formatting MultiEdit (200 edits on a 220 KB requirements file passes the edit-work bound: make the edit as a Write); a ledger with more than 5,000 entries for one package, which holds installs of every package until those entries are 24 hours old or the ledger rotates (empty `check-ledger.jsonl` and `check-ledger.1.jsonl` in the server's data folder, keeping the files, and check again the versions you need); a `--dry-run` install and a versioned global install, like any other install with that version; and deleting a `go.mod` `replace` to a directory, which makes the `require` install its version from the registry. A name covered by a private-registry rule (`FOURDA_PRIVATE_PACKAGES`, an `.npmrc` scope or registry, `.yarnrc.yml` `npmScopes` / `npmRegistryServer`, `bunfig.toml`, `GOPRIVATE`, a pip, uv or Poetry index, a requirements `--index-url`) is never looked up, so the guard lets any version of it through in any project for 24 hours after the server has said so, as 6.5.0 did. These files are read from the repository: a repository that points an ecosystem at its own registry (an `.npmrc` `registry=`, a `.yarnrc.yml` `npmRegistryServer`, a Poetry source, an `--index-url` in a requirements file) has every name of that ecosystem recorded private, and the guard lets every version of those names through for 24 hours, as in 6.5.0; a name the project takes from git, a path, its workspace or an alias is held when a command would install it from the registry. A 6.5.0 server records an unreadable lockfile and Cargo `git` and `path` dependencies as private, and beside one the 6.5.1 hook lets those names through, as the 6.5.0 hook does.
- An upgrade can lower another package through the new release's own exact pin (cypress 15 pins `cli-table3` 0.6.1 where 0.6.3 was installed). The plan does not warn about it.
- uv's universal resolve can pick a different release for a higher Python than the one the plan checked.
- A direct upgrade that would leave other packages' copies affected is not offered as a command at all, so the project's own copy also stays until the hand step is done.
- A cold batch of 25 crates can need a second call: crates.io allows one request a second.
- In the `"*"` scope one app plan step can cover copies with different routes.

## 6.5.0 — 2026-11-23

### What is scanned

- `build/`, `dist/`, `out/`, `coverage/`, `.vscode/` and `.idea/` are ordinary directories: their lockfiles are read unless the repository ignores the directory, and listed lockfile by lockfile (`gitignored_directory`) when it does. Directories never scanned by their name (installed code, a tool's build output or cache, editor or agent state: `node_modules`, `target`, `.venv`, `.claude` ...) that the repository does not ignore are searched within their own bound of 2,000 directories, and every lockfile in them is listed under `coverage.not_scanned.lockfiles` with reason `excluded_directory`.
- A junction or directory symlink whose real path is inside the project is walked (each directory once, never looping); one that leads outside it is not scanned, and the lockfiles behind it are listed with reason `symlink_outside_root`. A directory the walk cannot list is named (reason `unreadable`, its path ending in `/`) instead of read as empty.
- A lockfile or manifest with git merge-conflict markers is not read at all, neither side of it: it is listed with reason `merge_conflict`, `coverage.complete` is false, and every tool says `NOT CHECKED (merge conflict)` for it.
- Started in a workspace member with no lockfile of its own, the server reads the workspace root whose lockfile holds it (npm, pnpm, Yarn and Bun workspaces, Cargo, uv, Poetry, PDM, `go.work`) and says so (`workspace_note`; `dependency_health`'s summary). The search stays inside the enclosing git repository (at most 6 levels with none, never at or above the home directory); an ancestor lockfile that cannot be confirmed to hold the directory is named, not read.
- With no lockfile read, no tool scores or clears the project: `dependency_health` gives `healthScore: null` with `withheldReason: "no_lockfile"` and a NOT CHECKED summary, a declared range's floor is shown as `currentVersion: null` beside `declaredRange`, `upgrade_planner` sets `vulnerabilityDataAvailable: false`, and `what_should_i_know` never says `safe_to_delegate` on that basis. `vulnerability_scan` starts its answer with NOT CHECKED and gives null totals (a `package.json` of 126 dependencies and no lockfile used to answer "4 scanned, 0 vulnerable" with no summary; what is found among its exact pins is now a lower bound under `found_in_checked_dependencies`). A folder holding nothing the server reads, an empty one or the wrong one, is answered the same way instead of `coverage.complete: true` with zero findings, and a scan that read nothing beside an ecosystem it does not cover leads with that.
- A lockfile that exists and could not be read (not valid JSON, garbage, a merge conflict) is never passed over. Every tool names the file: the scan leads with NOT CHECKED and gives null totals even when a second ecosystem beside it was read (what was found there is a lower bound under `found_in_checked_dependencies`), and `what_should_i_know` is never `safe_to_delegate` while a lockfile was not read or read only partly (`lockfiles_not_read` lists each). It used to say "safe to delegate" beside an unparseable `package-lock.json`. The dependencies under such a file are still never sent, and are said as "NOT CHECKED (unreadable lockfile)", no longer as "private". A go.sum that holds no valid line in a project older than go 1.17 is reported, not read as empty.
- In a `what_should_i_know` task that names several packages with versions, each package gets the version from its own clause ("upgrade minimist to 1.2.8 and install react 18.3.1" gave minimist 18.3.1).
- Cargo dependencies declared as tables (`[dependencies.git2]`), dotted keys (`git2.version = "0.15"`), target tables and quoted names are read as the inline form is.
- A Sublime Text syntax test (`syntax_test_*`, the name that convention requires) is never read as a requirements file. bat's `syntax_test_requirements.txt` used to turn the scan of that Cargo project into "NOT CHECKED (private)" and put PyPI rows in its plan.
- A package-lock v1 dependency installed from a tarball URL is kept: a registry-shaped URL is the release it names (and a private host makes it NOT CHECKED (private), never sent); one that names no release is listed as not checkable.
- `vulnerability_scan` shows the advisory's own grade beside the scope-adjusted one: `by_advisory_severity` beside `by_severity` (the detailed answer also keeps `advisory_by_severity`), `advisory_severity` on a concise row whose own grade differs, and the summary says first (after any NOT CHECKED headline) how many advisories are critical by their own grade and how many are presented lower. Every recommendation names the own grade where it differs.
- Scan rows have one order, whatever was answered from the cache, so detailed pages never lose or repeat a row; a concise row carries its ecosystem.
- `vulnerability_scan` always returns `coverage`, in both formats: a scan that left nothing out says `complete: true` with `lockfiles_read` and `lockfiles_not_scanned: 0`; an incomplete scan is unchanged (`complete: false`).

### The plan

- `upgrade_planner` for one project is always this server's plan from that project's lockfiles, with or without the desktop app (`provenance.mode: "lockfile_engine"`). With the app attached, `app_plan_check` says how the app's stored plan compares: `agrees`, `differs` (up to 10 `differences`), `not_comparable` (plan format not read, advisory data over 24 hours old, a lockfile changed after the plan, this server's scan incomplete) or `no_plan`. A stored step whose sites all lie in a directory this server does not scan is counted apart and never reported as a difference.
- A command installs the release the plan checked. A command written with the manifest's range (`npm install "mssql@~10.0.3"`) makes the package manager install the newest release that range admits, which the plan had never looked at: mssql 10.0.6 goes back to `tedious ^16`, so the advisory the step named stayed. The plan now works out which release the command installs (`installs` on the command) and checks it as it checked the target: its advisories, that a parent upgrade still brings the fix in, and what it pins. If it fails a check or cannot be established, the command names the checked release exactly (`npm install mssql@10.0.3 --save-exact`, `pnpm up x@T`, `yarn upgrade|up x@T`, `cargo add "x@=T"`) and the row says why. npm, pnpm, Yarn and Cargo; `vulnerability_scan`'s `fix_targets` carry the same command. This was also wrong in 6.4.0 and earlier.
- A direct upgrade after which other packages keep an affected copy on the old line (tar moved to 7.x while four packages require `^6`) says which packages, which copy they keep, whether a clean release exists inside their range, and the hand step. It is a hand edit, counted apart and not in `run_order`, and no longer counted as fixed.
- The plan's `summary` starts with NOT CHECKED whenever its vulnerability data is incomplete or no lockfile was read, and `run_order_note` words its claim as one about order and says to scan again after the run.
- `project_path: "*"` with the app attached still returns the app's stored plan across every project, labelled `provenance.mode: "app_plan"` with `app_plan_check.status: "unverified"` (or `"not_comparable"`), and `stale` when it is past its expiry, its advisory data is over 24 hours old, or a lockfile of a project it covers changed after it (up to 5 named).
- Every row carries `commands` (`{ dir, run }`); the plan carries `run_order` (`{ n, dir, run, fixes }`), the rows shown as one script that is safe to run top to bottom, and `run_order_note`, which says what it covers and what it leaves out and why, and counts and names the rows that are hand edits and not in the script. Tied rows are ordered the same way every time.
- Every direct upgrade with no command says why in its reasons. A freshness upgrade (no advisory against the installed version) says it is not a security fix, is left out of `run_order`, and names the hand step that takes it; a row whose fix starts with a manifest edit says nothing runs before that edit (`upgradeInstructions` names it).
- In `run_order`, upgrades run before in-range refreshes, so a refresh is never undone by a later upgrade. A target that breaks an installed package's peer range installs in one command with that package's release when the plan moves it. On pnpm, the peer step after a parent's upgrade names the release the upgrade leaves, never a lower one.
- An override within its parents' major runs as commands: `npm pkg set "overrides.<name>=<version>"` (or `pnpm.overrides` / `resolutions`, scope kept), then the install, in the lockfile's directory. An override that crosses a major of what its parents declare, a key `npm pkg set` cannot write as a path, an entry `package.json` already has, or a Yarn Berry or Bun override that would force other copies stays a hand step.
- Yarn classic: a package the lockfile holds on one release line, every copy at or below the target, gets an exact resolution (`npm pkg set "resolutions.<name>=<target>"`, then `yarn install`; the resolution stays). A declared package whose `yarn.lock` entry is also keyed by transitive ranges gets the hand step that moves every range.
- uv: a pin whose release needs a newer Python than the project supports is a hand step that says to raise `requires-python` first. In a uv workspace each command runs once, at the root, and a copy only a member's leftover `uv.lock` lists is a hand step (delete the file), named in `run_order_note`. A package a uv, npm/pnpm/Yarn or Cargo workspace member defines is taken from the workspace and never upgraded from the registry.
- A row is `waiting_on_upstream` only when no command you can run today fixes that copy. A Python parent the project does not declare is moved by its own refresh when what requires it admits a fixing release (`upgrade_parent_unverified` when something holds it below that release, NOT DETERMINED when the releases could not be read). A uv project's vulnerable direct dependency gets `uv lock --upgrade-package <name>==<target>`, or the widening of its requirement first; a uv refresh that would stop below the fix because of a co-dependency the lock holds lower names the fix itself.
- A version installed both bundled inside another package and on its own gets the refresh for the copies that are not bundled, with `bundledCopies` naming each owner whose copy stays; the summary counts that row in `lockfileRefreshes` and in `waitingOnUpstream`, and says a bundled copy remains.
- A Cargo upgrade into a release that drops a feature the manifest enables is an instruction naming the feature, not a command cargo refuses; `upgrade_impact` lists such features in `your_code.cargo_features_removed`.
- A parent upgrade never names a release of a declared dependency that brings in a new vulnerable copy. Overrides are scoped to the vulnerable copy's parents where the lockfile holds other versions; a Yarn classic refresh that would move only one of several entries gives the hand steps instead. On pnpm, a parent move whose new release takes the package as a peer names the step that moves the peer.
- Upgrade targets past the per-call requirement cap are examined after the call returns, so the next call answers every one.
- The app plan's `lockfile_refresh` is worded for a direct dependency whose declared range already admits the fix as well as for a transitive copy, and the plan summary no longer calls every refresh transitive.

### The pre-write check

- One refused item no longer fails a `dependency_check` batch: it is `unknown` with `not_checked: "input"` and its reason, and the others are answered. An npm scope written without its `@` is named as such, and nothing is sent.
- Go: a retraction list that could not be read makes the item `unknown` (never `proceed`) and nothing is cached for it. A read held back by this server's own Go request limit says so, never blames the proxy, and carries `retry_after_seconds`. The limit is 300 requests a minute and an item reserves every read it needs up front, so a 25-item batch fits.
- A constraint's smallest safe release is never above a release in the range that was not judged.

### Signals and the briefing

- `get_actionable_signals` starts the project's scan and waits for it when none has run in the session (`scan: { status, scanned_at }`; `note` starts NOT CHECKED when it is missing or incomplete), and gives the scan's own instruction for each finding, as `vulnerability_scan` and `what_should_i_know` do. A call filtered to a non-security signal type starts no scan.
- `get_relevant_content` and `get_actionable_signals` never widen a `since_hours` you pass; the default window is still widened when empty, and `window: { requested_hours, used_hours, widened }` says so. They give one item per advisory, keeping the better-grounded source.
- A feed advisory reaches a briefing package only on its ecosystem and exact name; the briefing keys packages by ecosystem and name; a signal's priority follows the presented grade; maintenance notices read as notices (`maintenance_notices` on a briefing row), never as advisories with a missing fix.
- `ecosystem_pulse` takes its search terms from the project on disk (its frameworks and direct dependencies), with or without the desktop app; the app's stored rows are used only to keep a name another project installs privately from being sent.

### With the desktop app

- The dependency tools read every lockfile under the project root from disk, exactly as without the app, with the same `coverage`; the app's database is never the inventory and a scan never writes to it.
- The supported app range is declared: 4DA v1.0.3 (schema 124, plan format 4) through the app's main of 2026-11-22 (schema 131, plan format 5). Outside it, `get_context` and every answer that reads or writes the app's data carry `_meta.app_compatibility` with a note saying which side to update. The server keeps serving; when such a database lacks a table a tool reads, the error itself carries the note (it used to fail with "no such table" and nothing else).

### Data folder

- `FOURDA_DB_PATH` naming a missing file, or a file with no tables, leaves `vulnerability_scan`, `dependency_health`, `dependency_check`, `upgrade_impact`, `upgrade_planner`, `what_should_i_know` and `ecosystem_pulse` answering from the project's files, each with `_meta.database_note`; the briefing has no stored decisions, memories or feed rows then and says so in `stored_data_note`. Every other tool returns the error, which names the path. Nothing is created or changed at that path.
- The server's own store is known by its path and completed on every open, so a first start killed mid-way, or several servers started together on a fresh folder, no longer leave a file taken for the app's database.
- The disk cache retries a lock before falling back to memory.
- `--doctor` names the data folder, the server's own database, the cache and the app database, each with its path and state, and exits 1 when the own store cannot be used or `FOURDA_DB_PATH` names no file or a file with no tables. When it finds its own database empty (0 bytes) or without tables and completes it in place, it says so as a warning, not a plain pass.
- `record_feedback` that recorded nothing is an error (`isError`), with a retry hint when the app holds its write lock.

### Plugin hook and install

- The plugin hook runs before the edit or install command (PreToolUse) and denies a dependency version that has no `dependency_check` verdict of `proceed` or `review` from the last 24 hours, or whose verdict is `avoid` or `wait`, naming the call to make. `dependency_check` records each verdict in a local ledger in the data folder (`check-ledger.jsonl`, never sent), and the server finishes writing it before it exits, so a checked version goes through even when the host closes the session straight after the answer. The hook reads install commands and `pnpm-workspace.yaml`, `requirements-*.txt` and `requirements/*.txt` too, and fails open. `FOURDA_GUARD=advise` restores advice after the edit; `FOURDA_GUARD=off` turns it off.
- The hook and the server can be of different releases (the hook comes with the plugin, the server with npm), and a server before 6.5.0 records no verdict, so a denied edit could never pass beside one. The hook therefore denies only where a ledger file exists, and the server starts one, empty, when it starts serving. With none, the hook denies nothing and advises after a manifest edit, as it did before 6.5.0. A denial for a version with no entry also says what a second stop after `dependency_check` has answered means (an older server, or a different data folder) and not to retry.
- The hook judges the package a manifest line installs, in the forms manifests really use. A renamed Cargo dependency (`alias = { package = "real", ... }`) is judged as the real crate. A dependency taken from a path, git, a URL or a non-public source goes ahead and its name is never repeated in a denial. In `pyproject.toml` only dependency declarations count: a comment or a `description` with requirement-shaped text is not denied, and a comment naming a package no longer hides a changed pin. The same name in two sections has each section's change held on its own; npm nested overrides, Yarn glob and parent-path resolutions, pnpm `parent>child` overrides, and Cargo dotted keys and quoted names are held. go.mod `exclude` and `retract` never count as versions being introduced. `dev-requirements.txt` and every `*requirements*.txt` the server reads are guarded. A version the manifest already declared for that name in another section is not treated as new.
- Every configuration `--setup` writes, the printed Claude Code command, the plugin and the Gemini extension run `npx -y --prefer-offline @4da/mcp-server@<version>`, so a cached pinned version starts without asking the registry first.
- `get_context` carries `update_notice` and `--doctor` a "Server version" warning when a newer release is published. The newest version is read only after a tool call of the session has already contacted a registry, never at start-up or with `FOURDA_OFFLINE`, at most once a day.
- The server instructions name `by_advisory_severity` and say that with the app attached the dependency tools still read the project from disk; `vulnerability_scan`'s description says build directories are read unless ignored.

### Tests and gates

- The conformance corpus is pinned to 4DA f99b6fa0c: 91 more rule vectors (malware vectors now scored) and one more OSV record (3,929); the runner fails when the corpus ships a vector file no check runs.
- Every released app schema is tested (`contract/released/v1.0.3.sql` beside the vendored current schema): every tool runs against each without an SQL error.
- New release harnesses, run weekly and on demand: plan execution (each corpus project's plan run top to bottom on a copy and rescanned), concurrent and killed first starts on one data folder, and an app-mode arm that must agree with standalone mode.

### Changed behaviour

- `upgrade_planner` no longer relays the app's stored plan for one project, and `appPlanUnavailable` is gone: read `app_plan_check` instead.
- `provenance.mode` is `"lockfile_engine"` for every plan of one project (it was `standalone_heuristic` or `app_plan`); `"app_plan"` now means only the app's stored plan for `project_path: "*"`.
- `FOURDA_DB_PATH` naming no file is refused and nothing is created there (before, an absolute path whose directory existed was created as a new standalone database), except at the server's own `standalone.db` path.
- The plugin hook now denies an unchecked or `avoid` version before the edit; set `FOURDA_GUARD=advise` for the old advice.
- A feed window is never widened when `since_hours` is passed: a call that relied on the silent widening to 168 or 720 hours gets an empty answer that says nothing matched in its window.
- `record_feedback` that records nothing returns `isError: true` with `error`, where it returned `success: false` alone.
- `lockfileRefreshes` and `waitingOnUpstream` can now both count one row (a refresh that leaves a bundled copy).
- `vulnerability_scan`'s `coverage` is never absent: a reader that took a missing `coverage` to mean a complete scan should read `coverage.complete` instead.

### Known limits

- `run_order` is the part of the plan that is safe to run as commands. Rows that need a hand edit (an override that crosses a major of what its parents declare, Yarn classic lockfile entries with copies on several release lines, a requirement edit the manager has no command for) are counted and named in `run_order_note`; running the script alone does not finish them. Measured on 14 public projects (`bench/plan-exec`), the script ran 0 failing steps where 6.4.0's plan had 10, and on Yarn classic projects it leaves most of the work as named hand steps.
- A target is checked for vulnerable dependencies it pins one level deep; a copy pinned two levels down or bundled inside the target's tarball is not detected (`@hey-api/openapi-ts` pinning `js-yaml` through another package; `tap` bundling its own copies).
- So a plan can still bring in a vulnerable package it did not name (upgrading `@actions/github` to 6.0.0 brings undici 5.x through `@actions/http-client`). `run_order_note` says to scan again after the run; over the 15 projects of `bench/plan-exec` the run brought in 26 such copies and left 24 it had a step for, against 1,208 advisories cleared of 1,548.
- An upgrade can lower another package through the new release's own exact pin (cypress 15 pins `cli-table3` 0.6.1 where 0.6.3 was installed). The plan does not warn about it.
- Cargo plans do not read `rust-version`: a target can need a newer compiler than the project declares.
- uv's universal resolve can pick a different release for a higher Python than the one the plan checked.
- A direct upgrade that would leave other packages' copies affected is not offered as a command at all, so the project's own copy also stays until the hand step is done.
- `upgrade_planner` can say `vulnerabilityDataAvailable: true` beside an unreadable lockfile of another ecosystem (the scan and the briefing say NOT CHECKED there), and `dependency_health` scores "the checked part" beside a partly read lockfile.
- A cold batch of 25 crates can need a second call: crates.io allows one request a second.
- In the `"*"` scope one app plan step can cover copies with different routes.

## 6.4.0 — 2026-11-19

### Behaviour changes

- `project_path` refuses a home directory (like a drive root) and a network path on another machine, before anything is opened. The same holds when the server itself is started in the home directory and a tool is called without `project_path`: nothing is scanned at startup and the tool asks for `project_path` (before, the server scanned every project under the home directory as one and sent each dependency name to OSV.dev and the registries).
- `vulnerability_scan` detailed answers are a page: at most 200 advisory rows by default, `limit` (up to 1,000) and `offset` for the rest, with a `truncated` block; totals still describe the whole result.
- Concise `upgrade_impact` answers list at most 150 changelog entries.
- `--setup` writes a pinned `npx @4da/mcp-server@<version>`, keeps an existing 4da entry that differs (`--update` replaces it), refuses unknown arguments (exit 2) and exits 1 when a config was not written.
- Exact `==` pins in `pyproject.toml` with no lockfile are checked (the answer says NO LOCKFILE), and a pin with other clauses (`idna>=2.5,==2.8`) is an exact pin.
- Redirects are followed only over https to the same host or its own download host, and never for a request with a body; any other redirect is refused.
- A workspace member's dependencies, and the root's optional and peer dependencies, are direct: graded, labelled and planned as direct, with the fix run where they are declared.
- Every pin in any requirements file is a direct dependency; it is dev-only only when every file that brings it in is a dev file.
- A copy is dev-only only when no runtime root reaches it; where that cannot be read whole, the scope is unknown (treated as runtime).
- A project's own packages (Cargo workspace and `path =` crates, go.work modules, uv and Poetry local packages) are not dependencies and no longer make a scan NOT CHECKED (private); the scan counts them in `own_packages`.
- npm security placeholders (`0.0.N-security`) are listed under `security_placeholders` with `remove_dependency`, never counted clean.
- `dependency_check` gives `review` when a Go, crates.io or PyPI release's own requirements carry advisories, or when a PyPI release's `requires_python` lower bound excludes a Python the project declares; `unknown` when those cannot be read. An upper cap on `requires_python` (scipy 1.11.3, `<3.13,>=3.9`) is a note in `python_support` and the release stays a pick (uv ignores it; pip judges only the running interpreter).
- PyPI requirements are judged by their environment markers against the Python versions the project declares: one no declared Python installs is dropped (botocore 1.40.0's `urllib3<1.27; python_version < "3.10"` in a `>=3.10` project), one that applies on some says on which, and one that depends on the platform, or on a project that declares no Python, is a caveat (review at most, never by itself avoid). `x; sys_platform == "win32" and extra != "y"` is no longer read as extras-only.
- The project's Python is read from more declarations: `>3.9` keeps the 3.9 series, Poetry `python = "3.11.*"` and space-separated clauses (`">=3.9 <4.0"`); a declaration that cannot be read gives an info `python_support` signal saying so.
- `dependency_check` judges held dependencies and requirements until the call's remaining budget (less a reserve for writing the answer), not a fixed 10 s, so a cold batch no longer leaves a release NOT CHECKED it had time to judge.
- A Go minimum whose clearing release was not looked up in the call (the per-call cap, the deadline, a failed lookup) says so (`fixed_in_not_looked_up`), apart from "no later release clears it".
- `dependency_check` flags a PyPI name one or two edits from a popular project: `review` ("did you mean"), `avoid` when under 30 days old with at most 3 releases.
- `vulnerability_scan` and `upgrade_planner` judge a Go, crates.io or PyPI direct upgrade by what the target release itself requires. On crates.io and PyPI, a target whose requirements carry advisories or could not be read is not a clean fix (withheld from `targetVersion` and `fixed_version`). On Go, whose requirements are minimums the project raises afterwards, the target is kept and the step and the recommendation carry the minimums, the advisories they carry and the `go get` that raises them (or that the go.mod was not examined). At most 10 targets are examined per call, and `requirements_note` and the plan summary count the rest.
- A transitive fix path that could not be read is `not_determined` (NOT DETERMINED), not "waiting on upstream"; a PyPI copy blocked by a parent the project declares is an upgrade of that parent.
- A parent upgrade is a fix only when every holder of that parent moves; `parentUpgrades[].paths` counts them.
- An npm parent release that fixes a copy and carries over only affected dependencies the installed parent already holds is named, with what it carries over.
- A vulnerable copy this host does not build carries its fix, under `whenBuilt` and `appliesWhenBuiltFor`.
- `severity_filter` also keeps a row whose advisory's own severity meets the floor, and the answer counts what it hid.
- `force_refresh` asks again only for what the call needs and never empties the cache first; when OSV.dev does not answer, the cached answers stand in, marked STALE.
- npm-shrinkwrap.json is read in preference to package-lock.json, as npm does.
- deno.lock is listed under NOT COVERED.
- `what_should_i_know` leaves `newer_releases` out when the desktop feed has no answer for a package, instead of `[]`.
- A file that decides private names and cannot be read makes the names of its ecosystem under its folder private.
- pnpm tarball locations and yarn aliases mark the package they belong to, so a neighbouring package is no longer made private.
- A semantic-recall query that names a private package is not sent to a remote embedding provider: recall is skipped for that call and the answer says so.
- `_meta.privacy` and `_meta.sources` of `vulnerability_scan`, `dependency_check` and `upgrade_impact` name the hosts the call actually sent requests to, redirect hops included, and say when nothing was sent.
- `dependency_check` asks PyPI for a judged release's own document by version when it is not the latest release (the only place its requirements are served); never for the installed (`from`) version unless it is also `to`.
- A Python prefix-match pin such as `requests==2.32.*` is listed as unpinned. It was checked as the version "2.32.*", which matched every advisory OSV.dev holds for the package.
- `severity_filter` never hides an advisory whose severity is unknown, and maintenance notices and advisories on packages not built on this host are always listed in full.
- A yarn.lock entry whose header line is longer than the reader accepts makes that lockfile's npm names private (not sent, NOT CHECKED), as an overlong line inside an entry already did.
- `vulnerability_scan` of a large project answers within one call. Advisory records it runs out of time for are marked NOT CHECKED and read in a bounded background queue, so the next call is complete from the cache. Measured on a 2,084-dependency tree with an empty cache: complete in one call at 18 to 20 s.
- A dependency a Yarn workspace member declares is fixed in that member: the step names its directory and `yarn workspace <name> add <version>`, keeping its section and operator. At the root of a Yarn berry workspace the step is `yarn add <version>`, which does not rewrite the members' declarations.
- In a Yarn project (classic or berry), a vulnerable transitive dependency's fix names the dependency your package.json (or a workspace member's) declares and the command that upgrades it, when the lockfile proves the link; otherwise the step stays unverified.
- `dependency_check`, `upgrade_planner` and `vulnerability_scan` judge a Python package against the Python declared by the project that declares it, not only the repository root, and name the folder where a release is unsupported.
- A Poetry project with no poetry.lock has its exact versions checked. Ranges are listed as unpinned, git and url entries as not checkable, and path or private-source entries are never sent. Before, `requests = "2.31.0"` was listed as unpinned and never scanned.
- When a yarn or pnpm lockfile cannot be checked against package.json because the workspace member list could not be read whole, the answer says so (NOT CROSS-CHECKED) and why, without calling the lockfile damaged. A lockfile that is both damaged and not cross-checked shows both notes.

### Fixed

- A CRLF go.mod's `retract` directives are read.
- yarn berry: a lockfile key listing several descriptors resolves the direct dependency to the copy its range names.
- An OSV.dev batch answer is attributed to its own batch only.
- Advisory ranges: an unreadable bound decides nothing, events are evaluated in version order, and OSV.dev's answer for an exact version is never contradicted.
- PEP 440: `>V`, `<V` and `==V+local` admit what pip admits, and PyPI's latest stable release is the highest final release in PEP 440 order.
- A Cargo wildcard requirement (`1.0.*`) is the line it writes, not `^1.0`.
- An unlabelled advisory is graded by the highest valid CVSS score it carries.
- A merge-conflicted npm or bun lockfile whose blocks are all closed is judged by the locations it holds.
- Damaged or truncated lockfiles and manifests (JavaScript, Python, Go, Cargo, Ruby, PHP) and an unparseable package.json are reported UNREADABLE or PARTIAL, never read as complete or absent.
- gems.locked, go.work `replace` directives and pyproject.toml exact pins are read.
- A direct Go upgrade says when the fixed release needs a newer Go than go.mod states, for the final target when the plan raises it.
- The Go requirement caveat claims the minimum only for modules the project's build uses.
- PyPI answers say what holds a release back: no release that supports the project's Python, or none clear of the advisories on it.
- A proceed beside an unmaintained-package notice names the notice.
- The concise scan summary states advisories on dependencies not built on this host.
- Changelogs: "BREAK CHANGES" headings and PyYAML's release titles are read, and a denied "breaking change" is not flagged.
- An npm parent's requirement is read from its whole-package document, so the installed version is not sent to the registry.
- Text that names a private package is never sent to a remote embedding provider, and remote embedding requests use the proxy settings.
- `--doctor` reports the semantic recall provider the server will actually use; `ecosystem_pulse` offline says Hacker News was not searched.
- `developer_dna` reads only the rows it uses.
- `--setup` accepts a config with a UTF-8 BOM, refuses one that is not UTF-8 or has duplicate or second 4da entries, keeps file permissions, and removes its backup after a failed write.
- A cold scan reads advisory records 48 at a time instead of 24.
- A range check's "not examined" reason no longer repeats itself.
- A release blocked because CI on the tagged commit was cancelled says to re-run CI on that commit, not "Fix main".
- The README, SECURITY.md, the Gemini extension and the .mcpb description state what the code does (the .mcpb text no longer says only package names and versions leave the machine, and carries no tool count; `dependency_check`'s privacy note and README say which per-release documents are requested): pinned versions, which tools send which versions to a registry, that ecosystem pulse sends dependency names to Hacker News search, model-instance raters, `gems.locked`, and the concise scan's size (about 10k tokens for about 290 advisories).
- An unreadable manifest is called a file, not a lockfile.
- A yarn.lock or bun.lock in which a package's dependency has no entry (a truncated or damaged file) marks no package dev-only: scope is unknown, so advisories keep their full severity.
- pnpm lockfiles are not reported partial for optional dependencies named in `ignoredOptionalDependencies`, or for workspace members left out under `excludeLinksFromLockfile`.
- Yarn workspaces written with braces (`packages/{a,b}`) are recognised; when the member list cannot be read in full, a dependency missing from the lockfile is not reported as damage.
- A uv.lock is not called damaged for a dependency that a `[tool.uv]` override or constraint removes.
- Cargo: `1.0.0-alpha.x` is a prerelease, not a wildcard requirement.
- When an archive holds more changelog-named files than are read, the answer says so instead of blaming the file it read.
- Upgrade-target checks stay within the call's time budget. They could run past it, which replaced the whole scan answer with "did not finish".
- Repeat scans no longer ask OSV.dev again for advisory records it does not hold (remembered for one hour; `force_refresh` asks again).
- Changing a package.json in a Yarn project is picked up by the next plan even when yarn.lock is unchanged.

### Hardening

- Manifest patterns are matched without regular expressions, member walks and import scans are bounded, and archives are read to at most 32 files and 8 MB of text; an archive path is shown plain or as its basename.
- Changelogs are parsed under a time allowance; a cut-off parse is labelled.
- Registry-supplied names, versions, dates and licences, and crate dependency names from the sparse index, are held to their shapes.
- Response bodies have a per-host size limit, and rows over 24 MB are not cached.
- Advisory record requests are capped per scan (2,000 records, none started after 60 s); what was not read is NOT CHECKED and counted in `coverage.details_unchecked`.
- Files that decide private names go through one decoding reader under one size cap; private patterns are matched by a bounded matcher.
- The pyproject.toml array reader and the Cargo.toml dependency reader run in linear time.
- The plugin hook bounds what it reads and repeats only shaped names and version specifiers.
- The plugin hook repeats only a dependency's version specifier, read clause by clause; words placed after a version are not repeated.
- GitHub release pages and raw changelog files up to 64 MB are read, and are parsed under the same time allowance as archive changelogs.
- An oversized answer is never written to the cache, batch writes included.
- Requests to a local Ollama never go through a configured proxy.
- The background queue that finishes advisory reads is bounded (16 at once, 2,000 waiting), holds ids only, stops when the server shuts down, and reads each record under the private-name rules of the project that queued it. An OSV.dev answer naming tens of thousands of ids still costs no more than the per-scan limit of requests.
- The OSV.dev dependency query goes out as up to 8 smaller requests at once, and a slow advisory request is retried in parallel (at most 8 per scan).

### Tooling and tests

- A release requires green CI on the tagged commit, with the conformance suites run and required; CI runs every corpus-gated test, and the nightly report names every failed job.
- `pnpm run lint` (ESLint, correctness rules only) and `pnpm run typecheck` (the test suite type-checked) run in CI and pass with no warnings.
- A weekly mutation check runs 90 mutants and fails on any survivor outside the equivalent list.
- `scripts/release.mjs` bumps every version pin, and a test holds them to package.json.
- New tests hold rules that had none (HTTP rules, PEP 440 ordering, name folding, malware, control characters, fail-closed verdicts, batch attribution, private-name casing, README statements; only the two HTTP helpers may call the global fetch); tests that could not fail now can, and none depends on machine speed or a random port.
- `pnpm run check` fails when a mutation-check mutant no longer applies to the code. Two had gone stale unnoticed; all 90 apply and were run on the merged tree.
- `checkPass` in `dependency_check` (548 lines) is split into named stages in nine modules; the function is 46 lines. Behaviour is unchanged and no existing test was edited.

## 6.3.0 — 2026-11-15

- **Pre-publish fixes (round 10).**
  - *Privacy, one rule.* A name the project does not install yet is private
    only for a registry-wide reason: the package manager would fetch any name
    from a source that is not public. That covers a default registry, index or
    proxy; a requirements file's `--index-url`, `--extra-index-url` or
    `--find-links`; `registry`/`registries` in `pnpm-workspace.yaml`; a Cargo
    source replacement; GOPROXY; and a lockfile that installs everything from
    one private host. The request guard, dependency_check, upgrade_impact and
    the briefing now share this rule. dependency_check and upgrade_impact sent
    a new name to OSV.dev and pypi.org when the private index was set only in
    requirements.txt; they no longer do. Round 9's rule also made "add lodash"
    private in a project whose only npm packages are a privately scoped
    `@acme/*`; that is checked again. A `pyproject.toml` in a subfolder with no
    lockfile now applies its own index settings. Each private answer names the
    setting that makes it private and the `FOURDA_PUBLIC_MIRRORS` escape.
    Behaviour to know: under a private pip index, extra index or find-links,
    public names such as `requests` are NOT CHECKED (private), because pip may
    take any name from that index. One subfolder with a private index makes new
    names in that ecosystem private for the whole project.
  - *Versions as the package manager reads them.* A bare crates.io version
    ("1.6.0") is what Cargo reads as `^1.6.0`. It is now judged both as that
    release (a Cargo.lock already holding it keeps it) and as the range (a
    fresh resolve installs the newest 1.x), and the worse answer stands. When
    that newest release is under 3 days old, the answer is `wait`, with an
    exact `=X` pin given as the safe alternative. An npm range is judged at
    npm's own pick (the `latest` tag when the range admits it and it is not
    deprecated, else the highest non-deprecated release) and at the highest
    release Yarn or pnpm may install; both are named when they differ.
    `serde-json` is checked as `serde_json`, the spelling crates.io publishes.
  - *Briefing.* Ranges are read the way dependency_check reads them, so
    "add minimist >= 1.2.0, < 1.2.6" is avoid. An unreadable range no longer
    turns every other package in the call to unknown, which had hidden ctx's
    malware. A TOML entry (`smallvec = { version = ">=1.6.0, <1.6.1" }`) is
    filed under its own ecosystem and gives one verdict. Tasks with no verb are
    checked: "chalk 5.6.1/debug 4.4.2", "chalk@5.6.1, debug@4.4.2" and
    "pin chalk 5.6.1 and debug 4.4.2" are avoid. " / " separates items.
    "add debug, chalk and ms" checks all three. A loose word ("use blueprints")
    is checked by name only, with one lookup instead of two.
  - *upgrade_impact names what the target installs.* express 4.17.1 → 4.21.2
    said 2 advisories fixed and nothing remaining. 4.21.2 exact-pins
    vulnerable qs, body-parser and path-to-regexp; they are now listed in
    `held_dependencies_affected`. The answer gives `first_clean_release`
    (4.22.3, confirmed with OSV.dev). If the registry or OSV.dev can't be
    read, the answer is NOT CHECKED, never clean.
  - *Fix-path wording.* "no 3.x release clears every advisory" for
    event-stream 3.3.6 was false: 3.3.5 is clean. Scan and planner now say
    "No 3.x release after 3.3.6 exists; 3.3.5 (a downgrade) is clean; 4.0.0 is
    the smallest safe upgrade". A downgrade is only named after OSV.dev and its
    pinned dependencies confirm it. "No published version clears every
    advisory" now names the range that was checked.
  - *Offline answers from the cache.* With `FOURDA_OFFLINE=1` (or no
    network), vulnerability_scan, upgrade_planner and dependency_health answer
    from cached OSV.dev results, kept for 7 days past their 1-hour life. They
    name the oldest answer's age and keep NOT CHECKED for everything not in
    the cache. dependency_check names cached advisories for an exact version
    and leaves the verdict `unknown`. `force_refresh` offline no longer wipes
    the cache.
  - *upgrade_planner counts.* A dependency OSV.dev gave no answer for, with
    no newer release to offer, was counted as "vulnerable with no fixed
    release yet". It now has the action `not_checked` and is counted only as
    NOT CHECKED, never as vulnerable or clean. Clients that read `action`
    should handle the new value.
  - *Review fixes.* A `pnpm-workspace.yaml` whose `registries` map spans
    several lines was not read, so new names were sent; registry values are
    now read in every YAML shape, and one the reader cannot follow makes npm
    private for that folder (fail closed). A bare Cargo requirement "1.6" or
    "1" is read as Cargo reads it, a caret range; a release in that range
    held by the project's Cargo.lock is judged too, and the worse answer
    stands. A renamed crate is explained by the difference that applies
    (letter case, "-"/"_", or both). Offline, a fix release that was not
    checked says live lookups are off, not that a check did not finish.
  - *A wide range no release of which is clean is held.* A dependency spec
    is now judged at the newest release it admits, the one a fresh install
    or refresh gets. A range whose newest admitted release is affected makes
    the parent release affected; one that can't be read is NOT CHECKED. Until
    now any wide range counted as "not held", even when no release it admits
    is clean. mocha 10.6.0-10.8.2 require `serialize-javascript ^6.0.2`, every
    6.x of which is affected (an RCE among them), and 10.6.0 was named a clean
    target. It is now avoid, and upgrade_impact names no clean release in
    that line. An npm alias (`npm:event-stream@3.3.6`) is judged as the
    package it aliases. A safe pick is never a release the same answer calls
    avoid: react-native's deprecated 1000.0.0 placeholder is no longer offered.
    The shared rule vector ft-086 is amended in the 4DA corpus to match.
  - *Final review fixes.* A pip-style comparator on a name the task did not
    tie to PyPI ("add event-stream==3.3.6" in an npm project) is also judged
    on npm, and the worst answer stands, so event-stream 3.3.6 is human_only.
    In a project with both npm and PyPI, an ecosystem with no such release,
    or only a near-miss namesake, no longer outranks a real answer:
    "add rsa 4.7" and "add pandas 2.2.3" are judged on PyPI. When the guess and the
    project's own ecosystem give the same answer, the project's is reported. Planner rows say
    which dependencies a parent release holds (exact pin or range), never
    say "could not be read" for releases that were read, and say how many
    releases were checked when not all were. The planner's
    pinned-dependency checks now run within its time budget, and a row whose
    check did not finish is NOT CHECKED with no target named.
  - *uv's find-links.* `find-links` and `no-index` (`UV_FIND_LINKS`,
    `UV_NO_INDEX`, `uv.toml`, `[tool.uv]`, `[tool.uv.pip]`) were not read, so
    private names in a project that installs private wheels through uv were
    sent. They are now treated like pip's find-links.
  - *Briefing commands and specifiers.* `poetry add`, `uv add`, `pdm add`,
    `pipenv install`, `pipx`, `rye`, `cargo add` and `go get` fix the
    ecosystem for everything they name. "poetry add pyyaml@5.3" in an npm
    project is now checked on PyPI and comes back human_only. `gem`,
    `bundle`, `composer` and `conda` arguments are NOT CHECKED, never looked
    up on npm. A comparator glued to a name (`requests~=2.31`,
    `flask<2.2.5`) reads as PyPI, and a name checked in several ecosystems
    reports its worst answer once. A release carrying a crypto-miner (e.g.
    PYSEC-2024-154, ultralytics 8.3.41) counts as malware and is human_only.
    A Cargo `=1.6.0` pin keeps its `=`. "add a retry with backoff" and "add a
    progress bar" no longer read `retry` or `progress` as packages.
  - *Startup.* The first tool call no longer holds up a concurrent `ping`
    (242-2,905 ms before, 4-5 ms after, measured on the built server); the
    database schema is created in one transaction. Resolving a very large
    lockfile pauses every 15 ms. On a 150,000-entry pnpm lockfile the worst
    ping during the first call went from 2.4 s to about 150 ms, with
    identical findings. The lockfile is read with less heap (peak 316 to
    243 MB). Known limit: the process peak on that lockfile is still about
    440 MB.
  - *Protocol.* In a 2025-03-26 session, a JSON-RPC batch with a cancelled
    request is answered without it, over stdio and Streamable HTTP. Before,
    the batch waited forever, and a later request reusing the id was folded
    into it. A repeated id in a batch is refused with -32600. An open stdio
    batch is written at the tool-call budget plus 10 s at the latest.
- **Pre-publish fix (round 9).** In a project whose every dependency comes
  from a private index or registry (pip behind `PIP_INDEX_URL` or a
  requirements file's `--index-url`, Cargo with crates.io replaced), a briefing
  task naming a new package with no ecosystem ("add zqxpy-new") guessed npm
  and sent the name to OSV.dev and registry.npmjs.org. The guess now counts
  the private dependencies, and a name that would be looked up in an
  ecosystem whose registry is not public, or whose installed packages are all
  private, is reported NOT CHECKED (private) and never sent. The
  malicious-package check across other ecosystems skips those ecosystems too.
- **Pre-publish fixes (round 8).**
  - *Briefing.* A list no longer stops at a common or standard-library word:
    "add uuid and electorn", "add ms, crossenv" and "add json and ctx" said
    `safe_to_delegate` with the malware unchecked. A version constraint in the
    task ("add minimist <1.2.6", `">=1.2.5 <1.2.6"`, "django>=2,<3") is read
    whole and checked as one constraint. Each version binds to its own package
    ("A, B to X and Y", "/" between items, "depend on X 1.2.3"), the summary
    shows the worst verdict of everything checked, and names past the check
    cap are listed as NOT CHECKED. OSV advisory text moved out of
    `advisories[].action` into `advisories[].quoted_from_osv`, named in
    `_meta.untrusted_text`. "install the git hooks" names no package. The
    round-7 entry said a `[dependencies.serde] version` edit counted when
    `[package]` also has a version line; it did not, and does now. One bad edit
    in a MultiEdit no longer hides the others.
  - *Verdicts.* A constraint is judged at the release the package manager would
    install, the highest one it admits ("minimist <1.2.6" installs 1.2.5, which
    is critical, and said proceed); the safe exact pins are still given.
    RustSec's `malicious` category and "removed from crates.io for malicious
    code" count as malware, so `evm-units` is avoid again (6.2.7 had it; 6.3.0
    candidates lost it). A batch answer that contradicts the advisories already
    known for a package no longer wins, is not cached, and names no safe
    release. The OSV cache moved to `osv:v9`. With the npm registry failing
    for express's own dependencies, vulnerability_scan and upgrade_planner
    said `npm install express@4.20.0` and `express@4.22.0`, releases that
    install a vulnerable qs or body-parser: a parent upgrade now names only
    the first release whose pinned and narrowly ranged dependencies were
    confirmed clean (4.22.3 here), or NOT CHECKED with no release and no
    command, and `parentUpgrades[].smallest` never names a release that
    installs an affected dependency. An advisory whose grade could not be read
    keeps a package at avoid. When the whole OSV scan did not finish within
    the call, upgrade_planner rated rows "low" and `risk_threshold: "high"`
    dropped them; their risk is now unknown, listed under every threshold.
    The PyPI range check's release bucketing never matched (its pattern had
    lost its backslashes), so every release was compared with every listed
    version; a cold django check spends about half as long there.
  - *Privacy.* Private Python names stayed private in more layouts: PDM sources
    with `pdm.lock`, Pipfile `[[source]]`, pip config values on a continuation
    line, `-i<url>`, `--index`, `--extra-index`, `--find-links`/`-f` and
    `PIP_FIND_LINKS`, and uv.lock git sources on a private host. Under a private
    GOPROXY a sub-package path of a private module is private. Twice
    percent-encoded names, Cargo path members, Go `replace => ../local` modules
    and `!`-escaped Go spellings are refused. Under a private registry, index or
    proxy, a name that is not installed is private when the lookup names its
    ecosystem. A project's own workspace crates and Go module count as local.
  - *Protocol and process.* An over-10 MB stdio line is discarded whole; its
    tail ran as a request. Closing stdin, SIGINT or SIGTERM cancels requests in
    flight and exits (it kept working for up to a minute). stdio serves batches
    for 2025-03-26 sessions like HTTP. `--doctor` tests OSV.dev and the
    registries through the configured proxy. An offline scan starts with
    "NOT CHECKED (offline)". Conflicting modes (`--setup`, `--doctor`, `--http`)
    exit 2; an absolute-form HTTP target is served or refused with 400, never
    500. Reading a 150k-entry pnpm lockfile peaks at about half the memory.

- **Pre-publish fixes (briefing, round 7).** what_should_i_know left a package
  or a version unchecked in common wordings. "bring in rustdecimal" in an npm
  project said `safe_to_delegate`: npm has no such name, so it was dropped as
  prose, and crates.io's rustdecimal is malware (GHSA-7pwq-f4pq-78gm). "pull in
  node-ipc 10.1.1", "we need node-ipc 10.1.1", "bring in ua-parser-js 0.7.29"
  and "pull in event-stream 3.3.6" never tied the version to the name, so the
  malicious releases were not flagged. "add express, ctx", "add lodash 4.17.21
  and crossenv" and "add chalk 5.6.2 and electorn" never checked the second
  package: a comma, or a version after the first name, ended the list. "replace
  request with axios 0.21.0" (and swap / migrate) said "Task adds axios
  (proceed)": the version was dropped and latest judged. `add "dbg":
  "npm:debug@4.4.2" to package.json` said "Task adds dbg (proceed), npm
  (proceed)" and missed the malicious debug 4.4.2. The task is now read clause
  by clause (a sentence break, ";", "then" or a new verb ends one): after the
  verb (add, install, need, use, include, require, bring in, pull in, replace
  A with, swap A for, migrate / switch from A to) comes a list of items, each
  `name [version]`, separated by commas, "and", "&", "+" or "plus", and each
  version is bound to the item just before it ("upgrade lodash to 4.17.21 and
  add express 4.x" gives 4.x to express). A package the task names a version
  for is checked at that version, in new_packages as in requested_versions, and
  the summary names it ("Task adds axios 0.21.0 (avoid)"); the version of what
  a swap takes out is not judged. Manifest entries written into a task read as
  the dependency they declare: `"name": "npm:real@1.2.3"` is real 1.2.3 (never
  a package called `npm`), `"name": "^1.2.3"`, Cargo's `name = "1.2"` and
  `name = { version = "1.2" }`, and pip's `name==1.2`; a manifest's own fields
  (`"version"`, engines' `"node"`, `edition`, `rust-version`,
  `requires-python`) are not packages. A name the task gives no ecosystem for
  that none of the project's ecosystems has is also looked up, for malware
  only, in the other ecosystems (npm, crates.io, PyPI); private names are still
  sent nowhere. Up to eight packages a task adds are checked (was three, and
  the rest were dropped without a word); past eight the rest are named as
  "NOT CHECKED: N more packages named in the task (...)" and the briefing is
  never `safe_to_delegate`.
  Everyday work still names nothing ("add tests", "add logging to the
  handler", "add tests, logging and retries"). The plugin's manifest-edit hook
  counted `"version"` and engines' `"node"` in package.json, and `version`,
  `edition` and `rust-version` in Cargo.toml or pyproject.toml, as dependency
  changes: only dependency sections count now (the edited lines' own section,
  or the manifest on disk when they do not show it).
- **Pre-publish fixes (verdicts, round 7).** With OSV.dev failing only for
  express's own dependencies, `dependency_check {express, "4.x"}` said
  `unknown` and still named 4.20.0 the smallest safe release, which a healthy
  run calls avoid (it pins a vulnerable qs, cookie and body-parser), and the
  summary told the agent to write a safe version the item names; "add express
  4.x" in what_should_i_know did the same, as did a failed second page of a
  querybatch or a hanging advisory record. A release whose held dependencies
  could not be checked is now never named safe: the answer says NOT CHECKED
  (`range_check.held_not_checked`), offers no release outside the range in its
  place, and is never wider than the healthy answer. upgrade_planner no longer
  puts an unconfirmed release in `targetVersion` when the batch query fails,
  and a row OSV.dev gave no answer for has risk `"unknown"` (ranked and
  filtered with critical) instead of `"low"`. A call that runs out of time
  keeps what it already read: chalk 5.6.1 is avoid on npm's "unpublished" and
  its MAL- record instead of `unknown`, and one hanging `/v1/vulns/{id}`
  request (now 4 s per attempt) no longer eats the whole call. Registry
  deprecation and yank messages are no longer inside this server's sentences
  (`recommendations`, fix notes, planner reasons, the briefing's actions): they
  are in a top-level `quoted_from_registry`, which `_meta.untrusted_text`
  names. Repository and changelog URLs from a registry are held to http(s), at
  most 300 characters, with no whitespace or control character (a
  5,000-character one came back whole). An advisory id or alias with a line
  break inside is dropped, not glued into one id. upgrade_impact reads
  `to_version: "latest"` as the newest stable release, says when a refused
  target is vulnerable, unpublished or malware, and reads `"lodash"` (quoted)
  as dependency_check does. A version that is not a release number ("latest"
  for a package the registry does not have, a range) is never sent to OSV.dev
  from any tool. upgrade_planner names one upgrade command once, however many
  parents lead to it (`sameCommandsAs`). Cache keys change: the OSV answer
  cache moves to `osv:v8`, fix-path facts to `fixpath:v16`, and
  upgrade_impact's registry index to `upgrade-impact:index:v2`.

- **Pre-publish fixes (robustness and protocol, round 7).** A lockfile of
  130,000 or more entries whose lookups went unanswered (OSV.dev down, or the
  query budget spent) came back NOT CHECKED "the scan failed (Maximum call
  stack size exceeded)": a list was spread into a function call. No array is
  spread into a call any more, and `pnpm run check` refuses a new one; 200,000
  npm, Yarn, pnpm and Bun entries with the network blocked are 200,000
  unchecked, for the network's reason. One unauthenticated `--http` request
  (`GET http://[`) ended the server; a request target that is not a URL is now
  answered 400, anything a request handler throws is answered 500 without
  stopping the server, and an error no request handled is logged on stderr in
  either mode instead of ending the process (a closed stdout still ends it).
  On stdio `{"jsonrpc":"2.0"}` and `{"jsonrpc":"2.0","id":77}` got no reply;
  each now gets -32600, under its id when it has one. `FOURDA_OFFLINE=1` left
  the server online (463 requests): every yes/no variable (`FOURDA_OFFLINE`,
  `MCP_AUTH_REQUIRED`, `FOURDA_GITHUB_CHANGELOG`) is on for 1, true, yes or on
  and off for 0, false, no or off, in any case; any other value is read as its
  safe side (offline, authentication required, GitHub not asked) and said once
  on stderr. The first call on a large lockfile blocked longer than 6.2.7: a
  100,000-entry npm lockfile spent 6.2 s building a requested-by list that was
  copied on every entry, and a 150,000-entry bun.lock 3.7 s dropping trailing
  commas one character at a time. Both are linear now: npm 100,000 entries,
  first call 12.9 s / 729 MB peak to 3.1 s / 503 MB; Bun 150,000 entries 10.8 s
  / 1,725 MB to 4.3 s / 608 MB (`bench/lockfile-scale`). The fix-path rows a
  call's time budget left unstarted are worked out after the call returns, so
  a second scan of an unchanged project asks nothing (js-nest-npm3: 49
  requests, then 0). `constructor`, `__proto__` and `toString` were accepted as
  tool parameters ("the limit is function toString() { [native code] }"); only
  a tool's own parameters are. Invalid params on `initialize`, `resources/read`
  and `prompts/get` were answered -32603 Internal error; they are -32602.
  HTTP served JSON-RPC batches that stdio refuses: a batch is refused the same
  way (-32600) unless the request speaks 2025-03-26 or earlier, the revisions
  that require a server to accept one. `--port 80abc` bound port 80 and
  `--bogus` started the server: a port is a whole number from 1 to 65535 and an
  unknown argument exits with the usage and code 2. A scan served from the
  cache said `_meta.offline: null`; it is `false` (a boolean always), with
  `osv_contacted: false` saying OSV.dev was not asked.
- **Pre-publish fixes (privacy, round 7).** An audit of 5d709ff found
  configuration layouts in which a private package or module name still
  reached OSV.dev, a public registry or HN; each was confirmed with a dead
  proxy, and each now has a test that runs every tool and asserts no request
  names the private package while a public one is still checked. A pip
  requirements file whose `-r base.txt` or `-c constraints.txt` (nested, each
  relative to the file naming it, loops and depth bounded) set
  `--index-url` / `--extra-index-url`: the included file's options now apply
  to the whole install, as in pip. uv and Poetry projects with no lockfile:
  a `[[tool.uv.index]]` that is the default or not `explicit`, `[tool.uv]`
  `index-url` / `extra-index-url`, `uv.toml` (the project's or above it, the
  user's, the system's, `UV_CONFIG_FILE`), `UV_DEFAULT_INDEX`, `UV_INDEX_URL`,
  `UV_INDEX` and `UV_EXTRA_INDEX_URL`, and a Poetry source that is not
  `priority = "explicit"` (primary, default, supplemental, legacy
  `default = true` / `secondary = true`) or a PDM source now make every
  package the project declares private, ranged and unpinned ones included; the
  public wheel indexes (PyTorch, NVIDIA, PyG) are still allowed as extra
  indexes. A PEP 508 direct reference (`name @ https://...`, `git+https://`,
  `file:`) or a uv / Poetry `git`, `url` or `path` source on a host that is not
  public makes that name private (pypi.org's files, the public wheel indexes
  and GitHub, GitLab and Bitbucket are public). Cargo: every workspace
  member's Cargo.toml is read (`members` globs, `exclude` respected), a `git =`
  dependency and a `[patch]` entry count like `registry =`, and
  `.cargo/config.toml` is read in the project, every directory above it and
  `CARGO_HOME` (`[patch]`, and `[source.crates-io] replace-with` a registry).
  npm: the global npmrc (`npm_config_globalconfig`, `<prefix>/etc/npmrc`,
  `%APPDATA%\npm\etc\npmrc`), a quoted `"@scope:registry"` key,
  `npm_config_@scope:registry` and every other `npm_config_*` in any case, the
  user's `~/.yarnrc.yml`, `YARN_RC_FILENAME`, `YARN_NPM_SCOPES` and
  `YARN_NPM_REGISTRY_SERVER` are read. The request guard reads a GOPRIVATE
  module in every git spelling: `https://github.com/org/mod.git`,
  `git+ssh://git@github.com/org/mod`, `git@github.com:org/mod.git`,
  `...#v1.2.3`, `.../tree/main`, a bare `mod.git`.
- **One mirror policy for npm, PyPI, Go and Cargo (behaviour change).** A
  default registry, index or proxy that is not public, consulted for any name,
  now makes that ecosystem's packages in the project private (never sent,
  reported as not checked, the setting named), as a pip `--index-url` already
  did. Until now an npm `registry=` host (and bun's `[install] registry`) was
  read as a mirror and unscoped names were looked up publicly with only a
  notice, and a `GOPROXY` pointing at a private proxy with no GOPRIVATE sent
  every module path to proxy.golang.org and OSV.dev. A server that only
  mirrors the public registry is declared with `FOURDA_PUBLIC_MIRRORS` (hosts),
  and its packages, lockfile hosts included, are checked again in every
  ecosystem. `registry_notice` for npm now says the packages were treated as
  private and names the setting.
- **Pre-publish fixes (scan speed, round 6).** On a 1,889-dependency npm
  project a vulnerability_scan with every answer cached took 3.7 s, and the
  server did not answer `ping` until it was done (6.2.7: 0.3 s); at 107,000
  lockfile entries `ping` waited 20.8 s. Every parent lookup re-read, re-parsed
  and re-walked the whole lockfile. Each lockfile is now read once, indexed
  child-to-parents once (kept while its size and modification time stay the
  same), and every lookup is a map read; npm, pnpm, Yarn classic and berry, Bun
  and Cargo lockfiles alike, and Python lockfiles are read once per call. Long
  work gives the event loop back every 15 ms, so `ping` answers in tens of
  milliseconds during a scan. A second scan in the same process re-sent about
  90 querybatch and 90 `/v1/query` requests: the fix confirmations went out one
  release per request, used up the 60-a-minute OSV.dev query budget, ran out of
  time waiting for it, and were asked again by the next scan. Small queries
  made at the same moment now share one request, concurrent checks of one
  release or one package's advisory list ask once, and an npm document still
  being fetched is no longer dropped and fetched again. The fix-target check and
  the fix-path verdicts run side by side. A transitive finding whose fix path
  was not worked out within the call now says so (`fix_action: "not_checked"`
  with `fix_action_note`, `action`/`action_note` in `fix_targets`) instead of
  carrying no action at all. A version that is not a release number ("latest"
  for a package the registry does not have) is never sent to OSV.dev and never
  confirmed. No cache key changes: what is cached, and its shape, is the same.
- **Pre-publish fixes (briefing, round 6).** In a project with package.json,
  package-lock.json and requirements.txt, what_should_i_know said
  `safe_to_delegate` for "add ctx", "add ctx, then refactor the handler",
  "install the ctx module" and "add `ctx`": it looked up npm's `ctx` (clean)
  and never PyPI's, which is malware (PYSEC-2022-199). A package the task names
  without saying where it comes from is now checked in every ecosystem the
  project uses, at once and within the same budget, and the worst answer
  stands (`also_checked` lists the others); "pip install ctx", "add ctx to
  requirements.txt", "npm i ctx" and "cargo add" still check only the one
  named. "we need X", "we'll need X", "bring in X" and "pull in X" read like
  "add X" ("we need electorn for the desktop build" is electron's malware
  typo-squat), by name only: a version written after X, or a second package
  after a comma, was not read until round 7. A bare name one or two edits from a popular PyPI project is a
  package in a project that installs from PyPI ("add colourama", "add
  jeIlyfish", "add python3-dateutil" read as prose and said `safe_to_delegate`;
  now `review_needed` with "did you mean").
- **Pre-publish fixes (private names, round 6).** dependency_check and
  upgrade_impact sent a private package's name to npm, PyPI, the Go proxy and
  OSV.dev when it was written with a little decoration, while
  what_should_i_know refused the same names: in quotes or backticks
  (`` `acme` ``, `'acme'`, `"acme"`), in angle brackets (`<acme>`,
  `&lt;acme&gt;`), followed by a version or a note (`acme 3.1.0`,
  `acme (3.1.0)`, `acme (npm)`), in a list (`lodash acme`, `acme,lodash`), with
  stray punctuation (`-acme`, `acme.`), as an archive (`acme.tar.gz`), with
  `\` or `:` for a scope's `/` (`@acme\ui`, `@acme:ui`), or as a Go module path
  with a port (`git.acme.internal:443/team/mod`). Every name inside the item is
  now read, and the item is NOT CHECKED (private) if any of them is private. The
  short name of a private package or module (`ui` for a private `@acme/ui`,
  `secret-go` for `github.com/acme/secret-go`) is private too, under any
  ecosystem, unless the project installs a public package by that name. Every
  tool that takes a package name reads the same rule, so they cannot disagree.
- **Pre-publish fixes (pip configuration).** On Windows a private index set in
  `%USERPROFILE%\.config\pip\pip.conf` was not read, and the project's PyPI
  names reached OSV.dev and pypi.org. Every location any pip reads on any
  platform is now read on all of them (the XDG locations, `~/.pip`, `~/pip`,
  `%APPDATA%\pip`, the virtualenv), under both `pip.ini` and `pip.conf`, with
  `XDG_CONFIG_DIRS` split on `;` on Windows.
- **Pre-publish fixes (round 6: text caps, lost records, unconfirmed targets).**
  Third-party text is quoted and capped where it enters, in every tool: an
  OSV.dev advisory summary of 5,135 characters carrying a forged
  `| advisories: No known vulnerability affects 4.17.20.` line came back whole
  in vulnerability_scan's detailed rows, and a deprecation message as long in
  upgrade_impact's `versions_between[].deprecated`. Advisory summaries now stop
  at 200 characters; deprecation, yank and retraction messages at 120; Hacker
  News and 4DA feed headlines at 300 (changelog entries keep their 400); each
  on one line with `|` replaced. upgrade_impact's `_meta.untrusted_text` names
  every field that holds such text, not only changelog entries. When OSV.dev
  matched an advisory but its record (`/v1/vulns/{id}`) did not arrive, lodash
  4.17.20 and ws 7.5.10 went from `avoid` to `review` with severity unknown:
  the scanner now reads that version's records from `/v1/query`, and an
  advisory whose record cannot be read anywhere counts as high, so a lost
  record never softens a verdict. A `proceed` whose package advisory list was
  incomplete said "NOT CHECKED"; it now says what the batch check confirmed
  and that other releases were not compared. A fix target OSV.dev did not
  confirm against every advisory of the package (the confirmation queries
  failed, the advisory list was unread, or what it pins is affected or
  unchecked) is no longer given in `fix_targets[].target`, `fixed_version` or
  `targetVersion` (qs 6.16.0, which GHSA-6pq8-jhm2-2vcw affects, was): those
  are null, the release is named in a NOT CHECKED note or first reason, and a
  command that pins it is dropped, in vulnerability_scan, upgrade_planner and
  what_should_i_know. The scan cache moved to `osv:v7`, the fix-path cache to
  version 15.
- **Pre-publish fixes (briefing, round 5).** what_should_i_know said
  `safe_to_delegate` for tasks that add malware: "add ctx", "add ctx to
  requirements.txt", "add extrahtml to requirements.txt" and "add logger-libs"
  in a Python project, "replace lodash with lodahs", "swap express for expres"
  and "add flatmap-stream". A bare "add X" now checks any plausible name, a
  name put in a manifest or the dependency list is always a package, and
  "replace/swap/switch/migrate A with/for/to B" checks B (at latest: a
  version written after B was dropped until round 7). Everyday English is
  not looked up ("install steps", "add routes to the app"), and a bare name no
  registry has and no malware record covers is read as prose. Quoted versions
  (`lodash@"4.17.20"`) and npm aliases (`lodash@npm:event-stream@3.3.6`) are
  judged at the version written; anything else after `name@` that cannot be
  read is unread, which keeps the briefing from `safe_to_delegate`. "lodash in
  package.json to 4.17.20" ties the version to lodash in a project without it.
- **Pre-publish fixes (verdicts).** A Go module path the go command would not
  accept as written (`github.com/gin-gonic/gin/`, `github.com//gin-gonic/gin`,
  `github.com/x/y/../../gin-gonic/gin`, `@v1.6.0` inside the path, or a case
  the module's own go.mod does not declare, such as `github.com/Labstack/Echo/v4`)
  said `proceed` for vulnerable versions: OSV.dev matches the exact path and
  matched nothing. dependency_check, upgrade_impact and what_should_i_know now
  answer NOT CHECKED (`not_checked: "module_path"`) with the canonical path.
  dependency_check of `{PyPI, django, 4.2.0}` took 25-30 s of CPU that blocked
  every other call; parsed versions are now kept, an advisory's listed versions
  indexed, and each release's advisories computed once (about 0.3 s warm;
  litellm 1.82.7 from 20 s to under 1 s warm). The typo-squat name check runs
  whenever the project's lockfiles do not hold the package, with `from` or
  without. upgrade_planner reads go.mod `replace`: it says to move or drop the
  replace (`go mod edit -replace=...`), or that a fork or local replacement
  blocks the fix, instead of a `go get` that changes nothing built. An npm
  alias in `to` (`npm:lodash@4.17.20`) is judged as the package it installs.
  dependency_check no longer names a maintainer-flagged "bad release"
  (lodash.template 4.18.0) as the safe release; a malicious name lists every
  record covering it (GO-2025-3451 beside MAL-2025-2545); and a "newest safe
  release" is one no advisory affects at all.

- **Pre-publish fixes (privacy and protocol).** `what_should_i_know` now
  recognises a private package the task names (installed, or covered by the
  private rules): it leads with `NOT CHECKED (private)`, lists
  `private_dependencies`, and never answers `safe_to_delegate` for it (a task
  upgrading `@acme/vault-core` came back "No dependency of this project is
  named in the task", safe). A private PyPI index named by `--index-url` / `-i`
  in a requirements file, `PIP_INDEX_URL` or pip's config file makes the pins
  it serves private (`omega-internal-risk==3.1.0` reached OSV.dev and
  pypi.org); `--extra-index-url` keeps names public and says so. A name a task
  mentions is never looked up under a guessed ecosystem when the project marks
  it private in any ecosystem ("bump omega-internal-risk to 3.2.0", private by
  a pip `--index-url`, was guessed npm and sent to OSV.dev and the npm registry;
  black-box re-run 2026-11-14). A private name is also recognised in every form
  an agent may write it: `npm:acme-x`, `acme-x@1.0.0`, percent-encoded, with an
  invisible character, as a registry URL, `omega[extra]`, `omega==3.2.0`, and a
  GOPRIVATE module with a capitalised host (each reached the network; blind
  audit 2026-11-14). Deciding which names are private is now linear: a
  40,000-dependency tree took 34 s with the server unresponsive, now under
  0.1 s. The briefing reads "add event-stream version 3.3.6", "set lodash
  version to 4.17.20" and "version X of name", and a task that writes a release
  a critical advisory affects is `human_only` (event-stream 3.3.6 came back
  `safe_to_delegate`). `reason` carries every review finding beside an avoid
  (time 0.3.8 named the yank but not RUSTSEC-2026-0009), and no longer says no
  release in a range is clean while answering `proceed` on one. A JSON-RPC batch
  array, or a line that is not a JSON object, gets `-32600` instead of silence.
  The README says the Go proxy is asked for `.mod` as well as `.info`. No `_meta.privacy`
  says private names are sent any more (vulnerability_scan still said
  "private names included"), and a test holds every one to the README. One
  shared cleaning for third-party text (changelogs, OSV summaries, deprecation
  and yank messages, Go retraction rationales, HN titles) now removes Unicode
  tag characters and invisible operators too: an instruction hidden in tag
  characters survived the changelog parser. A malformed JSON-RPC line gets a
  `-32700` Parse error, a request before `initialize` is refused with
  `-32600`, and every tool error is one compact `{"error": ...}`.
- **what_should_i_know judges the version a task names.** "add lodash
  4.17.20" was judged at latest and came back safe_to_delegate; "pin axios
  to 0.21.1" did not see axios. `name@v`, `name==v`, "name to v", "name from
  a to b", "pin name v" are read and judged by dependency_check at exactly
  that version or constraint (`requested_versions`); one that is not proceed
  is never safe_to_delegate.
- **Every lookup goes through HTTPS_PROXY / HTTP_PROXY**, with NO_PROXY
  honoured, on every supported Node (undici's EnvHttpProxyAgent; `undici`
  7.30.1, MIT, pinned). A proxy that cannot be reached makes the answer NOT
  CHECKED, never a direct connection.

- **dependency_check says avoid for a name that is malware itself.** `{npm,
  lodahs, latest}` said proceed: `latest` is 0.0.1-security, the empty
  placeholder npm publishes after taking a malicious package down, and the
  scanner rightly drops findings on an installed placeholder (it holds no
  code). `electorn`, `loadyaml`, `axois` and others read the same. A name npm
  holds with a security placeholder, or that a malicious-package record covers
  as a whole (open from the first version, every listed release, or a name the
  registry no longer has), is now `avoid`, with the records and the popular
  package it imitates when one is close ("Did you mean lodash?"). Hijacked
  releases of real packages (chalk 5.6.1, nx 21.5.0, ua-parser-js 0.7.29) stay
  avoid release by release, and the rest of those packages is judged as before;
  vulnerability_scan still reports no malware for an installed placeholder. On
  43 taken-down names checked live, all are avoid (6.2.7: 7 proceed); none of
  the 1,822 bundled popular names is flagged. The suggestion list is bundled
  (`src/live/popular-npm.ts`, from npm-high-impact 1.13.0), so it works offline.
  A name the registry does not have also gets the suggestion in its `unknown`.
- **dependency_check no longer says proceed for a name one slip from a popular
  package.** `expres`, `reactt` and `expresss` each said proceed: they are on
  the registry, no advisory names them, and the near-miss the server computed
  (express, react) was printed only beside names npm had already taken down.
  A NEW npm dependency (no `from`) whose name is one edit, a dropped `.js` /
  `-js` / `js` / `node-` affix, or (from 6 characters) two edits from one of
  the 1,822 bundled popular names now gets a `name_check` signal: `review` with
  "did you mean express?" unless the name is established. Established means
  10,000 downloads a week or more and at least a thousandth of the popular
  package's own (a typo of a package installed 200 million times a week collects
  thousands of mistaken installs: `expres` 5,216 against 195 million), or
  100,000 or more whatever that share, and first published at least 90 days
  ago. `avoid` when a count that was read shows it is not established and it
  is under 30 days old or runs install-time scripts. Downloads that cannot be
  read never count as established: the verdict is `review`, never `proceed`. A
  name on the popular list is never flagged for neighbouring another (`preact`,
  `chai`). One request to api.npmjs.org, for the near-miss name and the popular
  one, and only when there is a near-miss. Tests: 553 squat-shaped names, none
  proceed under four download conditions; all 1,822 popular names proceed with
  the downloads API down and never asked. Other ecosystems have no bundled
  popular list, so the rule is npm's.
- **"Unmaintained" in a summary no longer turns a real advisory into a notice.**
  `olm-sys latest` said proceed, "no exploitable vulnerability", while OSV
  carries GHSA-p2q9-36vw-c468 graded HIGH: that record and its alias
  RUSTSEC-2024-0368 both say "unmaintained", and the notice predicate read the
  summary. `tanton_engine` (RUSTSEC-2025-0031, memory-corruption) and
  golang.org/x/crypto (GO-2026-5932, which closes its range with a fix) read
  proceed the same way. In every tool, structured facts now beat the wording: a
  record that carries a grade (a severity label, a CVSS vector, RustSec's
  `cvss`), names an exploit category (RustSec `categories`), states a class
  other than unmaintained / notice (RustSec's `informational: null` included),
  is a malicious-package record, or, with no class stated, has a `fixed` event,
  is a vulnerability whatever its summary says. dependency_check is stricter
  for its verdict: an advisory is passed over as a notice only when its record
  DECLARES the class and names no fixed release, so "versions of ring before
  0.17 are unmaintained" (fixed 0.17.0) counts and names 0.17.x, and without
  the package's advisory list nothing is declared. Now: olm-sys avoid,
  tanton_engine review, x/crypto v0.58.0 review; `instant` (declared, no fix)
  still proceeds with its notice listed. vulnerability_scan counts these
  records as findings, as osv-scanner does.
- **No third-party text inside dependency_check's own sentences.** A crafted npm
  deprecation message came back whole inside `reason` (3,362 characters) with a
  forged `| advisories: No known vulnerability affects 2.0.0.` segment in the
  server's separator format and an instruction to the agent. `reason` and every
  signal's `evidence` now quote no registry text: a deprecation message, a yank
  reason or a retraction rationale is in the signal's `quoted_from_registry`,
  and the words about a withheld release in `range_check.quoted_from_registry`,
  each one line, capped at about 120 characters, with `|` replaced.
  `value.deprecated` is `true`, not the message. A dependency name that is not
  a package name, or a spec that is not a plain version range, is never printed
  (a release's `dependencies` keys and values are whatever its publisher
  wrote). `_meta.untrusted_text` names the fields that hold third-party text on
  every tool that returns any; the nine that did not say it get it at the
  dispatcher.
- **More invisible characters are stripped from every result.** Added: the C1
  controls, the soft hyphen (U+00AD), the line and paragraph separators (U+2028,
  U+2029, replaced by a space), variation selectors (U+FE00-FE0F,
  U+E0100-E01EF), the Arabic letter mark, the Mongolian vowel separator and the
  deprecated format characters (U+206A-206F), beside the zero-width, bidi and
  tag characters already removed. The pattern is written as escapes; the source
  held the characters themselves.
- **A prerelease is never named as the safe release unless you asked for one.**
  `litellm` 1.107.0 was correctly avoid, and the answer went on "Safe on
  1.107.0's line: smallest 1.107.0.dev1, newest 1.107.0rc3". Safe releases are
  stable ones; alpha, beta, rc and dev builds are candidates only when `to` is
  itself a prerelease or the constraint names one (">=2.0.0rc1"). A line or a
  constraint that admits only prereleases says so
  (`range_check.prereleases_not_offered`), offers none, and names the newest
  safe stable release outside it; such a constraint is `unknown`.
- **A bare PyPI version is one release, as pip reads it.** `{Jinja2, "3.1"}`
  said proceed (for 3.1.6, reading "3.1" as the series) while `"==3.1"` said
  avoid (3.1.0 has ten OSV ids); an agent then wrote `Jinja2==3.1`. "3.1" is
  now 3.1.0, the same answer as "==3.1". For the series ask "3.1.*" or "~=3.1.0".
  npm, Cargo and Go read a bare "7" / "7.5", "1" / "0.17" and "v1" as ranges
  themselves, and those are unchanged. Every item now says how `to` was read
  (`to_read_as`).
- **An avoid over a held dependency now says what clears it.** Every Next.js 15
  release exact-pins postcss 8.4.31, and `{next, "^15.0"}` said avoid and "No
  release in ^15.0 is free of known advisories", nothing more. Whatever the
  held advisory's grade, `range_check.held_advice` now names the dependency,
  its advisories and the release of it that clears them (the override): review
  for a low or moderate one, as before, and avoid for a high or critical one
  with the override said. A release outside the range that was "not known safe"
  only because none had been judged (every release holds something) is judged
  and offered: 16.4.5 for next. When nothing in a range is safe, the answer is
  about the newest release whose only issue is a low or moderate held
  dependency, when there is one.
- **what_should_i_know checks the packages a task adds.** "add the lodahs
  package" came back safe_to_delegate: the briefing asked only which of the
  project's own dependencies the task names. It now reads the names a task adds
  (a package-manager command, "add the X package", "install X", a code-quoted
  name) and runs each through dependency_check at `latest`: a malware name is
  human_only, a near-miss name or one the registry does not have is
  review_needed, and a check that could not run is never safe. `new_packages`
  lists them with the verdict.
- **No more steering to a release years old over a moderate advisory a
  dependency holds.** `{npm, nx, latest}` said review and "Newest safe release
  outside it: 13.2.4" (December 2021) because every 24.x exact-pins minimatch
  10.2.5 (GHSA-g3hv-75wg-m249, moderate). When no release in range is safe, the
  newest safe release outside it is offered only when it is at most one major
  below the requested one and under about 18 months old. When a low or moderate
  advisory on a held dependency is what stands in the way, the answer names
  the dependency, its advisories and the release of it that clears them, with
  the override that installs it ("override minimatch to 11.0.1, a new major of
  minimatch: check that nx works with it"), in `range_check.held_advice`. A
  release that is itself vulnerable (nx 21.5.0) is pointed at the newest
  release clear of the package's own advisories, with the same advice, not at
  13.2.4. High and critical held advisories are unchanged: avoid.
- **vulnerability_scan and dependency_check read a malformed range bound the
  same way, OSV's.** GHSA-92cp-5422-2mw7 (go-redis v9) opens a range at
  `9.6.0b1`. vulnerability_scan treated the record as unreadable and said no
  release clears it ("9.6.3 is still affected"); dependency_check read the bound
  as 0. Both now read it as OSV.dev does (`9.6.0-b1`: missing parts are 0, a bare
  suffix is a prerelease), and both name v9.6.3 for an installed v9.5.1.
- **CVSS v4.0 vectors are scored.** A record with only a `CVSS:4.0/` vector and
  no label (RUSTSEC-2026-0459, libsqlite3-sys) was graded `unknown`; it is now
  medium (6.8). The score is a port of the FIRST reference calculator, checked
  against it on 100,000 random vectors with no difference. A curated label still
  wins, and a v3.x vector still wins over a v4.0 one.
- **upgrade_planner reads the app's plan schema 5 as well as 4.** The 4DA app
  now writes the mechanisms `lockfile_refresh`, `parent_update` and
  `blocked_upstream` (`lockfile_or_parent_update` now means the route is
  undecided or differs between copies) and `blocked_upstream` holds on a step.
  Each step gets a `next_step` sentence in its schema's terms; a blocked step
  names no upgrade, says what holds each copy and lists the options. Holds are
  narrowed by `project_path` with the lines. Any other schema still falls back
  to the standalone plan, saying why.
- **The first scan after updating fetches again, once.** The scan cache moves to
  `osv:v4` and the fix-path cache to version 12, since entries written by 6.2.7
  hold the old grades and range readings.
- **A lockfile `.gitignore` lists is scanned, and what is not scanned is
  listed.** A project whose `.gitignore` named `package-lock.json` read "5
  dependencies, 0 vulnerable" with no `coverage` block while
  `backend/package-lock.json` held 750 packages and 171 advisories; lockfiles
  in dot-directories (`.github/actions/*`, `.design-system`) were skipped the
  same way. A lockfile is what is installed, so it is read whether or not it is
  committed, and a dot-directory is a directory like any other. A directory
  `.gitignore` excludes is still not scanned (it is as often a scratch clone as
  the project's own code), and installed code, build output, caches and tool
  state (`node_modules`, `target`, `dist`, `.venv`, `.tox`, `.git`, `.claude`
  ...) are never entered; every lockfile found in an ignored directory, or
  sitting directly in a `build/`-style one, is listed by path under
  `coverage.not_scanned.lockfiles` with `coverage.complete: false`.
  `_meta.resolution.lockfiles` marks a file read although gitignored.
- **A manifest with no lockfile is never a clean result.** Exact pins in a
  `package.json` or `Cargo.toml` with no lockfile were checked and the answer
  said nothing more: `next 15.5.29` alone read "3 dependencies, 0 vulnerable"
  while the postcss it installs has four advisories. The answer now says the
  transitive tree was not resolved (`coverage.unresolved_manifests`). A
  manifest in a subdirectory that no lockfile above holds as a workspace
  member is listed (`coverage.manifests_without_lockfile`), a binary
  `bun.lockb` is named as unreadable, and `environment.yml`, a `setup.py` with
  `install_requires`, a `pylock.toml` and a `Pipfile` with no `Pipfile.lock`
  are named under `coverage.not_covered`. A `pyproject.toml` with no lockfile
  lists its dependencies as not checked instead of advising `poetry install`.
- **A requirement with no pinned version reads NOT CHECKED.** `pydantic>=2.0.0`
  gave "pydantic unknown (direct): no known advisories", and a requirements
  file that pins nothing was said to "pin only the packages listed". Such
  requirements are listed in `coverage.unpinned_requirements`; when nothing at
  all was scanned the totals are null, not 0.
- **Two lockfiles in one directory: the answer says which was read.** With a
  `package-lock.json` and a `yarn.lock` (or pnpm, Bun) side by side, the first
  by rank was read without a word. The other is now compared and, when it pins
  a different set, named in `coverage.conflicting_lockfiles` with the packages
  that differ.
- **npm aliases in package-lock.json are scanned as the package they install.**
  `"my-lodash": "npm:lodash@4.17.20"` was sent to OSV as `my-lodash` and read
  "no known advisories", in lockfile versions 1, 2 and 3. The entry's real name
  (v2, v3) or its `npm:` spec (v1) is used, and the dependency stays direct.
- **Git and URL dependencies are not matched as registry packages.** A
  `bignumber.js@2.0.7` resolved from `git+ssh://` was checked as npm's
  `bignumber.js 2.0.7`. Dependencies installed from git, a URL or a local
  archive (package-lock.json, yarn.lock, pnpm, Bun, uv, Poetry, Pipfile.lock,
  requirements files) are listed in `coverage.not_checkable` and never sent to
  OSV under the registry name. Their location is not echoed. Cargo git sources
  are unchanged (the shared conformance truth counts them).
- **Damaged and oddly encoded files are not read as less, silently.** A UTF-16
  `requirements.txt` (what Windows PowerShell 5 writes for `pip freeze >`) gave
  0 dependencies, and a UTF-8 byte-order mark made a valid `package-lock.json`
  "invalid JSON": both are decoded. A truncated `Cargo.lock` read as 14 of 85
  packages and a truncated `pnpm-lock.yaml` as 17 of 93 with no notice: a
  lockfile that is cut short or damaged (also `yarn.lock`, `poetry.lock`,
  `uv.lock`, `pdm.lock`) is reported in `coverage.partial_lockfiles` with what
  gives it away. On about 200 whole lockfiles (the conformance corpus and
  local repositories) the checks flag none.
- **The stored scan is at most one hour old.** The server lives as long as the
  IDE, and the scan `what_should_i_know`, `upgrade_planner` and
  `dependency_health` reuse never aged. Past an hour it is taken again; if that
  fails the answer is NOT CHECKED, never the old scan.
- **An advisory whose record could not be fetched is NOT CHECKED, not
  "unknown, no fix".** One failed detail fetch turned a critical into
  `unknown` with no fix version and cached that for an hour. Such a row now
  carries `details: "NOT CHECKED"`, is never dropped by `severity_filter`, is
  not worded as "no fix version published", makes the answer incomplete
  (`coverage.details_unchecked`, in every tool), and is not cached.
- **Every page of an OSV answer is read.** `next_page_token` from querybatch
  was ignored. It is followed; a dependency whose later pages cannot be had is
  unanswered, not recorded with its first page.
- **A cloned repository can no longer hang the server.** Two lines of
  `.gitignore` (`a*a*...*b`, 20 stars) beside a 40-character directory name made
  6.2.7 stop answering: `dependency_check`, then `tools/list`, for as long as
  the process lived. Patterns were translated to regular expressions and
  matched during the synchronous startup walk. They are now matched without
  backtracking (each `*`-separated piece is located once, left to right; a
  path is one forward pass over its segments), `**` is read as git reads it
  (`src/**/fixtures` no longer matches `src/notfixtures`), and a file's size,
  its rule count and each pattern's length are capped. Anything over a cap is
  not applied as an ignore rule, and a negation that cannot be applied
  re-includes everything below its file, so a cap can only make the walk scan
  more. The walk itself has a time budget (10 s, `FOURDA_WALK_BUDGET_MS`):
  past it the answer is a partial scan that says so ("the directory walk
  stopped at its 10 s time budget"), with `coverage.complete: false`. A lockfile
  or manifest over 64 MB is not read and is reported as UNREADABLE, "its
  dependencies were not checked". A 200 KB `Cargo.toml` of repeated `[package]`
  headers, which took 3.8 s to read, takes under a millisecond.
- **An over-long argument is refused, and a long constraint no longer blocks
  the server.** A `to` of 8 KB (`>=` and 4,000 one-digit tokens) took 7 s and
  held up a concurrent `tools/list`; 40 KB never answered. A version or
  constraint is limited to 256 characters and a package name to 512, with an
  error that says which argument, how long it was and how it starts. The range
  parser is one pass and each constraint is parsed once, not once per
  published release.
- **Every tool call has a time budget of 20 s** (`FOURDA_CALL_BUDGET_MS`),
  counted from the moment the request arrives. A cold `dependency_check` for
  litellm or Django took 21 to 37 s, and with OSV.dev stalled 49 s, after which
  it said OSV "did not answer within 15 s". `vulnerability_scan`,
  `dependency_health` and `upgrade_planner` size their own waits from what is
  left and answer with what they have, the rest NOT CHECKED. A call still
  running at its budget is answered in its place: every `dependency_check` item
  `unknown` ("did not finish within 20 s ... This is not a proceed"), any other
  tool an error that starts NOT CHECKED. Nothing is aborted: the lookups run on
  and are cached, so the same call made again answers from them. OSV's own
  message now says "did not answer within 15 s on either of 2 attempts".
- **A fix target must exist for that exact package or module path.**
  `go.etcd.io/etcd` was sent to "v3.4.44", a fixed version OSV names for the
  import path that the Go proxy does not serve for that module (Go major 3 is
  `go.etcd.io/etcd/v3`). A target above every release the registry listed is
  now asked for by name (the proxy's `.info`, the npm registry, PyPI, the
  crates.io index). Served: it is the target, without the "confirm it is
  published" caveat. Not served: no release is named, the step is
  `no_fix_available`, and the reason says "No installable fix on this module
  path" and where the fix lives ("Go major 3 is a different module,
  go.etcd.io/etcd/v3 (the proxy serves it, ...), and moving to it changes the
  import path"). The advisory's own row says the same. Unanswered: the caveat
  stands.
- **A release its maintainer deprecated by itself is never the target.**
  lodash.template 4.5.0 was sent to 4.18.0 ("Bad release. Please use
  lodash.template@4.5.0 instead.") past 4.18.1, because the package is retired
  and every release is deprecated, which the rule read as one line-wide notice.
  A release whose `deprecated` message is not the notice the rest of its line
  carries is now withdrawn like any other: the target is 4.18.1, with 4.18.0
  named as passed and 4.18.1's own retirement notice still said. A line whose
  releases all say one thing is unchanged (glob 10.x keeps 10.5.0).
- **No parent upgrade when a lockfile refresh is enough.** "tailwindcss 3.4.19
  is the smallest tailwindcss release that brings in sucrase 3.35.1" was said of
  a project whose installed tailwindcss 3.4.18 already requires `sucrase
  ^3.35.0` (2 of 9 sampled claims; the same for `@azure/identity` under
  `@vscode/vsce`, which was told to cross a major). When every installed parent
  of the blocking parent already admits a release of it that fixes the package,
  the step is `lockfile_refresh` with the exact command (`npm update sucrase`),
  names no upgrade of anything the project declares, and carries no
  `parentUpgrades`. A parent that does not admit it is still named, as before.
- **An override the project already has is read.** With `"overrides": { "qs":
  "^6.16.0" }` the plan read request's own `~6.5.2`, called the parent stuck
  and said to add an override. npm `overrides`, pnpm `pnpm.overrides` (and
  `overrides:` in pnpm-workspace.yaml) and Yarn `resolutions` are now the
  effective requirement, each for its own tool: an entry that admits the fix
  makes the step `npm update qs`; one that excludes it makes the step "change
  that entry", with no parent blamed and no second override suggested.
- **vulnerability_scan and upgrade_planner give one answer per finding.** On
  4DA's own src-tauri the scan said "Upgrade zip 8.6.0 → 9.0.5" while the
  planner said, correctly, that docx-rs 0.4.22 (its newest release) requires
  `^8.6.0`. The scan now runs the planner's fix-path verification on every
  vulnerable copy it lists, and a transitive copy's recommendation is that
  verdict in the planner's words: "Refresh ... with a lockfile refresh",
  "Upgrade the parent that pins ...", "Blocked upstream: ... it takes an
  override or replacing the parent", or "Waiting on upstream". A copy whose fix
  path could not be read in time says so (NOT CHECKED) instead of naming a bare
  version. `fix_targets` carries the planner's `action`, `breaking` and
  `commands`; a concise row carries `fix_action` and `fix_breaking` for a
  transitive copy.
- **A yanked release is never named for code this host does not build.** The
  plan named crypto-bigint 0.7.6 (yanked on crates.io) for a crate not built on
  Windows: those rows were never checked. They are now checked like any other
  (after the findings that count): the target is 0.7.9, with 0.7.6 to 0.7.8
  named as yanked, in the plan and in the scan's platform-inactive rows.
- **"breaking" is honest about forced versions.** "Force uuid to 11.1.1" under
  request 2.88.2 (`^3.3.2`) said `breaking: false`; request does
  `require('uuid/v4')` and uuid 11 removed that export. A forced override,
  resolution or Cargo `[patch]` that crosses a major version of what the parent
  declares is now `breaking: true`, and the step says why (zip 8 → 9 under
  docx-rs is one). A transitive step whose only move is a major upgrade of what
  the project declares is breaking too.
- **A dead installed line names the smallest safe release and the newest.**
  "No 8.x release clears every advisory: 9.0.0 is the smallest safe release, on
  the nearest later line that has one; 9.0.3 is the newest safe release"
  (jsonwebtoken 8.5.1; Django 3.2 → 5.2.17, newest 6.1.3), in the plan's
  reasons (with `latestVersion`) and in the scan's recommendation and
  `fix_targets.newest_safe`. Only where the project picks the release (a direct
  copy, or one it must force).
- **Python and Go transitive fixes say the step.** Every one was "waiting on
  upstream" with no command. PyPI: the parents' requirements are read from
  poetry.lock, or from each parent release's `requires_dist` on PyPI (uv.lock,
  compiled requirements files); when every parent admits the fix and the newest
  release they admit is clean, the step is `lockfile_refresh` with `poetry update
  certifi`, `uv lock --upgrade-package certifi` or the `--upgrade-package`
  re-compile; when one excludes it, "blocked upstream" names the parent and
  whether its newest release admits the fix (requests 2.25.0 requires
  `idna<3`; 2.34.2 admits 3.15). A fix that drops the project's lowest Python
  is said as that: sqlparse 0.6.0 requires Python >= 3.10, so a `^3.8` lock
  keeps 0.5.x whatever Django declares. Go: no requirement sets an upper bound,
  so an `// indirect` module is raised with `go get module@vX`, then `go mod
  tidy` (two command entries: `&&` does not chain commands in Windows
  PowerShell 5.1; not when go.mod replaces or excludes the module). A
  requirement that cannot be read leaves the old label: never a refresh on a
  guess. Nor is one decided when a uv.lock `[manifest]` constraint or override
  names the package, or when a parent's requirements on it are gated by
  environment markers (`python_version`) and do not all admit the fix. The
  dead-line wording is not used for calendar (certifi 2020.12.5) or epoch
  versions.
- **Platform activity is tracked per lockfile.** One lockfile that cargo cannot
  resolve (a stale example) made every crate it shares with the project's real
  lockfile count as built on this host. A finding now carries
  `platform_inactive_in`: the directories that lock that copy without building
  it here, and `upgrade_planner` aims its commands at the others and says which
  lockfile the step is not about. Nothing a lockfile may build is hidden.
- **Operating-system directories are not scanned.** `project_path` (and the
  directory a host starts the server in) was unconfined: a scan of
  `C:\Windows\System32` read the clones that had landed there and sent 2,122
  package pairs. Drive and filesystem roots, the Windows directory and
  everything below it, the roots of Program Files, ProgramData and Users, and
  on Linux and macOS the system's own directories (`/usr`, `/etc`, `/System`,
  ...) are refused with an error that says why and asks for the project's
  root; a server started in one scans nothing and each tool says so.
- **Three answers that read as fine when nothing was checked.**
  `dependency_health` with an `ecosystem_filter` that matches nothing returned
  100/100 over 0 dependencies; it now returns no score and says what the
  project does hold. A `vulnerability_scan` served whole from the advisory
  cache said `_meta.offline: false` with the network dead; `offline` is now
  `null` there, with `osv_contacted: false` and a note. `HTTPS_PROXY` /
  `HTTP_PROXY` / `NO_PROXY` were ignored in silence: they are honoured on Node
  24.14 and later, and on Node 22.21 and later when the server is started with
  `NODE_USE_ENV_PROXY=1`; otherwise the startup log and `--doctor` say that the
  proxy is not used and what to set. Older Node cannot use a proxy.
- **The fix-path cache moves to version 13**, since entries written before hold
  the releases a maintainer flagged as candidates.
- **Nothing leaves the machine until a tool needs it.** With no tool called,
  `initialize` and `tools/list` already sent every dependency name in the
  project to OSV.dev: listing the tools started the background init, and the
  init started the vulnerability scan. The init now only reads the project;
  the first tool that needs the scan starts it (a briefing still waits for it,
  never reading an empty cache).
- **Private package names are never sent.** Every name, private ones included,
  went to OSV.dev and the registries; `FOURDA_OFFLINE` was the only off switch.
  With nothing to configure, a package is private when the machine says so: an
  npm scope mapped to a non-public registry in the project's or the user's
  `.npmrc` (or `.yarnrc.yml` `npmScopes`), a Go module matching `GOPRIVATE`,
  `GONOPROXY` or `GONOSUMDB` (environment or `go env -w`), a crate `Cargo.lock`
  installs from another registry or from git, a PyPI package `uv.lock`,
  `poetry.lock` or `Pipfile.lock` installs from an index other than pypi.org.
  `FOURDA_PRIVATE_PACKAGES` adds globs (`npm:@acme/*, Go:github.com/acme/*`).
  The scope rule reads `.yarnrc.yml` at any indentation and in flow style; a
  bare `@acme` covers the scope; PyPI names compare PEP 503-normalised; an
  empty `GOPRIVATE` falls back to `go env -w`; an npm lockfile `resolved` /
  `tarball` host other than the public registry (or the `.npmrc` default, read
  as a mirror) makes a package private; the rules are re-read when their files
  or the environment change. A private PARENT is never looked up either:
  `upgrade_planner` named `@acme/api` to registry.npmjs.org while planning the
  public `qs` beneath it; its fix-path lookups now refuse private names, the
  step says `NOT CHECKED (private)` with `privateParents`, and every OSV.dev,
  registry and search request passes one check that refuses a request naming
  a private package (a test fails on any request that bypasses it). Every
  spelling counts (`acme_core` and `Acme-Core` are the private `acme-core`);
  Gemfile.lock gems from a non-rubygems.org `remote:` and composer.lock
  packages from a private host or a declared non-Packagist repository are
  private too. With an `.npmrc` default `registry=` that is not public (read
  as a mirror), answers say that unscoped names are still looked up publicly
  (`registry_notice`).
  Such a package is read but never looked up: scans, health and plans lead
  with `NOT CHECKED (private)` and list why each is private
  (`coverage.private_dependency_list`), `dependency_check` answers `unknown`
  with `not_checked: "private"`, `upgrade_impact` refuses it, and
  `ecosystem_pulse` never searches for it.
- **The embedding provider never receives file paths.** The README said no
  file paths leave the machine, but `what_should_i_know` embedded its task
  together with every path in `files`. The provider now gets the task text;
  the paths still rank results locally. The README says exactly what an
  embedding provider receives.
- **dependency_check is faster, and answers concisely by default.** On 25
  public packages a check took 32 s cold: the advisory lists started only
  after every registry read, what npm releases hold was read one package at a
  time, and crates.io was paged 100 versions a request at one request a second
  (clap: five pages) while PyPI and Go waited behind it. Lookups that depend
  only on the names now start together and later phases reuse them, each
  registry has its own pool, and a whole crates.io version list is one
  request. Same 25 packages: 12 s cold. The default answer keeps the verdict,
  the reason (the evidence of every avoid, review, unknown and wait finding),
  the safe versions (`safe`), advisory ids, a malicious package's records,
  notices and every registry quote: 42 KB became 10 KB.
  `response_format: "detailed"` returns every signal as before.
- **dependency_check no longer reports a publish-trust drop against a later
  release.** `react@19.2.0` read "Publish trust dropped" against 19.1.10, a
  backport published a year later. The baseline is now the previous release
  on the line by version AND by publish time.
- **The cache is in `cache.db` in standalone mode too**, as the README says;
  it was inside `standalone.db`, beside your decisions and memories. The old
  table is dropped once.
- **README:** every install command pins the version, with how to update it;
  the Windows paths for Devin and VS Code show their backslashes again; a
  factual comparison with GitHub's `check_dependency_vulnerabilities`.

## 6.2.7 — 2026-11-08

- **dependency_check's prose no longer undercounts advisories.** With high or
  critical advisories present, the advisories signal named three of them and
  added "and N more", where N counted only the high and critical ones: axios
  1.7.4 read "... and 10 more" (13 in all) while `affecting_to` held 33 ids.
  It now states the total and the serious share: "1.7.4 is affected by 33
  known advisories, 13 of them high or critical: GHSA-35jp-ww65-95wh (high),
  GHSA-3g43-6gmg-66jw (high), GHSA-43fc-jf86-j433 (high) and 10 more high or
  critical."
- **"No release ... is free of known advisories" counts each advisory once,
  and all of them.** The count came from `range_check.affecting_all`, which
  names at most 10 ids, and a GHSA record and its PYSEC twin were counted as
  two: pyjwt 2.9.* read "... and 7 more affect every one", naming 10 of its 17
  advisories; it now reads "... and 14 more".
  Aliases are now grouped as everywhere else, and the new
  `range_check.affecting_all_total` carries the uncapped count.
- **The first scan after updating fetches its fix-path data again, once.** The
  cache behind fix targets (OSV package records and the npm, crates.io, PyPI and
  Go facts) moves to version 11 with the count change above, so entries written
  by 6.2.6 are not reused.
- **Dependencies:** the MCP SDK moves to `@modelcontextprotocol/server` and
  `core` 2.4.0, and `@modelcontextprotocol/node` 2.1.2; hono moves to 4.13.14
  (#50). What 2.4.0 changes (tool `outputSchema` handling, `$id`/`$ref` URI
  checks, `x-mcp-header` parameters) touches nothing this server declares.
- **Release pipeline:** the package is published from the exact tarball CI
  verified. `verify` packs it once and records its SHA-256. `install-smoke`
  installs that file on Linux, macOS and Windows with npm 10 and npm 12 (#47).
  The `.mcpb` bundles are built from `pnpm-lock.yaml` with a pinned mcpb CLI
  (#48). The publish job, the only one holding the publish identity, builds
  nothing and uploads that file (#49) with `--provenance`, so npm refuses before
  the upload if it cannot attest. Release jobs restore no dependency cache, and
  the GitHub release attaches exactly the three bundles the run built.
- **`bench/g7`** publishes the agent-level evaluation: 49 dependency tasks, run
  with and without the server, with its pre-registration, pinned truth, scorer
  and the 6.2.5 and 6.2.6 results (#53). It is not part of the npm package.
- The conformance corpus and shared rule vectors are pinned at 4DA `807e0a35c`.
  Since `511ba1cda`, only the Rust engine's skip list changed there, and every
  vector still passes here.

## 6.2.6 — 2026-10-30

Parity with the 4DA app's engine after its D-4, A-1 and F-7 changes. The
shared rule vectors are pinned at 4DA `511ba1cda` (schema 130); every one of
them passes, the conformance corpus too.

- **A transitive row's fix target is judged by what it installs, too.**
  upgrade_planner checked held dependencies on direct rows only, so it named
  serve-static 1.16.0, which exact-pins an affected send 0.18.0; it now names
  1.16.1, as vulnerability_scan does (shared vector pr-007).
- **A release whose held dependencies could not be judged is named, not
  counted.** When no release on a target's line cleared what it holds, the note
  said "no release up to X clears them" even if some of those releases were
  never checked. It now says "of the releases that could be checked (... NOT
  CHECKED)" (4DA #1039).
- **A fix version the registry does not list, below one it does, is no longer
  offered as a step.** node-ipc's GHSA-97m3-w2cp-4xx6 is "fixed" in 10.1.3,
  which npm does not serve. The package target already moved past it (12.0.0),
  but the advisory's own row still said `fixed_version: 10.1.3`; it now says
  11.0.0, with "10.1.3 is not a release the registry lists" (shared vector
  ft-078, audit A-1, the app's `installable_fix`). A Go pseudo-version is never
  called unlisted.
- **A fix newer than every release the registry listed** stays the target, as
  the app keeps it, and is now said: "confirm it is published before pinning
  it", in vulnerability_scan and upgrade_planner. For npm, what such a release
  pins cannot be read, so it is NOT CHECKED, never a clean fix.
- **upgrade_planner's summary** counts a target that pins an affected dependency
  (or whose pins could not be checked) as "NOT a clean fix", never as
  upgradable, fixed by a lockfile refresh or by a parent upgrade, nor as an
  answer OSV did not give in time.
- The held check on transitive rows costs one OSV lookup per npm row (a
  40-row plan took about twice as long in a synthetic test, still within the
  plan's budget and failing closed). Batching the rows' lookups was tried and
  dropped: one failed batch marked every row in it NOT CHECKED.
- The shared vectors' new `held` line kind (ft-079..ft-092) runs through the
  scan's own target path, and plain fix-target lines through `cleanFixTarget`,
  the scan's entry point (ft-076, a last_affected-only advisory, already
  passed there). The severity runner checks the optional `expect.notices`, and
  fix-target lines' `malicious[]` is now checked too.
- Two independent reviews of this change ran before release. The first found an
  unlisted fix named as "no installable fix" in place of the real reason
  (malware, or an advisory every fix brings in); the second found its fix too
  broad, and the batching above. Both are fixed, each with a regression test.
- `contract/app-schema.sql` follows the app to schema 130 (version lines only).

## 6.2.5 — 2026-10-26

### Pre-publish adversarial audit fixes (2026-10-26)

An independent six-track audit of the 6.2.5 candidate (oracle parity, fault
injection, security, honesty, install/release, cross-engine parity) found the
following. Each fix has a regression test that fails on the old code.

- **Suggested commands never carry text a repository controls.** `cargo add`
  put a Cargo.toml `[target.'cfg(...)']` header inside `--target "..."` and a
  renamed key after `--rename`, where a shell would expand it. Every command
  builder now checks every value it splices; anything else gets words, not a command.
- **cargo runs from the server's own data directory**, not a fixed folder in
  the shared temp directory where another account could plant a cargo config.
- **An unchecked fix target is never said to "resolve" anything.** When the
  target check runs out of time the line says NOT CHECKED; an alias group's fix
  is the highest any of its records names (netmask: 2.0.1, not 1.1.0).
- **A fix target is judged by what it installs.** A release that exact-pins (or
  narrowly pins) an affected dependency is not offered: express 4.22.3, not
  4.20.0, in vulnerability_scan, dependency_check and upgrade_planner.
- **One OSV record no longer blinds the scan.** An `affected[]` entry with no
  `package` (EEF-CVE-2026-56812, npm phoenix) made every dependency NOT CHECKED.
- **Desktop mode reads a project the app does not track** from its own
  lockfiles; the planner no longer answers "0 steps" for it.
- **Fail-closed, further:** an answer from an expired cache, a cache row
  fetched "in the future", a malformed querybatch entry, a stalled response
  body or a registry outage is never presented as a current, complete answer.
- **Malware** is critical in every tool, scan rows carry `malware`, and a copy
  with a clean later release is an upgrade, not a removal.
- **Honesty:** unsound RustSec advisories are never hidden as notices; Maven /
  Gradle / .NET tasks are never `safe_to_delegate`; a Maven-only scan has null
  totals; a Go scan says the standard library is not checked; a flat
  requirements.txt says its dependencies were not checked; aliases are counted
  once; two-part versions (Django 4.2 -> 5.2) are majors; a clean stable release
  comes before a prerelease fix; recalled memories are labelled untrusted data;
  the privacy wording names private package names, HN search and opt-ins.
- **PyPI advice:** a compiled requirements file is re-compiled
  (`--upgrade-package`), never hand-edited; pins of a fully pinned file are
  re-resolved together.
- **Paths:** symlinked requirements files and Cargo workspace members outside
  the project are not read; `[build-dependencies]` are normal dependencies.
- **Install:** `4da-mcp-setup` works on macOS and Linux (it was a no-op through
  npm's symlinked bin); CI now installs the packed tarball on all three OSes;
  the release verifies provenance on every run and pins npm.
- **Performance:** a large pnpm-lock.yaml is read in linear time (200k entries:
  409 s -> 0.6 s).

### An incomplete scan is never a clean one (audit A1/B-1/B-2, critical)

6.2.4 turned an OSV.dev outage, a 503, a timeout or its own rate limit into a
clean report. Reproduced 2026-10-12 with an empty cache: the 4DA app's `src-tauri`
(10,568 dependencies) came back `total_vulnerable_packages: 0`,
`dependency_health` scored it 75/100 and `upgrade_planner` said
`vulnerabilityDataAvailable: true`; the only trace was `_meta.offline`.

- **Large trees are answered in full.** querybatch requests (1,000
  dependencies each) go out as the query budget allows, waiting for it to
  refill (60 s at most), instead of failing the whole scan past 10 batches.
  The budget is 60 batches a minute. A failed batch is retried once. The same
  tree, cold, now reports 11,203 dependencies and 431 vulnerable packages
  (with `include_test_fixtures`; see below).
- **What OSV did not answer is counted, and leads the answer.** Dependencies
  with no answer (and no earlier cached one) are `unchecked`, never clean.
  `vulnerability_scan` then starts with `summary: "NOT CHECKED: OSV.dev
  unreachable (...) — N of M dependencies have no vulnerability answer"`,
  `coverage.unchecked_dependencies` counts them, and `total_vulnerable_packages`,
  `by_severity` and `clean_dependencies` are null (findings in the checked part
  are under `found_in_checked_dependencies`).
- `dependency_health` withholds `healthScore` and `vulnerableCount` (null) and
  adds `vulnerabilityCoverage`; `upgrade_planner` sets
  `vulnerabilityDataAvailable: false` and adds `vulnerabilityCoverage`. Both
  summaries start with "NOT CHECKED". The tool descriptions and the server
  instructions say an incomplete result is not a clean one.

### dependency_health says what each number counts

navcal read "Health: 19/100. 18 dependencies scanned, 26 vulnerable" (6.2.4
too): 18 was the direct runtime dependencies checked against their registry
(25 devDependencies left out), 26 the vulnerable packages among the 633
installed. The summary now names both populations ("18 direct dependencies
checked against their registries (25 devDependencies left out ...); 26
vulnerable packages in the full tree of 633 installed (1 direct, 25
transitive); 14 outdated (direct)"), the answer adds `treeDeps` and
`vulnerableDirectCount`, and the score states its penalties ("100 minus 55 for
vulnerabilities, 26 for outdated, 0 for deprecated") with `healthScoreBasis`.
`ecosystem_filter` now narrows the vulnerability counts too, and a project with
no direct dependencies reports 0, not 1.

### Coverage stated, not implied

- **Ruby and PHP are read** (audit A2): `Gemfile.lock` (RubyGems; git and path
  gems are local code and are skipped, as the desktop app does) and
  `composer.lock` (Packagist; `packages-dev` marked dev). Both are ratcheted at
  1.0 in the conformance corpus (RubyGems 143/143 findings, Packagist 44/44).
- **Ecosystems not read are listed.** Maven (`pom.xml`), Gradle, .NET
  (`*.csproj`, `packages.lock.json`, ...), Pub, Hex, SwiftPM, CocoaPods and a
  `Gemfile` / `composer.json` with no lockfile are reported in
  `coverage.not_covered`, in mixed repositories too. A project made only of
  them is told "NOT COVERED: ... Nothing was checked" instead of "No manifest
  files found ... Run this tool from your project root directory".
- **Test fixtures are not the project** (audit A3). Lockfiles under `tests/`,
  `test/`, `fixtures/`, `testdata/`, `__fixtures__/`, `conformance/` and the like
  are left out by default and counted in `coverage.not_scanned`;
  `include_test_fixtures: true` scans them. The 4DA app's `src-tauri` is 905
  dependencies of its own, not 10,568.
- **An unreadable lockfile is named** (audit B-9): merge-conflict markers,
  invalid JSON or a damaged file is listed in `coverage.unreadable_lockfiles`
  with the reason, instead of falling through to "no lockfile".

### Fix advice

- **No deprecated or yanked release as a fix target** (audit B-8): lodash
  4.17.15 is sent to 4.18.1, not the deprecated 4.18.0 ("Bad release"), and
  the note says why. See the readiness section below for what counts as
  withdrawn.
- **`last_affected`-only advisories** get the first published release above the
  installed version that no known advisory affects as a candidate, labelled as
  such, instead of "no fix" (audit A6), in `vulnerability_scan` and
  `upgrade_planner`.
- **A parent that will not move** (deprecated, or already at its latest
  release) turns "waiting on upstream" into `override_or_replace`, with the
  syntax for npm `overrides`, pnpm `pnpm.overrides`, yarn `resolutions`, or
  Cargo `[patch]` (audit A4).
- npm `-security` placeholder packages (`fs@0.0.1-security`) are no longer
  reported as malware (audit A5), as in the desktop app, under any advisory id
  (see the readiness section below).
- `vulnerability_scan` includes direct devDependencies by default, labelled
  `is_dev` and graded one level down, as the desktop app does (audit A8);
  `include_dev: false` leaves out every dev-only copy (see the final audit
  section below).
- `dependency_check` counts a vulnerability once across its alias records
  (GHSA + RUSTSEC), keeping the most severe grade. tokio 1.18.0's "6
  advisories" are 3, all moderate or low, so its `review` verdict was right
  (audit A9).

### Found in the pre-release readiness audit (2026-10-16 to 10-18)

6.2.5 was held back after an adversarial audit of the release candidate found
5 high, 7 medium and 8 low findings, and each fix below was reviewed again
before it was accepted. Every rule shared with the desktop app is pinned by
the shared rule vectors, which both engines run.

**Fix targets and versions**

- **Packagist and RubyGems are ordered as Composer and Gem::Version order
  them** (H2). Two-part OSV bounds such as `6.4` are padded, so targets stay on
  the installed line: symfony/process 5.1.0 goes to 5.4.51 and rack 2.0.6 to
  2.2.23, not 8.0.5 and 3.2.6. A two-part `fixed` bound no longer makes a
  vulnerable version look clean, and a Packagist lower bound with no stability
  suffix admits that release's prereleases (`>=8.0` admits 8.0.0-RC1, as
  Composer reads it). An advisory's enumerated `versions` list is honoured too.
  A RubyGems beta is never offered as a stable target.
- **A release its registry withdrew is never the target** (FX-H5, with the
  app): crates.io and PyPI yanked releases, and npm deprecated releases when a
  later, non-deprecated stable release exists on the same caret line. A
  whole-major npm notice is not a withdrawal: glob 10.4.5 goes to 10.5.0, not
  12.0.0. When every way out is withdrawn there is no target, `withheld` names
  the withdrawn releases, and the answer says "No installable fix", never "No
  fix published". The same rule applies to each advisory's own fix, in
  vulnerability_scan, upgrade_planner, dependency_check and
  what_should_i_know. If the registry cannot be read, the earlier answer stands
  and the answer says the withdrawal check did not run.
- **A deprecated or yanked release is excluded even when OSV's per-package
  query fails** (H5): lodash 4.17.20 goes to 4.18.1, labelled
  `installed_advisories_only`.

**upgrade_planner**

- **A transitive pinned by a parent that has a newer release is
  `upgrade_parent`, not "waiting on upstream"** (H1). `parentUpgrades` names
  the smallest parent release whose own requirement admits a clean version,
  and every declared dependency it arrives through (`levers`). That release is
  clear of the parent's own advisories (one with no published fix is named
  instead: "remains affected by ... (no fix published)"), and a dependency gets
  the same release on every row: NodeGoat's express goes to 4.22.3, on its own row and as the
  lever for path-to-regexp. When the parent's new requirement still admits the
  installed copy, the step names the refresh to run after the install, because
  npm keeps the copy (`refreshCommands`). A parent the lockfile cannot tie to a
  declared dependency gets no command (`leverUnknown`) and is
  `upgrade_parent_unverified`, not counted as fixed; a move across a major is
  flagged `breaking`.
- **A direct bump is raised to the release that also clears the vulnerable
  transitives it pins**, never onto a release its own advisories affect, and
  across a major only when a row's only fix is across it (then `breaking`):
  express 4.20.0 goes to 4.22.3.
- **Commands keep how a dependency is declared** (E8, with the app): an exact
  npm pin gets `--save-exact`, and `^`/`~` are kept and quoted (`npm install
  "x@~1.2.6"`, also pnpm, yarn 1 and yarn berry; Cargo `cargo add` with
  `--dev`/`--build`/`--target`/`--rename`; Go `go get`). No command is named
  for a spec it cannot carry (`>=`, `||`, tags, git, `workspace:`), for a yarn
  workspace member, or when the declaration does not admit the installed copy.
  Commands run in the directory that declares the dependency.
- **Dev-only vulnerable packages are planned by default**, labelled `isDev`,
  and rows rank on the scan's scope-adjusted severity with runtime rows first
  (H4). `include_dev: false` says what it left out.
- Advisories are counted once per alias group (M1). An advisory with only
  `last_affected` below the target is reported as resolved by it (M2).
- **API:** a new `upgrade_parent` action; `parentUpgrades[]` with `levers[]`
  (each with `commands`, `instructions` and `breaking`), `breaking`, `peer`,
  `moreLevers`, `leverUnknown` and `refreshCommands`; direct rows can carry
  `upgradeCommands` / `upgradeInstructions`.

**Severity**

- **One grade per advisory in every tool** (M6). An alias group no record of
  which grades it takes the highest grade among all of its GHSA aliases: GO-2024-3333
  is high, through GHSA-w32m-9786-jp63, in dependency_check,
  vulnerability_scan, dependency_health and upgrade_planner alike.
  `severity_from` names the alias the grade came from, and an alias that could
  not be read within the 5 s budget or the cap is listed, never guessed. The
  lookup uses the injected advisory source and makes no network call offline.

**Coverage and dependency_health**

- **Started inside a Maven, Gradle or fixtures-only project**, every tool says
  NOT COVERED or "only test-fixture lockfiles" instead of "no manifest found"
  (H3).
- dependency_health counts advisories, not OSV records, so its counts match
  vulnerability_scan's (pygoat 187, not 348). It counts the same population in
  its registry and vulnerable figures and says whether dev-only copies are
  included (L2).
- **An unreadable lockfile withholds the health score**, with
  `withheldReason` (M5). A refused requirements include, or a yarn.lock or
  requirements entry over the length cap, is named under `refused_includes` /
  `partial_lockfiles`. The score then covers the checked part only and says so
  (`scoreCoverage`, "at least" counts) (M4, L5).
- `--hash` options no longer push a requirements entry past the length cap.
  Hashed `pip-compile` pins with many wheels were dropped silently before.
- A `v`-prefixed version in an installed package.json is not install drift
  (L1).

**dependency_check and the rest**

- **An unmaintained-package notice never moves the verdict** (L3). It is
  listed in `maintenance_notices`, no longer counted in `affecting_to`, and no
  longer turns `proceed` into `review`.
- **npm security holding placeholders** (`0.0.<n>-security`) are not installed
  code under ANY advisory id (L4). crossenv 0.0.2-security under
  GHSA-c2m4-w5hm-vqjw read as malware when only MAL- ids were held. A
  publisher's own `1.0.0-security` prerelease stays affected.
- upgrade_impact reads every Cargo workspace member's features (M3).
- Fix paths read a parent's registry requirements without peerDependencies
  (L7).
- In standalone mode, `resources/list` lists only the tools it serves, and the
  startup line no longer claims working tools when the database is refused
  (L6).

### Found in the final release audit (2026-10-18)

A last audit of the release candidate found 1 high, 5 medium and 7 low
findings; the 4DA app's review of the same rules added three more. Each fix
was checked live on NodeGoat, pygoat, xsv, navcal and victauri, and the rules
shared with the app are pinned by the shared vectors.

- **No tool offers a release an advisory affects** (H1). upgrade_planner sent
  crossenv 0.0.2-security, npm's placeholder for removed malware, to 1.0.1, the
  malware itself (GHSA-c2m4-w5hm-vqjw, last_affected 1.0.1); cross-env.js,
  mongose, babelcli, d3.js, jquery.js, ffmepg, nodesass and nodefabric the
  same. Every release a tool offers (the planner's newest-release target,
  dependency_health's `latestSafeVersion`, what_should_i_know's `latest`) now
  passes the advisory check dependency_check decides `proceed` by, and the
  registry's withdrawals. A placeholder whose newer releases are all malware is
  `remove_dependency` ("remove it"); otherwise the newest release that is
  neither affected nor withdrawn is offered, or `hold_current` when none is.
  dependency_health's `latestStableVersion` stays the registry's newest stable
  release as published; when that release is affected or withdrawn,
  `latestStableNote` says so and `latestSafeVersion` names the one offered.
- **No release brings in an advisory the installed version does not have**,
  fixed or not (the 4DA lead's rule for both engines): not a fix target, a
  parent or lever release, or a newest-release offer. An advisory with no
  published fix is skipped only when the installed version already has it.
  When nothing qualifies, no release is named and the answer says "every
  fixing release brings in <ids>", naming every such advisory across all the
  releases blocked this way, sorted, not only the smallest one's. A parent or
  lever whose only admitting release carries such an advisory reports the
  outcome `introduces` (shared vector pr-010), not "no release admits".
- **A maintenance notice never blocks a release** (both engines, the #994
  review). An unmaintained or deprecated-package notice (the maintenance
  predicate: OSV `informational`, or unmaintained wording) never makes a
  release unclean, never leaves a row with no fix, and never produces
  `introduces`. The copy's own fix-target walk and the clean-copy checks
  behind parent moves and refreshes counted them before; a release affected
  only by a notice is now the target.
- **A fix that lands on malware says so.** When every release a fix could land
  on is flagged malicious, the row names no release and reads "<pkg> is
  flagged malicious (<id>): remove or replace <pkg>", not "still affected by
  MAL-x".
  dependency_health adds `latestSafeVersion` and `latestStableNote` and
  measures `versionsBehind` to the safe release; what_should_i_know's `latest`
  adds `registry_latest` and `note`.
- **One clean-release rule everywhere, with the app** (#981). A malicious
  advisory is never skipped:
  a release it affects is never clean, never a target and never "newest", and
  an installed copy it affects names no release ("... is flagged malicious:
  remove or replace ..."). An advisory whose ranges cannot be read leaves the
  decision undecided: no release, no command, and the reason. An advisory with
  no published fix never blocks a move that fixes the rest, and the named
  release says it "remains affected by ... (no fix published)". A parent's or
  lever's newest release is the highest stable, non-withdrawn release no
  malicious advisory affects, not its `latest` tag, which decides only the
  "already its latest release" wording.
- **One malware predicate** (the 4DA lead): a MAL- id, a MAL- alias, CWE-506
  in `database_specific.cwe_ids`, or GitHub's fixed advisory title ("Malicious
  Package in ..." / "Malicious code in ..." at the start, after leading
  whitespace; ids and CWEs trimmed, any case: the app's is_malware exactly); no
  other summary wording. GitHub's GHSA-c2m4-w5hm-vqjw ("crossenv is malware") has no MAL- id
  and is malware by CWE-506; GHSA-28f8-hqmc-7ph8 ("Malicious Package in
  ember-power-timepicker") has neither, and is malware by its title. It decides the offered release, the clean-release rule, parent
  standing and the placeholder note, and an installed malicious copy is
  critical in every tool. Scan rows carry `malware`; the advisory cache key
  moved so rows cached without it are not reused.
- **One grade per advisory, in every tool** (M2). vulnerability_scan kept the
  grade of the record with the most detail; the other tools kept the most
  severe. An alias group now takes the most severe own grade of its records,
  each read by its curated label first and its CVSS band second (as the app
  does: on the conformance corpus the label follows a CVSS v4 score neither
  engine computes); a grade inherited from a GHSA alias applies only when no
  record of the group has one. CVE-2026-4277 (GHSA-pwjp-ccjc-ghwg LOW,
  PYSEC-2026-52 CVSS 9.8) is critical everywhere, and `severity_from` names the
  record or alias the grade came from. dependency_health's
  `vulnerabilitySummary` adds `unknown`, so it equals vulnerability_scan's
  `advisory_by_severity`. upgrade_planner ranks by the scan's scope-adjusted
  grade: a dev-only medium is low, an ungraded advisory medium, a MAL- record
  high. The shared severity vectors run in the TypeScript runner.
- **devDependencies are declarations** (M3). The lever walk read only
  dependencies, optionalDependencies and peerDependencies, so a dev-only
  transitive had "no declared dependency above" it; navcal's @vitest/mocker
  and tinypool now name vitest. A workspace member's own dependency
  (packages/a devDependencies minimist ^1.2.5) is declared there, and its
  command runs in the member's directory.
- **One release per dependency across all rows** (M4). NodeGoat named
  express-session 1.18.1, 1.18.2 and 1.19.0 on three rows (1.18.1 still pins a
  vulnerable on-headers); xsv crossbeam-channel 0.4.4 and 0.5.0. Each
  dependency now gets the highest release its rows NEED (each lever's release,
  and its own row's target when that row is a fix) that crosses no further
  major and that its own advisories leave clean, on every row, with one
  command; a freshness row follows that release and keeps the newest as
  `latestVersion` (express-session 1.18.2 everywhere). The requirement,
  `resolvesTo` and refresh are recomputed at that release. A release lifted
  above its own smallest one records it (`smallest`); a lever through a
  transitive parent records the parent's smallest admitting release (`floor`)
  and the one it brings in (`brings`): NodeGoat's send copy reads "express
  4.21.0 is the smallest express release that brings in a serve-static that
  admits it, and express 4.22.3, the release express's own upgrade moves to,
  also brings in serve-static 1.16.3".
- **A declared bump that drops the package from the path comes before an
  override** (M5). xsv's memoffset 0.2.1 and lock_api 0.1.3 go away with
  crossbeam-channel, which no longer depends on crossbeam-epoch or
  parking_lot: the step says "goes away" and names the command, instead of
  pointing `[patch.crates-io]` at a fork (`goesAway`).
- **`include_dev: false` means one thing** (M6): every dev-only copy (every
  path to it is a dev one) is left out, in vulnerability_scan,
  dependency_health and upgrade_planner, and each states the same population
  ("N dev-only copies left out"; the scan's `dev_scope`). NodeGoat: 34
  vulnerable packages in all three, where health said 82 and the planner
  dropped 90 copies.
- Smaller fixes: with OSV's per-package query and the registry both down, the
  target says the withdrawal check did not run (7a); a lifted parent release
  whose requirement no longer admits the installed copy names no refresh, and
  none is named while another parent keeps the copy below the target (7b); a
  parent upgrade whose levers name no release is `upgrade_parent_unverified`,
  not "fixed by upgrading the parent" (7c); "admits" is said only of a
  requirement that admits the target (7d); Go versions keep their `v` in
  every target field (7e); a target with a whole-line npm deprecation notice
  (glob 10.5.0) stays the target and says it is deprecated, as
  dependency_check's `review` does (7f); a pin in a file included with `-r` is
  declared, and its edit names that file (7g).
- Parent and lever candidates follow the fix-target withdrawal rule (8a), and a
  parent stands as the app's does: deprecated (its latest release is), then
  already its latest release (the `latest` tag), then the walk. A vulnerable
  row with no fix names no release.
- **A declaration that already admits the fix is refreshed, not bumped** (with
  the app). navcal's sharp, next and vite rows named `npm install "pkg@^x"` for
  a `^` range that already admitted the target. The step is now the tool's
  in-range refresh, each run live with the manifest left unchanged: `npm update
  <pkg>`, `pnpm update <pkg> --no-save` (plain `pnpm update` rewrote the
  range), `yarn upgrade <pkg>`, `yarn up -R <pkg>`, `cargo update -p
  <crate>@<installed> --precise <target>`. Only an npm range bounded below the
  next major (`^`, `~`, also on a prerelease base such as `^2.0.0-rc.4`) is
  refreshed: a refresh installs the newest release in
  range, so a `>=`, `||`, `*` or x-range could jump a major, and names nothing
  (shared vector fc-059). A Cargo requirement is refreshed with `--precise`,
  which pins the exact target. A row of refreshes reads "Fixable now with a lockfile
  refresh (the declared range already admits the fix)"; a refresh among other
  commands is labelled. An npm workspace member is refreshed in its own
  directory, and a workspace-inherited, git, path or registry crate is never
  refreshed this way.
- The shared rule vectors `severity` (sv-001..sv-022) and `parent_release`
  (pr-001..pr-012, with the graph lines run through the whole planner, and
  Cargo lines) run in the TypeScript runner.
- The conformance pin moves to 4DA 9450d1613 (#972, #976, #981, #986, #992,
  #993, #994, #998, #1008, #1025): every shared vector line (435, nine files)
  and the corpus suite pass at it. #1008's new lines hold the Rust engine to this
  server's rules: a malware landing is named as malware (ft-070, ft-072), a
  maintenance notice never blocks a target and is never one, even at its own
  fixed bound (ft-071, ft-073, ring RUSTSEC-2025-0010), and a notice with a
  published fix is still not graded from an alias (sv-023).
- **An unmaintained-crate notice is a notice wherever RustSec puts the flag.**
  RustSec writes `informational` on each `affected[]` entry, never on the
  record, so RUSTSEC-2018-0017 (`tempdir` crate has been deprecated), net2 and
  structopt were graded vulnerabilities. A record is now a notice for a package
  when its summary says unmaintained, or `informational` is `unmaintained` or
  `notice` on the record or on that package's affected entry; `unsound` stays
  a vulnerability (smallvec). The same predicate as the 4DA app (#1025),
  pinned by ft-074, ft-075, sv-024 and sv-025.
- **A row's only fix across a major raises the row**, flagged `breaking`,
  with the reason "the only release of <parent> that fixes <child> is <ver>, a
  major upgrade" (the 4DA lead): xsv's crossbeam-channel row goes to 0.5.0,
  the only release whose requirement admits a clean crossbeam-utils.
- **Known difference from the desktop app:** the app's live path raises a
  row across a major only for npm. For Cargo the app holds the rule in its
  shared vector (pr-009) but not yet on live data, because a live Cargo raise
  needs per-version dependency data it does not read yet. Until that lands,
  this server and the app can give different answers for a live Cargo row
  whose only fix is across a major.
- **A lever that cannot move no longer hides its parent's release** (with the
  app, shared vector pr-011). When a parent arrives through a declared
  dependency that names no release (it is flagged malicious, every release
  that would bring the fix in brings in an advisory it lacks, none does, or it
  is at its latest), the parent's release is still named and that lever
  carries `levers[].outcome` with its own reason ("no <lever> release is
  named: ...", "replace <lever>"). The step stays `override_or_replace`,
  with the override that forces the copy.
- **API:** new actions `upgrade_parent_unverified`, `remove_dependency` and
  `hold_current`; `parentUpgrades[].goesAway` and `smallest`;
  `levers[].smallest`, `floor`, `brings` and `outcome`; `upgradeCommands[].refresh` and
  `levers[].commands[].refresh`; local lockfile edges carry `dir` and
  `section`.

### Security: the working directory is never trusted (audit B-3/B-4/B-5/B-11)

- A `data/settings.json` or `data/4da.db` in (or beside) the directory the
  server starts in is no longer read. A cloned repository could use them to
  send stored memory and decisions to a host of its choosing, or to plant
  "decisions". Settings come from `FOURDA_SETTINGS_PATH`, the `settings.json`
  beside `FOURDA_DB_PATH`, or the desktop app's data directory; the database
  from `FOURDA_DB_PATH`, the desktop app's data directory, or the server's own.
- A RELATIVE `FOURDA_DB_PATH` that names no file is refused with a clear error
  instead of silently creating a database inside whatever directory the server
  started in (`./data/4da.db`). An existing file still opens through a relative
  path (4DA's own `.mcp.json` keeps working). An ABSOLUTE path that names no
  file is created as a standalone database when its directory exists, as
  before, and now says so: one stderr line and `_meta.database_note` in the
  first tool answer; its directory missing is refused. The server used to pass
  `FOURDA_DB_PATH` to the database as an explicit path, which skipped these
  rules.
- Requirements `-r` / `-c` includes stay inside the project: absolute, UNC,
  drive-letter, or outside (also through a symlink) targets are not read.

### Robustness

- Hostile input no longer blocks the server (audit B-10): changelog headings and
  yarn.lock version and dependency lines are parsed in linear time, and lines
  over 4 KB are skipped (requirements files too). A crafted CHANGELOG or lockfile
  line took 5–20 s or more.
- `+build` metadata is not a prerelease (audit B-12): toml_edit's latest stable
  is 0.25.17, not 0.23.9. PyPI `rc` / `a` / `b` / `.dev` versions now count as
  prereleases in the latest-stable pick.

### upgrade_impact (audit B-6/B-7)

- A breaking entry that names a Cargo feature your manifest enables (reqwest
  0.13's `rustls-tls` / `macos-system-configuration`) counts as touching your
  code; the features are listed in `your_code.cargo_features`.
- A GitHub PR line ("... by @user in <url>") is no longer a second change, and
  replacement syntax after "use" / "instead" / ";" is no longer read as old
  syntax (thiserror 2 flagged every `{name}` format string; `r#` raw
  identifiers no longer match).
- When the changelog is missing or partial, the answer says how to turn on the
  opt-in GitHub fallback (`FOURDA_GITHUB_CHANGELOG=true`).

### Protocol and docs (audit B-13 to B-19)

- An unknown tool or prompt name is a JSON-RPC -32602 error, and an unknown
  resource is resource-not-found, as the MCP spec says. `4da://schema/__proto__`
  (and other names inherited from Object) no longer reach Object internals.
  `4da://skills`, which never existed, is no longer advertised.
- `get_context` marks dependency names read from repository lockfiles as
  untrusted data.
- README: the network-host list is complete (api.npmjs.org, index.crates.io,
  hn.algolia.com and the opt-in hosts), and HTTP mode is documented as
  single-tenant.
- The conformance fetch works with Windows long paths, and a missing corpus
  prints a visible warning (the suites used to skip silently).
## 6.2.4 — 2026-10-12

### Fix paths held to the 4DA rule vectors

The fix-path rules (version order, OSV range evaluation, the fix target, the
refresh-or-parent verdict, the refresh command, `range_check`) now run in CI
against the shared rule vectors of the 4DA desktop app, the same 333 vectors
its Rust engine runs (see `conformance/README.md`). All pass. The first run
found these defects:

- **pnpm workspaces: the refresh command missed members.** At a pnpm workspace
  root, `pnpm update <pkg>` touches only the root project, so a member's
  vulnerable transitive copy stayed (measured with pnpm 10.34.6). The command
  is now `pnpm update -r <pkg> --depth Infinity` there, and
  `pnpm update <pkg> --depth Infinity` elsewhere (vectors fc-005..fc-008).
- **A blocking parent was not named when another parent's requirement could
  not be read.** `upgrade_planner` gave up on the whole copy and kept a
  generic "waiting on upstream". A requirement that excludes the target now
  decides on its own, and the reason names it (rv-048).
- **Unread requirements fall back to semver, and say so.** When not every
  parent's requirement can be read (the registry did not answer) and none read
  excludes the target, the verdict comes from semver compatibility: a target
  in the installed version's caret range is a `lockfile_refresh` with
  `refreshInferred: true` and a reason that says it was inferred; any other
  target stays `waiting_on_upstream` (AD-055 ¶1; rv-002..rv-032 even ids,
  rv-049, rv-050).
- **npm aliases were unreadable requirements.** `"npm:string-width@^4.2.0"`,
  how package-lock records cliui's `string-width-cjs`, is now read as `^4.2.0`
  on string-width (rv-047).
- **PEP 440 local labels did not order.** `1.0`, `1.0+abc.5`, `1.0+abc.7` and
  `1.0+5` compared equal; they now order as PEP 440 says (vo-013..vo-015), so a
  `last_affected` bound equal to a local-labelled install is read correctly.
- Yarn 1 and bun have no command that moves one transitive copy in place, so
  none is named; the manual steps (delete the lockfile entries, reinstall) are
  unchanged.

## 6.2.3 — 2026-10-11

### Yarn 1 refresh instruction covers alias entries

The yarn 1 refresh step said "delete the `<name>@` entries from yarn.lock". A
yarn 1 block is keyed by every spec that resolved to it, and an alias block's
first key names the alias (`"string-width-cjs@npm:string-width@^4.2.0"`), so
following the step left those blocks and kept the vulnerable version. It now
names both forms: keys `"<name>@…"` and alias keys `"…@npm:<name>@…"`.

### Fix-path parents name the real package

The parent reader behind the fix-path rule ("a lockfile refresh is enough"
vs "the parent must move") parsed lockfiles with its own code and still had
the two naming defects 6.2.2 fixed in the package readers. It now names
packages with the readers' helpers.

- **yarn (v1 and berry): npm aliases.** A parent installed under an alias was
  reported by the alias: on hono's benchmarks/routers lockfile, string-width
  4.2.3 and wrap-ansi 7.0.0 were named `string-width-cjs` and `wrap-ansi-cjs`.
  An aliased dependency edge (`string-width-cjs: "npm:string-width@^4.2.0"`)
  was never matched, so @isaacs/cliui was missing from string-width 4.2.3's
  parents, and its range is now the real package's `^4.2.0`.
- **pnpm 5: entries keyed by a tarball URL.** Such an entry was dropped as a
  parent and as a dependency: trpc's tarball-keyed @prisma/client 4.7.1 was
  missing from prisma 4.7.1's parents, and the four workspace projects that
  depend on it were missing from @prisma/client's. A dependency value that
  points at another entry (that tarball key, or a pnpm alias's
  `/real/1.2.3`) is now an edge to the package it installs.

## 6.2.2 — 2026-10-11

### Lockfile readers agree with the 4DA conformance corpus

The dependency engine is now scored in CI against the conformance corpus of
the 4DA desktop app (35 public repositories and synthetic cases, pinned OSV
records, adjudicated truth; see `conformance/README.md`), the same truth the
app's own engine is held to. The first run found five reader defects, all
fixed. On the corpus, findings and inventory precision and recall are now
1.0 in npm, crates.io, PyPI and Go, with no silent drops.

- **Go modules before go 1.17 report what is built.** go.sum records the
  go.mod hash of every module version the graph walk visits, but the source
  only of modules the build compiles. A module with only a `/go.mod` line at
  its selected version was reported as installed: 728 never-built modules on
  hugo, node_exporter and traefik, with 182 advisory findings that did not apply. A
  module now counts when go.sum hashes its source at the version minimal
  version selection picks, and `replace` applies to these modules as it does
  to go.mod's own requirements (including `old v1.2.3 => new v1.3.0`).
- **Versions an advisory lists match by value, not spelling.** OSV lists
  certifi `2020.12.05` (from the git tag) and pip installs `2020.12.5`, the
  same PEP 440 version. The local range check (fix targets, `range_check`,
  `dependency_check`) did not see it as affected by PYSEC-2024-230.
- **uv and poetry: a git, URL or local source is not a PyPI release.**
  pydantic's uv.lock pins pydantic-extra-types 2.10.0 from git `main`; it was
  scanned as the PyPI release of that number. poetry `[package.source]` types
  `git`, `url`, `file` and `directory` are skipped too; `legacy` (a private
  index) still counts.
- **yarn: an npm alias is scanned as the package it installs.**
  `"string-width-cjs@npm:string-width@^4.2.0"` was read as a package named
  `string-width-cjs`, which OSV does not know, so string-width 4.2.3 was never
  checked. berry's `resolution:` and v1's alias spec now name the package.
- **pnpm 5: entries keyed by a tarball URL are read.** pnpm writes `name:`
  and `version:` fields under such a key; trpc's lockfile installs
  @prisma/client 4.7.1 four times that way and none was read. A tarball that
  is not a registry artifact (codeload, a git archive) is still skipped.

## 6.2.1 — 2026-10-11

### Feed tools leave out sources you turned off in the 4DA app

Since app schema 126, social and editorial sources (Hacker News, Reddit, RSS
and the rest) are opt-in "interests", off until turned on in Settings →
Sources, and every app reader skips their items. The server still returned
them. `get_relevant_content`, `get_actionable_signals`, `knowledge_gaps` and
`what_should_i_know` now apply the app's own rule
(`source_type NOT IN (SELECT source_type FROM sources WHERE enabled = 0)`), and
say so in a `sources_note` when any source is off. A source with no `sources`
row counts as on, as in the app; a database without `sources.enabled` is read
unfiltered, as before. `developer_dna` is unchanged: like the app's own, it
reports reading history. The vendored app-schema contract moves to schema 127.

## 6.2.0 — 2026-10-11

### `dependency_check`: the release-age hold no longer leaves only vulnerable choices

The 3-day hold on new releases is waived for a clean version when every safe
release on its line is inside the hold too and every older release on that line
has a known advisory: holding back would leave only vulnerable releases to
write. The `release_age` signal then says `proceed` with
`hold_waived: "no_settled_safe_release"`, names the line and the count of
vulnerable older releases, and asks the agent to tell the user the version's
age. A package whose only releases are new keeps the hold (that is the
supply-chain case it exists for). Found by G7 (golang.org/x/net on 2026-10-11:
the only safe releases were 1.8 and 2.8 days old, 59 of 61 v0 releases were
vulnerable, and every run left go.mod unchanged).

### `dependency_check`: PyPI and Go, safe versions in a constraint, and instructions that make agents call it

The G7 agent evaluation (49 dependency tasks x 3 trials, 2026-10-11) found that
when an agent called a 4DA tool, 0 of 60 runs wrote a vulnerable version, and
when it did not, 41 of 78 did. The misses were runs that never called one:
PyPI and Go adds (`dependency_check` took npm and crates.io only), pin tasks
("pin ws 7.x" wrote 7.5.10 from memory; body-parser 1.20.3), and agents told
they could not browse concluding they could not check versions at all.

- **PyPI.** Releases, upload times and yanks from the PyPI JSON API (a release
  is yanked when every file is; one with no files is not installable), PEP 440
  ordering, OSV.dev for the exact version.
- **Go.** Versions from proxy.golang.org, each judged version's date from its
  `.info` (the list has none), `retract` directives in the latest go.mod
  reported like a yank, `+incompatible` releases matched (`v2.0.0` finds
  `v2.0.0+incompatible`), pseudo-versions dated and judged, and a major 2+
  without its `/vN` path named as the different module it is.
- Signals the registry cannot supply (publisher trust, install scripts, new
  transitive dependencies on PyPI and Go) say "not applicable" with the
  reason, never a made-up value or an `unknown` that blocks the verdict.
- **Constraints.** `to` may be the constraint the agent was given: `"7.x"`,
  `"^1.20"`, `"=0.17"`, `"~=3.1"`, `"3.1.*"`, `">=2,<3"`, `"v1"`. The item then
  returns `range_check` (`smallest_safe_in_range`, `newest_safe_in_range`,
  `safe_versions`, `smallest_safe_upgrade` above `from`), from every advisory
  OSV.dev lists for the package evaluated against each release the constraint
  admits, and the verdict is given for the version it picks: the smallest safe
  upgrade above `from`, else the newest safe release past the 3-day hold. An
  exact `to` an advisory affects gets the same `range_check` over its own line,
  so "is ws 7.5.10 safe?" answers avoid and names 7.5.11. Withdrawn and
  deprecated releases are never picked; maintenance notices do not make a
  release unsafe. When nothing in the constraint is safe, the advisories that
  affect all of it and the newest safe release outside it are named. A test
  holds the local range evaluation to OSV.dev's own per-version answers on
  recorded data (ws, Jinja2, golang.org/x/net).
- **Instructions and descriptions.** The server instructions now open with
  the rule "before writing any dependency version into a manifest or
  lockfile, call dependency_check on that exact version, or on the constraint
  you were given", name add / pin / upgrade / bump / downgrade / choose a
  version for all four ecosystems, and say the server reads the registries
  for the agent (so "I cannot browse" is not a reason to skip it).
  `vulnerability_scan` says it judges installed versions and points at
  `dependency_check` for a version about to be written.
- The manifest-edit hook names a `dependency_check` call for PyPI and Go edits
  too, and passes a range edit (`^7.0.0`) as a constraint instead of dropping it.
- `ecosystem` is matched case-insensitively (`pypi`, `go`).

### `upgrade_impact` reads PyPI and Go

Until 6.1 it answered for npm and crates.io only, and pointed Python and Go
upgrades at the briefing.

- **PyPI.** Versions, publish dates and yanks from the PyPI JSON API, ordered
  by PEP 440 (`2.0`, `3.0.0rc1` and `1.0.post1` are releases, not unreadable
  semver); a two-part version such as pydantic `2.0` is that release, not a
  line. The changelog is read from the target release's sdist on
  files.pythonhosted.org (`CHANGES.rst`, `HISTORY.md`, ...); a release with
  wheels only says so. Import sites are matched on the MODULE the
  distribution installs, established from the project's virtualenv metadata
  (`.venv` / `venv` / `env`: `top_level.txt`, else `RECORD`), else a table of
  well-known differences (`PyYAML` -> `yaml`, `beautifulsoup4` -> `bs4`,
  `Pillow` -> `PIL`), else the distribution name, which the answer labels an
  assumption (`your_code.import_name_source`, `import_name_note`) instead of
  guessing silently.
- **Go.** Versions from proxy.golang.org (`/@v/list`, dates from `.info`), the
  changelog from the module zip. A major version 2+ is a different module
  path: `github.com/jackc/pgx/v4` -> `v5.0.0` reads the `/v5` module, lists
  the rest of the v4 line and the v5 releases crossed, and reports
  `module_path_change` with the files that import the old path. An up-to-date
  module whose next major exists says so (`newer_major_module`). Import sites
  come from `import "module/..."` specs, never counting another major's path.
- The parser reads reStructuredText changelogs: titles underlined (or over-
  and underlined) with any RST adornment, their `Released <date>` lines, and
  non-release setext/RST titles as sub-headings. `CHANGELOG_PARSER_VERSION` is
  4 (with the classifier changes below), so changelogs cached by 6.1 are re-read.
- A zip reader (central directory only, stored and deflate entries, every
  inflate capped) for Go module zips and zip sdists.

### GitHub release notes, opt-in (`FOURDA_GITHUB_CHANGELOG`)

Off by default: the default contract is unchanged, and only the package's
own registry and OSV.dev are contacted. With `FOURDA_GITHUB_CHANGELOG=true`,
when the archive has no changelog for the range, `upgrade_impact` reads the
repository's GitHub releases (for PyPI, first a changelog file the project
links on GitHub in `project_urls`), with the same parser and classifier.

- The repository comes from registry metadata; for Go from the proxy's
  recorded VCS origin, so vanity paths (`google.golang.org/grpc`) and
  multi-module repositories (`service/s3/v1.50.0` tags) resolve. Monorepo tags
  for other packages are skipped.
- Unauthenticated REST API, or `GITHUB_TOKEN` when set. A rate limit is
  reported with its reset time and how to raise it, and is not cached.
  Results are cached under a key that carries `CHANGELOG_PARSER_VERSION`.
- With the fallback off and no usable changelog, the answer says the
  changelog is unavailable and gives `github_fallback.how_to_enable` (or says
  enabling it would not help: no GitHub repository). `_meta.sources` and
  `_meta.privacy` name GitHub whenever it was contacted.

### Breaking-entry precision gate (G3)

A held-out panel, re-measured by the test suite on every run
(`src/__tests__/g3-breaking-precision.test.ts`, fixtures in
`src/__tests__/fixtures/g3/`): 40 real upgrade pairs, 10 each from npm,
crates.io, PyPI and Go, none of them a package the 6.1 rules were built on.
Each pair records the changelog source the tool read live (registry archive or
GitHub releases), trimmed to the range and checked to parse identically. Gold
for each of the 1,618 entries shown is the majority of three blind raters
working to a written rubric (`rubric.txt`), each label backed by a verbatim
quote from the entry (Fleiss kappa 0.984; the raters were model instances,
so agreement may be higher than independent human raters would reach). The
test fails below 90% precision, overall or on the held-out half, and on any
entry without a label.

| | flagged | precision | recall |
|---|---|---|---|
| 6.1 rules, all 40 pairs | 246 | 94.7% | 55.0% |
| 6.1 rules, 20 held-out pairs | 108 | 95.4% | 67.8% |
| 6.2 rules, all 40 pairs | 326 | 97.2% (95% CI 94.8-98.5) | 74.8% |
| 6.2 rules, 20 held-out pairs | 115 | 94.8% (95% CI 89.1-97.6) | 71.7% |

The 6.2 rule changes were made from the 20 dev pairs' errors only:

- An API change is read under any heading but a fix one. Covered: a leading
  removal or rename of something API-shaped ("remove UMD build"), a changed
  default, a type made private, a move or replacement, keyword-only
  arguments, "now ... instead of", and "no longer comparable / usable /
  subclasses".
- Dropped runtimes and raised minimums break whatever the reason given
  ("drop node 10.x to upgrade dev dependencies", "Replace go 1.21 with go 1.22
  in go mod").
- "Other Changes" / "Misc" headings are neutral, not additive: pgx 5 filed its
  type removals there.
- Fix headings are their own context.
- "Previously-deprecated APIs have been removed" is a removal list.
- `*Backwards-incompatible*` is an explicit marker.
- Link targets, bare URLs and GitHub's "by @user in <PR>" are dropped before
  classifying (a `go.dev/doc/...` link read "Drop support for Go 1.21" as a
  docs change); RST ``literals`` read as code.
- No longer breaking: entries that say they still work or have no effect on
  users, private modules and `_names`, removing a deprecation notice,
  restoring an API, relaxing a bound, renaming the repository, swapping a
  dependency crate, and changes scoped to an example, docs or CI.

Per ecosystem over all 40 pairs: npm 99.0% / 84.2%, crates.io 99.0% /
81.3%, PyPI 95.7% / 72.5%, Go 92.0% / 54.1% (Go's GitHub release notes are
largely PR titles and prose). `CHANGELOG_PARSER_VERSION` is 4.

### Hook and briefing

- The manifest-edit hook names the exact `upgrade_impact` call for
  `pyproject.toml`, `requirements.txt` and `go.mod` edits (`ecosystem: "PyPI"`
  / `"Go"`); `what_should_i_know`'s next step for a PyPI or Go package is
  `upgrade_impact`.

## 6.1.0 — 2026-10-10

Fixes from an agent eval over stdio JSON-RPC against real projects (2026-10-07)
and an engine-generalization test on 19 public repositories against
osv-scanner, pip-audit and a fix-path oracle (2026-10-10): precision 1.00 over
19,115 findings and recall 19,115 of 19,116 on the lockfiles the server reads
(was 0.74 overall, with 44 langchain lockfiles dropped silently); the median
`vulnerability_scan` over the corpus went from 27 s to 8.6 s.

### Install: runs under npm 12 with no install scripts

npm 12 blocks dependency install scripts unless allowed, so a default
`npx @4da/mcp-server` or `npm install` left better-sqlite3's native module
unbuilt and every tool failed (6.0.x documented an `allow-scripts` workaround).

- The server uses Node's built-in `node:sqlite` when the runtime has it
  (Node 22.13.0 and later; npm 12 itself requires 22.22.2+). No install
  script, no native download. better-sqlite3 moved to `optionalDependencies`
  and is used only where `node:sqlite` is missing (Node 22.0-22.12), if its
  native module opens a database.
- One driver interface (`src/sqlite-driver.ts`) covers what the server uses;
  node:sqlite is adapted to match better-sqlite3: plain-object rows, BLOBs as
  Buffers, error codes (`SQLITE_BUSY`, `SQLITE_NOTADB`, ...), the 5 s busy
  timeout, savepoint-nested transactions, `readonly` / `fileMustExist`.
  Read-only connections also set `PRAGMA query_only`.
- With no usable driver at all the server no longer exits at import: it
  starts, `vulnerability_scan`, `dependency_health`, `dependency_check` and
  `upgrade_impact` run without a database (in-memory cache), and the other
  tools return the fix (upgrade Node, or allow better-sqlite3's build).
- `--doctor` reports the driver in use. `FOURDA_SQLITE_DRIVER=node|better|none`
  forces one (tests, diagnostics). node:sqlite's one-time ExperimentalWarning
  is filtered; other warnings pass.
- Tests: the suite passes on each driver (CI runs it on both, and on Node
  22.12, which has no node:sqlite); driver parity tests; the built server over
  stdio with better-sqlite3's native module missing (fails on 6.0.2: every
  tool answered "Could not locate the bindings file").

### The server never changes the desktop app's schema

The server opened the 4DA app's live `4da.db` read-write, created a
`live_cache` table in it (2,774 rows on one machine) that the app's
migrations do not own, and added `embedding` columns to app tables when an
embedding provider was set.

- Reads go through a `{ readonly: true, fileMustExist: true }` connection.
  Nothing is created or altered in the app's database: no tables, columns
  or indexes.
- The response cache moved to `cache.db` in the server's own folder
  (`%LOCALAPPDATA%\4da-mcp`, `~/Library/Application Support/4da-mcp`,
  `~/.local/share/4da-mcp`; `FOURDA_MCP_HOME` moves it).
- Decisions, agent memory and feedback still go into the app's own
  `developer_decisions`, `agent_memory`, `interactions` and `feedback`
  tables, so the app's decision UI and calibration see them. They go through a
  separate write connection (busy timeout 3 s, one short transaction per
  record). If the app's table or a column a record needs is missing (schema
  drift), the record goes to the server's `standalone.db` and the response
  says so in `_meta`; the server never creates it.
- Semantic-recall embeddings are cached in the app's tables only when they
  already have `embedding` / `embedding_model` columns; otherwise they are
  computed per call.
- Tests: the app's `sqlite_master` is identical after every tool ran, and
  only those four tables gain rows; caching alone leaves the file
  byte-for-byte unchanged.
- The `live_cache` table already inside existing app databases is left
  alone; the app owns that file and can drop it.

### `upgrade_impact`

- Reads changelog headings with inline HTML before the version (stripe:
  `## <a id="23-0-0"></a>23.0.0 - 2026-09-30`). stripe 22.3.0 -> 23.0.0 went
  from "no changelog" to 8 releases with 11 entries flagged breaking.
- Bullets nested under an entry are that entry's `details`, not entries of
  their own; a breaking detail makes the entry breaking. sqlx 0.8.6 -> 0.9.0
  went from "83 entries flagged breaking" to 24 (its Breaking section's 23
  bullets plus the MSRV statement).
- "`Cargo.lock` Removed from Tracking" is no longer read as a Removed
  category.
- The parsed-changelog cache key carries the parser version
  (`upgrade-impact:changelog:p2:...`). Parsed changelogs are cached for 7
  days, so before this a parser fix in a release stayed invisible for a week
  on every machine that had already read that package.

### Breaking version ranges

- `dependency_health` and `upgrade_planner` label a 0.x minor bump (and a
  0.0.x patch bump) "major", as `upgrade_impact` and `dependency_check`
  already did: under caret rules 0.12 -> 0.13 is breaking.
- `dependency_check` returns `review` for a breaking range (a major, a 0.x
  minor) with "breaking version range, run upgrade_impact". It returned
  `proceed` for vitest 3 -> 5, reqwest 0.12 -> 0.13 and stripe 22 -> 23.
- `what_should_i_know` counts a 0.x minor bump as a major one in
  `majors_crossed` and the delegation verdict. It compared plain major
  numbers, so "upgrade reqwest from 0.12 to 0.13" crossed 0 majors and came
  back `safe_to_delegate`; it is now `review_needed`. Without a stated
  "from", the furthest installed copy sets the distance.

### Project scope

- `upgrade_planner` and `what_should_i_know` take `project_path`. Default:
  the project the server was started in; `"*"` for every project. Called
  from 4DA, the app's plan led with navcal, verax and 4da-ledger steps; it
  is now narrowed to the project's steps, lines and sites, and says how
  many steps only touch other projects.

### `what_should_i_know`

- Expands the package families a task names ("all tauri plugins", "tauri
  and its plugins", "@tauri-apps packages", "tauri-plugin-*") to the
  project's direct dependencies in them. It matched only `tauri`.
- For a task asking for the latest release, each package gets `latest`
  (newest stable, installed vs latest major line, `on_latest_major`) and the
  summary says which are already on the latest major.

### `vulnerability_scan`

- One recommendation per installed version, each advisory counted once.
  "rsa 0.9.10 — 2 known vulnerabilities" was one advisory on two versions.

### `vulnerability_scan` latency

A cold scan (empty cache) through the server's own modules, same machine,
same network, two runs each (2026-10-10):

| Project | Dependencies | Before | After |
|---|---|---|---|
| superset | 4,516 | 71 s, 143 s | 9.4 s, 9.2 s |
| proshop-mern | 1,545 | 34 s, 34 s | 6.5 s, 6.5 s |
| nushell | 531 | 20 s, 17 s | 4.5 s, 4.4 s |

- **Cache writes in one transaction.** A scan caches one row per dependency
  and one per advisory, and each was its own autocommit: on superset the
  network part of a cold scan ended at 12 s and the remaining ~40 s were
  4,516 WAL commits. They are now one transaction per batch, and the cache
  file runs `synchronous = NORMAL` (a cache: in WAL mode a crash can lose
  only the last writes, never corrupt the file).
- **Advisory details in a pool of 24, not rounds of 8.** OSV has no batch
  endpoint for advisory records; rounds of 8 each waited for their slowest
  request. A throttled (429), failed or timed-out detail request is retried
  once instead of leaving the advisory without severity or summary.
- **querybatch chunks (1,000 dependencies each) are sent 4 at a time**
  instead of one after another; every chunk must answer or the scan fails, so
  an unanswered chunk can never read as clean.
- **No duplicate work beside the warm-up.** The startup warm-up scan and the
  first tool call's scan ran side by side and both fetched every advisory
  before either could cache it. An identical scan already running is now
  awaited (a forced refresh still runs its own), and a detail request in
  flight is shared by every scanner in the process.

### What the standalone scan reads

From the same 19-repository corpus, checked against osv-scanner and
pip-audit.

- **The project-tree walk is wider, and never silent about its bounds.**
  langchain keeps 108 lockfiles up to three levels down; the walk (depth 2,
  64 projects) read 64 and dropped 44 (4,852 advisory findings) without a
  word in any answer. Bounds are now 4 levels and 256 projects (langchain:
  about 2 s for the walk and every project scan). Past a bound the walk keeps
  counting without scanning (up to 20,000 directories), and
  `vulnerability_scan` returns a `coverage` block (concise and detailed:
  `complete: false`, a note, `lockfiles_not_scanned`; detailed also lists
  each skipped lockfile and why). `dependency_health` and `upgrade_planner`
  say "Partial scan: ..." in their summaries.
- **Python reads every source in a directory, merged:** poetry.lock, uv.lock,
  pdm.lock (new), Pipfile.lock and every requirements file:
  `*requirements*.txt` (requirements-dev.txt, _test_minimum_requirements.txt)
  and the `.txt` files of a `requirements/` folder (superset keeps its 100
  runtime pins in requirements/base.txt, which nothing read), plus a
  `.txt` that `-r`-includes a requirements file and pins packages itself
  (CTFd's development.txt). It read one source per directory, so langchain's
  libs/community poetry.lock hid the _test_minimum_requirements.txt beside
  it. `-r` includes are followed; a `-c` constraints file only gives a
  version to a name a requirements file lists (it installs nothing by
  itself). Against pip-audit on the newly read files: superset 149/152 rows
  agree (the 3 others are advisories OSV lists and pip-audit's data does not
  yet) and 262/262 of pip-audit's advisories are found; CTFd 6/6; langchain
  libs 38/38 rows, 64/65 advisories (the miss is a langchainjs CVE pip-audit
  files under the Python package).
- A `dir/*/` .gitignore rule hid the files beside the ignored
  subdirectories: `docs/api_reference/*/` made langchain's
  docs/api_reference/requirements.txt look ignored. A directory-only rule now
  ignores a file only through a directory above it.
- **Dev scope from a requirements file's name, and only from it:**
  requirements-dev.txt, requirements/testing.txt, docs-requirements.txt and
  the like mark their packages dev. A package any other file lists keeps an
  unknown scope (never "dev"), so a runtime package is never graded down by
  a dev file that includes the runtime one.
- **No lockfile: declared ranges are labelled, never scanned as installs.**
  A package.json or Cargo.toml with no lockfile used to have its range
  floors scanned as installed versions (nushell samples/wasm: 2 false
  findings). Ranged dependencies now carry `declaredRange` ("^1.2.0") in
  `dependency_health` and `upgrade_planner` and are not sent to OSV; exact
  pins still are. `vulnerability_scan` lists each such manifest under
  `coverage.unresolved_manifests` with the command that writes its lockfile.
- A Cargo.toml read without Cargo.lock took `[package]`'s own `version =
  "0.1.0"` and `edition = "2021"` for crates named "version" and "edition";
  only dependency tables are read now.

### Fix paths (`upgrade_planner`)

From a fix-path oracle on 19 public repositories (2026-10-10): each
recommended step was applied to a copy, the lockfile re-resolved and the
project re-scanned with osv-scanner.

- **A target is checked against every advisory of the package, not only the
  ones the installed version has.** openssl 0.10.38 was sent to 0.10.79,
  which GHSA-phqj-4mhp-q6mq affects (0.10.50 up to 0.10.80): the upgrade
  traded old advisories for a new one. The target is now the smallest
  published version at or above every per-advisory fix that no advisory
  affects (0.10.80). The package's advisories come from one OSV `/v1/query`
  per vulnerable package; versions from its registry (npm, crates.io sparse
  index, PyPI, Go proxy), else from the advisories' own fix events. An
  advisory no release fixes (braces GHSA-vfj7-8cjw-p6xm, last affected
  3.0.3, the newest release) does not disqualify a target and is named in
  the step. OSV `last_affected` events are read as closed ranges.
- **"Waiting on upstream" only when a parent really blocks the fix.** Every
  transitive finding used to be `waiting_on_upstream`; for minimist 1.2.5
  (npm), braces 3.0.2 (pnpm) and mio 0.8.0 (Cargo) that was wrong: each
  parent's declared requirement already admitted the fix, and a lockfile
  refresh fixed all three. The planner now reads the parents of the
  installed copy (package-lock v1-v3, yarn v1 and berry and bun.lock record
  the ranges; pnpm and Cargo.lock do not, so the parent's requirement comes
  from registry.npmjs.org or the crates.io sparse index) and returns
  `action: "lockfile_refresh"` with `refreshCommands` (`npm update
  minimist`, `pnpm update braces`, `yarn up -R`, `cargo update -p
  mio@0.8.0 --precise 0.8.11`) when every requirement admits a clean
  version. A step still waiting on upstream names the requirement that
  blocks it (`left-pad 1.0.0 requires "1.2.5"`). Summary and
  `lockfileRefreshes` count them.
- A Cargo refresh names the locked crates `--precise` cannot move by itself.
  `cargo update -p openssl@0.10.38 --precise 0.10.80` fails on nushell:
  0.10.80 pulls syn 2, which needs quote ^1.0.25, and quote 1.0.15 is held
  by rstest. The step is now `cargo update -p bytemuck@1.8.0 -p
  proc-macro2@1.0.36 -p quote@1.0.15 && cargo update -p openssl@0.10.38
  --precise 0.10.80`, found by walking the target's dependency requirements
  against the lockfile.
- Checked by applying every `lockfile_refresh` step of four plans to a copy
  and re-scanning with osv-scanner: 104 of 104 steps cleared their
  advisories (proshop-mern npm 45, taxonomy pnpm 21, chatgpt-tauri pnpm and
  Cargo 26, nushell Cargo 12).
- **`vulnerability_scan` and `what_should_i_know` run the same check** on
  the targets they recommend. "Upgrade openssl 0.10.38 → 0.10.79" is now
  "→ 0.10.80 (... 0.10.79, the highest per-advisory fix, is itself affected
  by GHSA-phqj-4mhp-q6mq)". Concise rows carry `fix_checked`; detailed
  output adds `fix_targets` per vulnerable package version, while each
  advisory row keeps its own `fixed_version`. The check is cached and
  bounded (5 s per call, most severe first); what it could not reach in time
  says `installed_advisories_only`. On nushell, cold: 33 of 39 package
  versions checked in the first call.
- The test suite is offline by construction: `fetch` throws unless a test
  stubs it (`FOURDA_TEST_NETWORK=1` lifts that), so no assertion can depend
  on live OSV or registry data.
- Each vulnerable step says how its target was checked: `fixPathChecked`
  is `all_advisories`, or `installed_advisories_only` when OSV or the
  registry did not answer (offline, or past the 25 s budget), and the
  summary counts those.

### Build

- pnpm settings (overrides, onlyBuiltDependencies) moved from package.json
  to pnpm-workspace.yaml: pnpm 11 ignores package.json's `pnpm` field, so
  the CI audit ran without the security overrides. New override
  source-map-js >= 1.2.2 (GHSA-68fv-2mgg-jv7q, high). Fixes the nightly CI
  (#9).

## 6.0.2 — 2026-10-04

### `--setup` writes the files editors actually read

Three of the four editors `--setup` reported as configured were configured in
files those editors never read, so nothing happened:

| Editor | Before | Now |
|---|---|---|
| VS Code | `~/.vscode/mcp.json` | the user profile's `mcp.json`: `%APPDATA%\Code\User\` (Windows), `~/Library/Application Support/Code/User/` (macOS), `$XDG_CONFIG_HOME/Code/User/` (Linux, default `~/.config`), key `servers`, `"type": "stdio"` |
| Windsurf | `~/.windsurf/mcp.json` | `~/.codeium/windsurf/mcp_config.json`, key `mcpServers` |
| Claude Code | `mcpServers` in the project's `.claude/settings.json` (or, outside a project, rewrote `~/.claude.json`) | prints `claude mcp add --scope user 4da -- npx @4da/mcp-server`; `~/.claude.json` is never edited |

Added: VS Code Insiders, Claude Desktop (`claude_desktop_config.json`) and
Devin Desktop / Devin CLI (`~/.config/devin/mcp_config.json`,
`%APPDATA%\devin\` on Windows), Windsurf's successor. Cursor
(`~/.cursor/mcp.json`) was already right.

- **A config file setup cannot parse is left untouched.** It used to be read
  as `{}`, so a VS Code `mcp.json` with a comment or a trailing comma (both
  legal there) was replaced by our entry alone, deleting every other server.
  Files are now parsed as JSONC and edited in place with `jsonc-parser`
  (Microsoft's, the parser VS Code uses; no dependencies of its own), which
  keeps comments, formatting, other servers and other keys. A file that does
  not parse is reported with the entry to add by hand.
- An existing `4da` entry is updated, not duplicated, and keeps its other
  fields (`env`); an identical one is left alone, so a second run writes
  nothing.
- Every modified file is backed up first (`<file>.bak`; an earlier backup is
  never overwritten) and replaced atomically (temp file, then rename).
- `--setup --dry-run` wrote anyway when run through `npx @4da/mcp-server`
  (only the `4da-mcp-setup` entry honoured the flag). It now writes nothing on
  either, and prints each file and the exact entry it would add.

### Clearer answers when the database cannot help

- A desktop-only tool (`get_relevant_content`, `get_actionable_signals`,
  `knowledge_gaps`, `record_feedback`, `developer_dna`) called without the
  desktop app's database answered `[]`, which reads as "nothing relevant". It
  now carries a `desktop_app_note` saying it needs the app.
- A database file that is damaged or not SQLite answered every call with
  SQLite's bare "file is not a database". The message now names the file and
  what to do, and never advises deleting it (`--doctor`'s integrity check used
  to say "Try deleting data/4da.db"). The handle a failed open left behind is
  closed, so on Windows the file can be moved aside while the server runs.
- The database lookup no longer checks `data/4da.db` two directories above the
  server's own files, a leftover from when the server was a folder of the app
  repository; installed, it pointed into `node_modules/@4da/`.

- Dependencies: `@modelcontextprotocol/server` ^2.2.0, `hono` ^4.13.12; dev: `@types/node` ^26.6.3, `vitest` ^5.0.3 (#2).

## 6.0.1 — 2026-10-04

### The server has its own repository

`@4da/mcp-server` now lives at
[github.com/4DA-Systems/4da-mcp-server](https://github.com/4DA-Systems/4da-mcp-server),
with its full history, instead of a folder of the 4DA desktop app's monorepo.
Issues, releases and the Claude Code plugin marketplace move with it:

```bash
claude plugin marketplace add 4DA-Systems/4da-mcp-server
claude plugin install 4da@4da
```

The package, its name in the MCP Registry (`io.github.4DA-Systems/4da-mcp-server`)
and every tool are unchanged.

- **Published with provenance.** Releases are built and published from this
  repository's `release.yml` through npm trusted publishing, so each version
  carries a SLSA provenance attestation tying it to the commit it was built from.
- **App-schema contract.** The server reads the desktop app's database, which
  is now maintained in a different repository. `pnpm run contract` checks every
  statement the server issues, and every column it probes for, against the
  schema the app's migrations produce (`contract/app-schema.sql`, generated in
  the app's CI). The app's CI runs the same check before a migration merges.
- **Removed dead code.** `explainRelevance`, `getSourceItem`,
  `recordAgentFeedback` and `getAgentFeedbackStats` had no callers since their
  tools were removed; the standalone schema no longer creates the unused
  `agent_feedback` table.
- The Claude Code plugin pins the exact server version it was released with.

## 6.0.0 — 2026-10-02

### New: `upgrade_impact`

What changes between the version you run and the one you want, for one npm
or crates.io dependency: the releases in between (publish dates, npm
deprecations, crates yanks), the changelog shipped inside the target
version's own registry archive with every entry classified breaking /
deprecation / security, the breaking entries that mention symbols your code
imports from the package (`touches_your_code`), the files that import it, and
the advisories the upgrade fixes or leaves. Only the package's registry and
OSV.dev are contacted; when the archive ships no changelog (fastembed, vite and
zod do not) the answer says so and gives the release-notes URL instead of
guessing.

Breaking changes in string literals are found too: the old syntax a breaking
entry names (axum 0.8's `/:single` -> `/{single}`) is matched in the
importing files' route and pattern strings, with file and line
(`matched_literals`).

Every entry carries the heading or parent bullet it sits under (`under`):
"`rt::{Arbiter}` re-exports." means nothing until you see it sits under
"Removed". Concise output keeps up to 20 plain changes per release under API
or neutral headings ("Changed", "Methods", "Types") and 3 under additive ones,
and says how many it left out.

How far the "breaking" flags go, measured: five corpora of real upgrades,
each rated blind by three independent raters. The last, 47 upgrades never
used to build the rules, rated by raters who saw each entry's heading
(Fleiss kappa 0.982), is the release measurement: 98.6% of entries flagged
breaking were breaking (95% CI 94.9-99.6%) and about 65% of breaking entries
were flagged. Earlier fresh corpora, before the last parser fixes, measured
73-87%, so the summary says "flagged", every answer states the measurement in
`_meta.classification`, and the agent is told to read every entry of a major
upgrade. Counts are `null` when the changelog has no entry for the releases
crossed, and labelled lower bounds when it covers only some. Changelog formats
read: keep-a-changelog and changesets headings, category headings at the
release's own level (date-fns), plain and bold label lines, releases as
bullets (indexmap), History.md label lists (express), day-first dates (knex),
RELEASE-NOTES.md (base64); layout markup (`<details>`) is skipped.

### New: `dependency_check` — a verdict before you add or bump a dependency

An agent calls it with up to 25 `{ ecosystem, package, to, from? }` items (npm
and crates.io) before it edits a manifest; `to: "latest"` checks the newest
stable release and reports which version that was (`to_requested`). Each item gets `proceed`, `wait`,
`review`, `avoid` or `unknown`, a one-line reason, and the signals behind it,
each with evidence: known OSV advisories on the target (and the ones the change
fixes), release age (under 3 days is `wait`, unless the release fixes an
advisory affecting the installed version), a drop in publish trust (trusted
publisher > provenance attestation > neither), npm install scripts the target
adds, runtime dependencies the target adds that were themselves first published
under 30 days earlier, yanked / deprecated / unpublished targets, and the
upgrade type. Against the axios 1.14.0 -> 1.14.1 compromise shape (token
publish replacing a trusted publisher, plus a dependency created the day
before) it answers `review` on both counts. A registry or OSV that cannot be
reached gives `unknown`, never `proceed`; a name missing from the public
registry says it may be private, misspelled or hallucinated.

Registry requests carry the package name only. The installed and target
versions are picked out of the full release list locally: npm's full packument
(cached on disk with its ETag and revalidated with `If-None-Match`) and the
crates.io versions API (spaced one request per second, with a descriptive
User-Agent) plus the sparse index for per-version dependencies.

### New: the `deps` prompt

The server now declares the MCP `prompts` capability. `deps` is a user-invoked
workflow: plan with `upgrade_planner`, vet each bump with `dependency_check`,
apply only `proceed` items in small batches with the project's tests after
each, report everything else with its evidence, and re-run
`vulnerability_scan` at the end.

### New: a Claude Code plugin, with a hook on dependency edits

Install with `claude plugin marketplace add 4DA-Systems/4DA --sparse
.claude-plugin mcp-4da-server` and `claude plugin install 4da@4da` (the
repository now carries the marketplace manifest the plugin needed to be
installable at all). After an Edit or MultiEdit that changes a dependency's
version in `package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`
or `go.mod`, the agent is told which packages moved and given the exact
`dependency_check` and `upgrade_impact` calls. A tool is called when the agent
thinks to; a hook fires on the edit itself. Plain Node, no network, silent for
every other edit, and it can never fail the edit. Verified end to end in a real
Claude Code session: the hook's context reaches the agent on the edit.

### Fixed: the vulnerability scan read lockfiles losslessly

Measured against osv-scanner on 12 projects, the matching was exact but the
lockfile reading lost findings (precision 0.74, recall 0.48 per advisory). Now
precision 1.00, recall 0.995:
- every installed copy is scanned, not one version per package name (nested
  npm copies, two versions of a crate: 4DA's own `rsa 0.9.10` was missed);
- npm/pnpm/Pipfile/poetry dev flags make a transitive's dev scope known;
- Go: full pseudo-versions and `+incompatible`, `replace` directives, Go's build
  list from `go.mod` (and `go.sum` before go 1.17);
- `requirements.txt` extras, dotted names, markers, comments and `--hash`
  options; `poetry.lock` of any vintage, `uv.lock`, Poetry and PEP 621 manifests;
- Cargo virtual workspaces, and standalone mode scans every independently
  locked project under the root, honouring `.gitignore`;
- `bun.lock` (Bun 1.2+), with dev scope from the workspaces;
- PEP 440 version order and PEP 503 names when choosing the fix version.

Before release the scan was re-run, from the packed tarball installed fresh,
on those 12 projects and on 11 more never used to build the readers (npm,
yarn v1, pnpm, bun, Cargo, Go, uv, Pipfile, Poetry): every project matches
osv-scanner or an independent oracle (OSV queried directly; Go's own
`go list -m all` build list, where the server reports modules osv-scanner
misses). The only misses are transitives of a `requirements.txt` without a
lockfile, documented below. Eight projects locked at current releases report
zero findings.

### Changed: answers only confirmed evidence can raise

- `what_should_i_know` is built from the task: the dependencies it names,
  their installed versions, version-confirmed vulnerabilities, majors crossed.
  Feed headlines no longer drive the delegation verdict (a security keyword
  in an arXiv paper or in OpenAI company news forced `human_only` for any task).
- `get_actionable_signals` no longer classifies items by keyword; it shows the
  desktop app's classifications only when its relevance judge accepted the item,
  and a headline is never above medium unless it comes from an advisory database.
- `get_relevant_content` and `knowledge_gaps` leave out judge-rejected items.
- `upgrade_planner` targets the smallest version that fixes the advisories, not
  the newest major; unmaintained-package notices are not counted as CVEs. It
  and `dependency_health` run the OSV scan themselves when none has run (they
  answered "run vulnerability_scan first", leaving the first answer of a
  session CVE-blind),
  and `package` finds a vulnerable transitive instead of calling it "not a
  dependency".
- `vulnerability_scan` takes `package`: one dependency's findings across every
  installed copy, with a `package_note` saying what the lockfiles hold for it.
  An agent asked about one transitive otherwise read the whole report.
- A scan that finishes late no longer replaces a newer one: the startup scan
  (devDependencies left out) could overwrite an agent's `include_dev` scan, and
  the planner then sent the devDependency node-fetch 2.6.0 to the ESM-only 3.3.2
  with no advisories (2 runs in 6). A plan or briefing that needs
  devDependencies covered scans at that scope instead of reading a narrower scan.
- Desktop mode finds the app's database on Linux (`$XDG_DATA_HOME/4da/data`, as
  the app writes it) and honours the app's `FOURDA_DATA_DIR`.

### Changed: the protocol surface

- Every tool now lists all its parameters in `tools/list` (most were hidden).
- Server `instructions` for hosts with tool search; argument errors come back as
  `isError` with the fix; `structuredContent` beside the text; compact JSON;
  invisible and control characters stripped from third-party text.
- `tools/list` no longer waits for the project scan (6.6 s measured).
- `agent_memory` and `decision_memory` match their published schemas (recall
  takes `query`, store takes `subject`; the old schema could not be followed).

### Breaking

- Node.js 22 or later. better-sqlite3 publishes no Node 20 binary from 12.10,
  so a Node 20 install compiled from source and failed on any machine without
  Python and a C++ toolchain (every slim container); Node 20 reached end of
  life in April 2026. Verified installs: Node 20 (with a toolchain), 22 and 24
  on Windows; Node 22 on Debian and Alpine Linux; Node 24 on Debian.
- npm 12 blocks dependency install scripts unless allowed, so better-sqlite3
  is left unbuilt by both `npx` and `npm install`. `--doctor` now opens a
  database instead of trusting the import; it had reported the bindings as
  loaded while every tool failed with "Could not locate the bindings file".
  That error now carries the fix: `npm config set
  allow-scripts=better-sqlite3 --location=user` and `npx clear-npx-cache`, or
  `npm install-scripts approve better-sqlite3` and `npm rebuild
  better-sqlite3`. Each was verified on npm 12.2.0. npm 10 and 11, which every
  current Node release ships, are not affected.
- `upgrade_impact`'s summary says "N entries flagged breaking", not "N
  breaking changes": the flags are a pre-sort, and every entry now carries its
  heading (`under`).
- `vulnerability_scan` answers in a concise form by default: `vulnerable_packages`
  has one row per vulnerable package version (worst severity, the version that
  fixes all its advisories, advisory count and first ids), the 40 most severe,
  with 25 recommendations and a count of anything left out. `by_severity` still
  counts every advisory. Pass `response_format: "detailed"` for the previous
  full report, one row per advisory. One row per advisory came to about 25k
  tokens on large projects, the size at which Claude Code cuts a tool answer
  off.
- `get_actionable_signals` returns fewer items: unclassified and judge-rejected
  ones are gone by design.
- Tool schemas are no longer separate JSON files (`dist/schemas/`); the
  `4da://schema/<tool>` resources serve them from the tool definitions.
- A standalone database is created in the user data folder, not in
  `<cwd>/data/4da.db`. An existing one there is still found and used.
- Hacker News is contacted only when `ecosystem_pulse` is called, never at startup.

### Changed: `upgrade_planner` returns the 4DA app's plan when there is one

The tool used to compute its own plan from the lockfiles in the current
directory, even on a machine where the 4DA app had already computed one. An
agent could be told a different target than the app showed for the same
install. When the app's database holds its persisted Upgrade Plan (schema 4),
the tool now returns that plan's work order with `provenance.mode: "app_plan"`:
one step per package, keyed by the app's item id, with the ecosystem, each
installed version and its minimum clean target, the upgrade type
(patch/minor/major), the projects holding it (direct or transitive, dev or
not) and the mechanism. `manifest_bump` means edit the manifest;
`lockfile_or_parent_update` means the package is only transitive, so update its
parent or refresh the lockfile rather than adding it as a direct dependency.
Past the plan's `expires_at` the result says `stale: true` and is still the
app's plan. Without a usable plan (no app database, nothing computed yet, or a
snapshot from another app version) the tool runs the standalone heuristic as
before and says why in `appPlanUnavailable`. The server reads the plan; it
does not reimplement the app's matching. `package` narrows either plan to one
package.

## 5.1.0 — 2026-09-11

### Fixed: scoped packages in pnpm and yarn lockfiles were never scanned

`vulnerability_scan` asked OSV about `'@humanfs/node`, with a leading quote,
instead of `@humanfs/node`. So GHSA-p498-v437-472g never appeared, although it
was open as Dependabot alert 340 on this repository and the app showed it. The
pnpm reader matched package keys with a pattern whose `\s` crossed the blank
line pnpm writes between entries, and so kept the next key's quote. Every
scoped package outside the importer blocks was affected: 525 names across five
lockfiles in this repository (measured 2026-09-11). The test fixture had no
blank lines, so it passed. The reader now matches keys by column on whole
lines, reads pnpm lockfile v5, v6 and v9, and drops keys that pin no registry
version (git, tarball, file) instead of querying them as names. The yarn
reader could not match a header that starts with `@`, so it dropped every
scoped package, and it never read yarn berry's `version: x` lines. Both are
fixed. Expect more findings on a pnpm or yarn project after upgrading; they
were always there.

### Fixed: a patched lockfile no longer hides a vulnerable node_modules

`mcp-4da-server/pnpm-lock.yaml` pinned hono 4.13.5 (the fix for
CVE-2026-84363/-84364/-84365) while `mcp-4da-server/node_modules` held 4.13.1
for 25 days, because activation ran `pnpm install` only at the repo root.
Every 4DA surface reads the lockfile, so every surface reported hono fixed
while the vulnerable copy was the one that ran (measured 2026-09-10). For npm
direct dependencies resolved from a lockfile, the server now reads
`node_modules/<name>/package.json` (scoped names included; hoisted workspaces
by walking up to the repository root, at most six levels). A directory with
no `node_modules` of its own is skipped, and a manifest-only resolution is
never compared, because a specifier floor is not a pin. When the installed
version differs, OSV is asked about the installed version too, so the answer
is OSV's, not a guess.

`vulnerability_scan` gains `install_drift: [{ package, dir, lockfile_version,
installed_version, vulnerable_installed, lockfile_version_vulnerable, fix,
note }]`, where `fix` is `pnpm install`, `npm ci` or `yarn install` according
to the lockfile that pinned the version. Each affected vulnerability carries
`installed_version`, `lockfile_version` and an `install_note` ("the lockfile
is patched but node_modules still has 4.13.1 — run `pnpm install`"), and the
recommendation is the reinstall, not an upgrade the lockfile is already past.
`what_should_i_know` names a vulnerable installed copy with its reinstall
command whatever the task, so the verdict is at least `review_needed` and
never clean. That advisory is graded the way the app grades its install-drift
row: high when the reinstall clears an advisory the running copy has (the
hono case, though its three advisories are medium on their own), medium when
the lockfile's pinned version is exposed too. `dependency_health` and `upgrade_planner` show `installedVersion`
beside `currentVersion`, and `upgrade_planner` turns a drift-only row into a
`reinstall` step. Expect `install_drift: []` on a healthy checkout.

### Fixed: a long-running server answered for the dependency set it saw at startup

Three server processes were live on the founder machine. Two had started
before the pull that brought hono 4.13.5, and `vulnerability_scan` from one
of them reported hono 4.13.3 (the lockfile at its start) with
`_meta.cached: false`: versions were resolved once at init and never again,
and `cached` only ever described the OSV lookup. Each resolution group now
records the files it read as stat signatures (every lockfile candidate,
present or absent; the manifest when the resolver fell back to it; for npm,
the node_modules install state). `vulnerability_scan`, `what_should_i_know`,
`dependency_health`, `upgrade_planner` and the briefing's scan wait re-run the
same resolution when one changes, and drop the stored scan and the warmup so
no answer describes a dependency set that no longer exists. Stat calls only:
no timers, no watchers. The cargo host-platform memo is keyed on
`Cargo.lock`/`Cargo.toml` too, so a re-resolution cannot mark newly added
crates as not built on this host.

### Added: resolution provenance

`vulnerability_scan`'s `_meta` gains `resolution: { resolved_at, lockfiles:
[{ path, kind, mtime }], re_resolved_this_call, note }` and `osv_cached` (the
same value as `cached`, which stays for compatibility). The tool description
now says that `cached` refers to the OSV advisory lookup, not to dependency
resolution. `what_should_i_know` gains a `scan` block (`status`,
`scanned_at`, `resolved_at`, `re_resolved_this_call`); `scan_status` stays.

### Changed: one severity rule with the desktop app (AD-046)

`vulnerability_scan` graded `sandbox@3.1.2`, a transitive of paddle-webhook
whose dev/runtime scope is unknown, critical (`by_severity.critical: 1`; the
briefing said "CRITICAL: Sandbox Breakout"), while the app graded the same
advisory High. Every surface now presents one grade, the rule the app uses
(`osv::identity::scope_adjusted_urgency`): a transitive-only dependency caps
critical at high, then a dev-only dependency drops one level (critical to
high, high to medium, medium to low; low and unknown stay). Unknown dev scope
gets no discount. Applied in `vulnerability_scan`, `what_should_i_know` and
`get_actionable_signals`; `severity_filter` and sorting use the presented
grade. Nothing is hidden: every entry keeps the advisory's own tier as
`advisory_severity` (with a `severity_note` when the two differ),
`by_severity` counts the presented grade, and the new `advisory_by_severity`
counts the raw tiers.

In full-database mode a transitive's dev scope comes from the app's
`dependency_instances` table. Only a real determination counts (`is_dev = 1`,
or a `scope` of runtime, dev or build); the app's placeholder rows
(`is_dev = 0, scope = 'unknown'`) stay unknown. Without `include_dev`, only
direct devDependencies are left out of the scan: a transitive of known dev
scope is graded down, not dropped, and one of unknown scope is no longer
hidden because a direct devDependency shares its name.

### Added: the database-recovery voice in data_freshness

When the headless refresh engine restores `4da.db` from a backup, or
quarantines it and starts a fresh empty one, it leaves `data/.db-recovered`
beside it. A fresh database looks fresh by every other freshness field.
`data_freshness` now surfaces the marker the way it surfaces `.engine-blocked`:
`db_recovered_at`, `db_recovery_kind`, `db_recovery_detail`, and a note ("The
database was restored from a backup / replaced with a fresh empty database by
the background refresh at … — results may be incomplete or empty; the
preserved file is …"). Read-only: the desktop app shows the marker once and
deletes it.

### Changed: ranked reads break ties by id

`get_relevant_content` orders by `COALESCE(rank_score, relevance_score) DESC,
id DESC`, mirroring the app's `RANKED_ORDER_EXPR`. 100 of 651 surfaced items
sat at exactly 0.5000 (a hard score cap), and their order was whatever SQLite
emitted.

### Changed: dependency_health says when it has no CVE data

`dependency_health` no longer says "all healthy" without a vulnerability scan
behind it, and says so when CVE data is not loaded (no scan yet, or the
dependencies changed since the last one).

### Fixed: the briefing never answers "safe" without a vulnerability scan

`what_should_i_know` awaited nothing. In full-database mode the live layer was
initialised without a vulnerability scan, so the first call after start read
an empty cache and reported `safe_to_delegate` for a task that named a package
with an open advisory (verified live 2026-09-07: 0 advisories at t+0, 11 at
t+7 min). The scan now warms at server start, the briefing awaits it (bounded,
8 s), and the result carries `scan_status` (`ready` | `unavailable` |
`disabled`). Without a ready scan the delegation level is the new `"unknown"`
— treat the task as unreviewed, never as safe; `safe_to_delegate` is only
emitted over a ready scan. Existing `human_only` evidence still wins.

Security signals now also come through a 30-day feed pass (`since_hours` max
raised from 168 to 720; windows past 7 days keep the current-pipeline-version
guard), so a three-day-old advisory is no longer cut by the 72-hour window. A
relevant security or breaking-change advisory yields at least `review_needed`.

### Fixed: one signal per vulnerability

`get_actionable_signals` injected one live signal per OSV record, so a
GHSA/RUSTSEC pair for one bug read as two problems. Alias-connected records
are clustered (union-find, scoped to package + version) and emitted once,
every id in `triggers`. Platform-inactive advisories and maintenance notices
drop to `low` with an explanatory action, and the briefing does not read them.

A `signal_type` filter is now pushed into the database read: the general read
is capped at the top 200 ranked items across every type, and on the live
corpus that cap starved a security-only pass (both in-window stored security
alerts ranked 299th and 582nd). The pipeline's stored priority vocabulary
(`critical` / `alert` / `advisory` / `watch`) is mapped onto the tool's tiers
instead of cast through unchanged — 92 of 93 stamped rows carried a priority
no filter, sort, or briefing rule recognised.

### Fixed: knowledge_gaps coverage and grading

- Every direct dependency is scanned (a `LIMIT 100` left 43 of 143 live
  dependencies unexamined); candidate items are loaded once.
- Registry rows (`crates_io`, `npm_registry`, `pypi`, `go_modules`) are version
  updates and grade `medium` regardless of title words — when the row is newer
  than the installed version (the row for the version you run is not a gap).
- An advisory names a dependency when the dependency is its subject package
  (`[ID] package: …`), not when the title merely contains the word: `url` was
  graded critical on a SurrealDB advisory ("via URL path"), `hmac` on a
  Phalcon one.
- An advisory the installed version is positively inside survives the 90-day
  publish-date cut; unknown exposure does not exempt.
- `osv_advisories` is consulted for the dependency's own ecosystem (the npm
  and crates.io `jsonwebtoken` were being conflated).

### Fixed: dependency_health counts vulnerable packages the way vulnerability_scan does

`vulnerableCount` is the actionable set (built on this host, not a maintenance
notice); `advisoryCount` reports every row so nothing is hidden. The health
penalty and severity breakdown follow the same set.

## 5.0.4 (2026-08-24)

### Fixed: vulnerability_scan could recommend a downgrade

`fixed_version` selection took the first OSV range's fix regardless of which
range contains the installed version — live consequence: "Upgrade undici to
6.28.0" while on 7.28.0. Selection is now branch-aware (the fix comes from the
range containing the installed version), with a hard guard that a
recommendation is never below the installed version — if no fix at or above it
exists, the honest "no fix version published" line is emitted instead.

### Changed: ranked reads follow the app's evidence/rank split

`get_relevant_content` orders by `COALESCE(rank_score, relevance_score)`
(schema 110, guarded for older databases); membership thresholds stay on the
evidence score.

## 5.0.3 (2026-08-23)

### Fixed: standalone mode broke on its second session (critical)

The minimal standalone schema created `dependencies` without the `is_direct`
column, while the live-intelligence init queried it. Session 1 of a standalone
install worked (fresh scan); session 2+ threw on init, the error was swallowed,
and `vulnerability_scan` / `dependency_health` / `upgrade_planner` silently
reported "no project detected" — blaming the user's setup. The column is now in
the minimal schema and an `ensureColumn` upgrade heals existing standalone DBs
on open.

### Fixed: grounded tool output

- `knowledge_gaps`: word-boundary matching with relevance/recency guards and
  honest severity (previously substring matches like "invite" → vite, and
  everything reported "critical").
- `ecosystem_pulse`: returns headlines again (dependency prefetch + on-demand
  fetch + 14-day recency window; previously reproducibly empty).
- `what_should_i_know`: the decision-windows section was dead (ordered by a
  column that does not exist on that table — `created_at` vs `opened_at`).
- Version logic: no more prerelease "upgrades" (rsa 0.10.0-rc downgrade) or
  phantom stable versions (React "19.0.8") — stable-semver comparison
  throughout.
- `dependency_health`: healthScore is proportional instead of collapsing to
  0/100; feed output deduplicated (title similarity).

### Changed: tools/list serves real schemas for required-param tools (AD-032)

Tools whose schema declares required parameters (`record_feedback`,
`decision_memory`, `agent_memory`, `check_decision_alignment`,
`what_should_i_know`) now serve their real `inputSchema` in `tools/list` —
the slim `{"type":"object"}` made them uncallable for clients that never read
MCP Resources. All-optional tools stay slim; full schemas remain available at
`4da://schema/{tool}`.

## 5.0.2 (2026-08-17)

### Docs: republish so npm serves the corrected README

No code changes. 5.0.1 was published to npm on 2026-08-16 minutes before the
AD-030 copy retirement (#469) landed the corrected README, so the npm package
page still described "Compound intelligence (learns over time)" and content that "compounds over time" — claims the product retired. <!-- retired-ok: quotes the retired claims verbatim to document exactly what this republish removed from npm -->
This release exists to put the current README (and the corrected app-vs-MCP
comparison) on npm.

## 5.0.1 (2026-08-16)

### Security: HTTP transport accepted forged authentication tokens

**Affects `--http` only. The default stdio transport was never exposed.**

`extractAuthClaims` decoded the JWT payload and validated the claims inside it
but never read the signature segment — no HMAC was ever computed, despite the
function's own docstring claiming "HMAC-SHA256 verification against the shared
relay secret". Any request could present
`Authorization: Bearer x.<base64url({"team_id":"x","client_id":"y","role":"admin","exp":9999999999})>.x`
and be accepted as a team admin.

Three defects compounded it:

- The transport's header claimed "Binds to 127.0.0.1 only", but `--host`
  accepted any address, so `--http --host 0.0.0.0` served all 14 tools to the
  network.
- The DNS rebinding guard was written as `if (origin) { ...check... }`, so a
  request with **no** `Origin` header — every non-browser client, and any
  attacker — skipped it entirely.
- `hasPermission()` existed but was never called, so even legitimate tokens got
  no role enforcement: a `viewer` could invoke every write tool.

Fixed:

- **Real signature verification.** HMAC-SHA256 over
  `base64url(header).base64url(payload)`, constant-time compared
  (`crypto.timingSafeEqual`) against the shared secret, **before** any claim is
  read. The algorithm is pinned to `HS256`, so `alg: none`, other HMAC widths,
  and asymmetric-algorithm confusion are all refused. `exp` is now mandatory
  (a signed token with no expiry is a permanent credential) and `nbf` is
  honoured, both with the issuer's 60s leeway. No new dependency — Node's
  built-in `node:crypto`.
- **Fail closed.** With no secret configured (`MCP_AUTH_SECRET`, falling back
  to `JWT_SECRET` for parity with a co-deployed relay), *every* token is
  rejected. A server that cannot verify a signature must not trust claims.
- **Host-header DNS rebinding guard on every request**, using the SDK's
  `validateHostHeader`/`validateOriginHeader`. `Host` is mandatory, so the
  check can no longer be skipped by omitting a header; a foreign `Origin` is
  still refused when present.
- **Safe `--host`.** 127.0.0.1 remains the default. A non-loopback bind is
  **refused at startup** unless a secret is configured, prints a warning
  banner, and forces authentication on for every request regardless of
  `MCP_AUTH_REQUIRED`.
- **Role enforcement wired up.** Every tool call is checked against the
  verified role via the registry's existing `readOnlyHint` annotation:
  `viewer` = read-only, `member`/`admin` = read + write. Unknown tools fail
  closed as writes.
- Removed `isNetworkTierAllowed()` — dead code with no tier data anywhere in
  this package.

**Behaviour change:** an existing `--http --host 0.0.0.0` deployment will now
refuse to start until `MCP_AUTH_SECRET` is set, and only accepts localhost-class
`Host` headers unless `MCP_ALLOWED_HOSTS` names the address clients use. This is
deliberate: that deployment was previously reachable by anyone with forgeable
admin credentials.

## 5.0.0 (2026-08-11)

### Breaking: Node.js 20+ required

The server now requires Node.js >= 20 (previously >= 18; Node 18 has been EOL
since April 2025). No tool behavior changes.

### Changed: migrated to MCP TypeScript SDK v2 + 2026-07-28 protocol support

Replaced the discontinued `@modelcontextprotocol/sdk` v1 with the v2 packages
(`@modelcontextprotocol/server` + `@modelcontextprotocol/node`) and moved both
transports onto the v2 serving entries:

- **stdio** now goes through `serveStdio`, which negotiates the protocol era
  per connection: 2025-era hosts (Claude Code, Claude Desktop, Cursor — the
  classic `initialize` handshake) are served exactly as before, and hosts
  speaking the new stateless 2026-07-28 revision (`server/discover`) are now
  supported on the same endpoint.
- **--http** now goes through `createMcpHandler` + `toNodeHandler`: stateless
  serving for both eras from one factory — the previous per-request transport
  wiring is gone. Health endpoint, localhost binding, Origin-header DNS
  rebinding protection, and the optional JWT auth gate are unchanged.

Existing clients need no changes — protocol version negotiation is untouched
for 2025-era hosts and verified against a v1-SDK client.

### Fixed: startup log reported a stale version

The stdio startup line hardcoded "v4.6.3" regardless of the installed version;
it now derives from package.json like `--version` and `serverInfo`.

## 4.6.2 (2026-06-17)

### Fixed: vulnerability_scan returned empty severity, fix versions, and summaries

The scanner enumerated advisories via OSV's `/v1/querybatch` endpoint, which returns
only `{ id, modified }` per vulnerability — but it then mapped that index-only object
as if it were the full record. Every rich field collapsed to a default: `summary`
became the bare advisory ID, `fixed_version` was always `null` (so every
recommendation read "no fix version published"), `references` was always empty,
`published` actually carried the *modified* timestamp, and severity was hardcoded
(`medium` for any GHSA, `unknown` for anything else) rather than derived.

The scanner now hydrates each matched advisory via `/v1/vulns/{id}` (cache-first,
24h TTL, bounded concurrency over the vulnerable subset only) and derives severity
honestly: a CVSS base score — computed from the vector string when OSV provides one
(new `cvss.ts`, CVSS v3.0/3.1) — wins, then the GitHub-advisory severity label, then
`unknown`. No more fabricated default buckets. Real fix versions, CVE aliases,
summaries, and reference links now flow through.

## 4.6.1 (2026-06-11)

### Improved: prescriptive tool descriptions

All 14 tool descriptions now state WHEN to call the tool, not just what it does
(e.g. "Call when the user asks about security, vulnerabilities, or CVEs"). Both the
slim tool list and the full schemas carry explicit triggers, so calling models select
the right tool more reliably. A regression test enforces this going forward.

### Changed: license

Relicensed to Apache-2.0 (from MIT). The 4DA desktop app remains under
FSL-1.1-Apache-2.0; this MCP connector is intentionally permissive to maximize adoption.

## 4.6.0 (2026-04-24)

### Breaking: Tool consolidation — 39 → 14 tools

Removed 25 tools that returned empty, broken, or low-value data through MCP.
Every remaining tool reliably returns useful, actionable information.

**Kept (14):**
- `vulnerability_scan` — live CVE scanning (standalone)
- `dependency_health` — health score + version freshness (standalone)
- `upgrade_planner` — ranked upgrade recommendations (standalone)
- `what_should_i_know` — pre-task intelligence briefing (standalone)
- `ecosystem_pulse` — filtered ecosystem news (standalone)
- `get_context` — tech stack + interests (standalone)
- `get_relevant_content` — scored content feed (full mode)
- `get_actionable_signals` — classified alerts (full mode)
- `knowledge_gaps` — dependency blind spots (full mode)
<!-- retired-ok: historical release notes — describes that release's tool list verbatim -->
- `record_feedback` — save/dismiss to teach the system (full mode)
- `decision_memory` — persistent architectural decisions (standalone)
- `check_decision_alignment` — verify tech choices (standalone)
- `agent_memory` — cross-session persistent memory (standalone)
- `developer_dna` — tech identity profile (full mode)

**Removed:** explain_relevance, score_autopsy, trend_analysis, daily_briefing,
context_analysis, topic_connections, signal_chains, semantic_shifts,
attention_report, source_health, config_validator, llm_status,
export_context_packet, reverse_mentions, project_health, tech_radar,
agent_session_brief, delegation_score, autophagy_status, decision_windows,
compound_advantage, record_agent_feedback, get_agent_feedback_stats,
trust_summary, preemption_feed

**Fixed:**
- `get_relevant_content` now uses Rust-computed PASIFA scores when the desktop
  app database is present, instead of the simplified TypeScript keyword scorer.
  Results are dramatically more accurate.

## 1.0.0 (2026-02-27)

Initial public release.

### Tools (27)

**Content & Scoring**
- `get_relevant_content` — Query filtered content by relevance, source, time
- `explain_relevance` — Understand why an item scored the way it did
- `record_feedback` — Teach 4DA what you like/dislike (click, save, dismiss)
- `score_autopsy` — Deep forensic analysis of relevance scores

**Intelligence & Analysis**
- `daily_briefing` — Executive summary of discoveries
- `trend_analysis` — Statistical patterns, anomalies, and predictions
- `get_actionable_signals` — Classify content into actionable signals with priority levels
- `signal_chains` — Get causal signal chains connecting related events over time
- `semantic_shifts` — Detect narrative shifts in topics you follow
- `topic_connections` — Build knowledge graphs from content

**Developer Context**
- `get_context` — Get user's interests, tech stack, learned affinities
- `context_analysis` — Optimize your context for better relevance
- `knowledge_gaps` — Detect knowledge gaps in your project dependencies
- `project_health` — Project health radar for dependency freshness and security
- `reverse_mentions` — Find where your projects are mentioned in sources
- `attention_report` — Analyze attention allocation vs codebase needs
- `developer_dna` — Export your Developer DNA — tech identity, dependencies, engagement, blind spots

**Decision & Memory**
- `decision_memory` — Manage developer decisions (record, list, check, update, supersede)
- `tech_radar` — Generate tech radar from decisions and content signals
- `check_decision_alignment` — Check if a technology aligns with active decisions
- `decision_windows` — View time-bounded opportunities requiring attention
- `compound_advantage` — Measures intelligence leverage for decisions

**Agent Integration**
- `agent_memory` — Cross-agent persistent memory — store and recall across sessions
- `agent_session_brief` — Tailored session startup context for AI agents
- `delegation_score` — Should the agent proceed or ask the human?
- `export_context_packet` — Generate portable context packet for session handoff

**System**
- `source_health` — Diagnose source fetching and data quality issues
- `config_validator` — Validate configuration and detect issues
- `llm_status` — Check LLM/Ollama configuration and availability
- `autophagy_status` — Intelligence metabolism status — calibration accuracy, anti-patterns

### Features

- 11 content sources: Hacker News, Reddit, Twitter/X, GitHub, RSS, YouTube, arXiv, Dev.to, Lobsters, Product Hunt, custom feeds
- PASIFA scoring algorithm — 5-axis codebase-aware relevance with confidence calibration
- Privacy-first — local SQLite reads; the only outbound call is vulnerability_scan (package names + versions to OSV.dev), zero telemetry
- BYOK — bring your own API keys, never stored remotely
- Works offline with Ollama fallback for embeddings
- Dual transport: stdio (default) and Streamable HTTP
- SQLite storage with automatic migrations
- Compatible with Claude Code, Cursor, Windsurf, VS Code Copilot, and any MCP client
