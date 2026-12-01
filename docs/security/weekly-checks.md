# Weekly security checks

A deep safety and security check of 67zip runs once a week. Each run adds an
entry here, newest first: what was checked, what was found, what was fixed,
and what is still open.

Severity: **High** (an attacker can run code, read or overwrite files
outside the target folder, or get past signature checks), **Medium** (a
real attack with limits, such as needing a second condition), **Low**
(hardening, or a nuisance an attacker can cause), **Info** (worth knowing,
no action needed now).

## 2026-12-01

**Result: 2 issues found and fixed, 1 hardening change; nothing high
severity.**

### Checked

- Every test in the workspace, including the 7-Zip cross-checks; the
  sandbox self-test, plus a separate probe of the worker's sandbox from
  the inside (16 forbidden actions, all refused).
- Hostile archives, made for this run and extracted with the CLI and the
  worker: path traversal (`../`, `a/../../`, absolute paths, backslashes),
  symlinks and hard links that point outside or that later entries write
  through, device files, FIFOs, setuid and world-writable modes, control
  and right-to-left characters, very long names and paths, case and
  Unicode-normalisation collisions, overlapping zip entries, nested
  archives, names that look like command-line options (`-rf`, `--help`),
  a decompression bomb on a 300 MB disk (refused before writing), an
  archive that lies about its sizes (stopped at the free-space margin),
  and the temp-folder protections. Traversal in UDF and ISO names is
  covered by the test suite.
- The updater: signature and hash checks, redirects, size limits, downgrade
  refusal, the install-type detection and the file-replacement steps.
- The release workflow and CI: permissions, secret handling, the pinning
  of actions and tools.
- Dependencies: 23 patch updates applied; `cargo audit` (results below).
- Fuzzing, 10 minutes per target, no crashes, hangs or out-of-memory:

  | Target          | Runs       |
  |-----------------|-----------:|
  | open_any        |      8,970 |
  | rar             |    173,996 |
  | sevenz          |     76,811 |
  | streams         |     19,269 |
  | tar             |  8,510,717 |
  | udf             |  1,335,918 |
  | update_manifest | 17,861,420 |
  | zip             |     51,554 |

### Found and fixed

1. **Medium: the updater trusted an inherited `APPIMAGE` variable**
   (fixed in bc51d79). AppImages set `APPIMAGE` for the program they run,
   and child processes inherit it. If 67zip was started from another
   AppImage (a file manager or launcher packaged that way), "Update" would
   have replaced that other application's file with 67zip. The file would
   still have been a genuine, signed 67zip release, so this was a way to
   break another program, not to run foreign code. 67zip now treats itself
   as an AppImage only when its own executable lies inside the AppImage's
   mount (`APPDIR`) and both paths are absolute. A test covers the
   inherited case.
2. **Low: one bad name could stop an extraction** (fixed in 1c91c5d). An
   entry with a name too long for the file system, or a file whose path
   needs an earlier entry to be a folder (`x`, then `x/y`), ended the
   whole extraction with an error. A crafted archive could use this to
   hide the files after it from a quick look. These errors now skip only
   that entry and are listed in the report, like a bad checksum. Nothing
   was ever written outside the target folder. Test:
   `one_bad_name_does_not_hide_the_rest`.
3. **Hardening: GitHub Actions pinned to commits** (dfa32a2). The CI and
   release workflows used tags like `@v4`, which their owners can move.
   They now use full commit hashes (the tag stays as a comment), and
   `cargo-deb` is installed at a fixed version. This matters most for the
   release workflow, which can read the signing key.

CI passed on dfa32a2 (test, fuzz, audit, appimage).

### Dependencies

`cargo audit`: no vulnerabilities. 7 notices, none exploitable in 67zip:

- `lru` 0.16.4, RUSTSEC-2026-0253 (unsound `pop` if a panic happens at the
  wrong moment). Used only by the GUI's font cache through `cryoglyph`
  (iced), which holds it at 0.16; it goes away with the next iced update.
  No archive data reaches it.
- Unmaintained, all pulled in by iced or by the desktop D-Bus code:
  `paste` (RUSTSEC-2024-0436), `rustybuzz` (RUSTSEC-2026-0206),
  `ttf-parser` (RUSTSEC-2026-0192), `zbus_names` (RUSTSEC-2026-0371),
  `zvariant` (RUSTSEC-2026-0370), `zvariant_derive` (RUSTSEC-2026-0372).

### Open

- **Separate signing job** (recommended). Today the release job builds
  the signing tool from the full dependency tree in the same job that
  holds `MINISIGN_SECRET_KEY`. Moving signing to its own small job, which
  only downloads the built files and signs them, would mean a compromised
  build dependency never sees the key.
- **Dependabot for the action pins** (needs the owner's OK, because it
  opens pull requests). Pinned hashes don't get security fixes by
  themselves.
- The updater branch still needs merging and `v0.1.1` still needs tagging
  (tag pushes from the automation are refused), along with the two
  `MINISIGN_*` secrets.
- Info: control and escape characters in extracted file names are kept on
  disk, the way every other archiver does it. They are escaped wherever
  67zip shows them; other tools that print the names may not.
- Info: someone who can intercept GitHub downloads could keep serving the
  previous signed `latest.json` and so hide a new release for a while
  (a "freeze" attack). Updates can never go backwards, so this only delays
  them.
