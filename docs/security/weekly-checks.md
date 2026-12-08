# Weekly security checks

A deep safety and security check of 67zip runs once a week. Each run adds an
entry here, newest first: what was checked, what was found, what was fixed,
and what is still open.

Severity: **High** (an attacker can run code, read or overwrite files
outside the target folder, or get past signature checks), **Medium** (a
real attack with limits, such as needing a second condition), **Low**
(hardening, or a nuisance an attacker can cause), **Info** (worth knowing,
no action needed now).

## 2026-12-08

**Result: 1 medium issue and 1 sandbox gap found and fixed; dependencies
updated; nothing high severity.** No code had changed since the last check,
so this run went deeper on the attack tests and the sandbox.

### Checked

- Workspace tests (111, with 7-Zip installed), clippy (only old style
  warnings; CI's correctness and suspicious lints are clean), the sandbox
  self-test, `#![forbid(unsafe_code)]` in all five crates, and overflow
  checks in release builds.
- The 9 attack archives from last week's script again, plus 11 new ones: PAX `path` and
  `linkpath` overrides, GNU long names that climb out, a file replaced by a
  symlink and written again, a hard link to an outside symlink, a folder
  replaced by a symlink, a folder without permissions, zip symlink entries,
  Windows drive and UNC names, a NUL in a name, setuid and device modes in
  zip attributes. Nothing was written outside the target folder.
- 720 corrupted copies of valid 7z, zip, tar, RAR, ISO and UDF files
  (made by 67zip, 7-Zip, GNU tar, genisoimage and the RAR test set): bit
  flips, huge sizes, truncation, zeroed blocks. Each was listed and tested
  under a 4 GB memory cap and a 60 s timeout: no crash, hang or runaway
  memory. Checking which corrupted copies still passed `t` found issue 1.
- The sandbox from the inside, with 30 escape attempts (16 from last week
  and 14 new: ptrace, io_uring, `/proc/<parent>/mem` and `environ`,
  writing through a symlink, hard-linking or moving files across the
  boundary, FIFOs, System V and POSIX IPC). This found issue 2.
- File descriptors the worker inherits (see Open).
- CLI argument injection: archives and files named like options (`-rf`,
  `--help`, `-oevil`, `-y.7z`), a newline in a name, `--`.
- The GUI's temporary folders (private, mode 0700, wiped on exit) and its
  refusal to open `.desktop` launchers from archives.
- The updater: key ID 269FF0C6C87BEF0F, a live check against GitHub over
  the new TLS stack; the pinned GitHub Actions still match their tags.
- Fuzzing, 12 minutes per target, two at a time:

  | Target          | Runs       |
  |-----------------|-----------:|
  | open_any        |     11,815 |
  | rar             |    218,800 |
  | sevenz          |    100,854 |
  | streams         |     26,483 |
  | tar             | 10,683,502 |
  | udf             |  1,730,433 |
  | update_manifest | 22,909,655 |
  | zip             |     96,277 |

  No crashes, hangs or out-of-memory. The zip target ran with the AES fix.

### Found and fixed

1. **Medium: changed data in password-protected zips went unnoticed**
   (a4919e3). AES-encrypted zip entries carry an authentication code
   (HMAC-SHA1) over the encrypted data. 67zip only checked it if the
   decompressor asked the decryptor for one more read after the last byte,
   and a decompressor stops where its stream ends. So for compressed
   entries the check often never ran: changed encrypted data was extracted,
   and passed "Test", without an error. The check now runs when the
   decoded data ends, after reading anything the decompressor left. Stored
   entries were already checked, and 7z, RAR and older "ZipCrypto" files
   are protected by their checksums. Regression test:
   `tampered_aes_zip_data_is_detected`.
2. **Low (sandbox gap): shared memory and message queues** (924e30a).
   Landlock doesn't cover System V shared memory, message queues and
   semaphores, or POSIX message queues, and the seccomp filter didn't
   block them. Code running in the worker could have attached to shared
   memory of other programs of the same user (X11 uses it for window
   images). Those system calls are now blocked; the worker never needs
   them. It still takes a way to run code inside the worker first.

### Dependencies (01339ea)

- **serde_json 1.0.157**: RUSTSEC-2026-0649 and RUSTSEC-2026-0650
  (published 2026-12-06). Both need serde_json's `raw_value` feature,
  which 67zip doesn't enable, so 67zip was not affected. Updated anyway,
  and the minimum version raised.
- **ureq 3.6** now uses AWS's aws-lc for TLS instead of `ring` (rustls
  deprecated its `ring` provider the same week). This adds `aws-lc-sys`, a
  C library, to the updater. Its licenses are all permissive (ISC, MIT,
  Apache-2.0, BSD-3-Clause). Staying on `ring` would have meant building on
  a deprecated API. Updates are trusted because of their minisign
  signature, not because of TLS, so this doesn't change how updates are
  verified.
- 41 other patch and minor updates, one of them replacing the yanked
  `pin-project-lite` 0.2.18. `cargo audit`: no vulnerabilities; the same
  7 notices as last week (`lru` via iced, 6 unmaintained crates).

### Open

- **Inherited file descriptors (Low; needs a decision).** The worker keeps
  any open file it inherits, and Landlock and seccomp don't restrict files
  that are already open. 67zip's own GUI leaves none open (checked), so a
  problem would need 67zip's parent to leak one, plus code running inside
  the worker. Closing them takes one `close_range` call, which needs
  `unsafe` (Rust has no safe way to close a descriptor by number), and the
  project forbids `unsafe` everywhere. Options: allow that one reviewed
  line in the worker, or accept the risk.
- Still open from last week: a separate signing job for releases
  (recommended), Dependabot for the action pins (needs the owner's OK),
  merging the updater branch and tagging `v0.1.1`, the `MINISIGN_*`
  secrets.
- Info: when Wine or Java is installed, opening an `.exe`, `.msi` or
  `.jar` from an archive runs it, as it does in file managers. 67zip only
  blocks `.desktop` launchers. A confirmation before opening programs
  could be added.
- Info: `67z x -- -y.7z -oext` treats `-oext` as a name to extract (after
  `--`, as in 7-Zip), finds nothing and still says "Everything is Ok". It
  could warn that nothing matched.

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
