# sff: server hardening review

What it would take to make `sff` bulletproof on a server. Every item has
its severity, how often it would hit, the estimated size of the fix, and
its performance cost, so items can be picked one by one.

- **Reviewed:** `sff` at commit `55afa27`, plus the uncommitted `C`
  (copy path) key.
- **Date:** 2026-12-04.
- **Test machine:** Arch Linux, bash 5.3.20, GNU coreutils 9.12, test
  directories on tmpfs.
- **Not tested:** bash 4.x, busybox, and real network mounts. Items that
  depend on those are marked "code".

## Legend

- **Severity:** how bad it is when it happens.
  - Critical: the wrong file is destroyed, or the server is broken.
  - High: data loss, or a frozen session.
  - Medium: a wrong result, or confusion that can lead to a mistake.
  - Low: an annoyance.
- **Impact:** how often it would hit on real servers: Likely, Occasional
  or Rare. A dash means it isn't a bug.
- **Lines:** a rough estimate of lines added or changed.
- **Effort:** S = under an hour, M = 1–4 hours, L = a day or more, testing
  included.
- **Perf:** the performance cost, measured where a number is given.
- **Evidence:** "tested" means it was reproduced; "code" means it comes
  from reading the code.

## A. Wrong file or lost data

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 1 | Two names that differ only in odd bytes (control characters, non-UTF-8) show as one entry, so deleting "the second" deletes the first. `ls -q` turns those bytes into `?`, and `read_dir` then guesses the real name with a glob. | List with `ls -b` and decode each name exactly with `printf '%b'` (after `\ ` → `\040`); drop the guessing loop. | **Critical** | Rare | ~25 (−13) | M | faster (removes the 36 s case, see 31) | tested |
| 2 | An SSH drop during a delete or copy kills it half way: 14,585 of 20,000 files were left. Partial copies can look complete. | Ignore SIGHUP while `run_marked` runs; exit once it's done if the terminal is gone. | **High** | Occasional | ~6 | S | none | tested |
| 3 | Copy (`cp -R`) loses modification times and hard links, and owners when run as root. | `cp -a` (keeps `--one-file-system` and `-i`). As non-root, `cp -a` silently skips owners (tested). | Medium | Likely | ~2 | S | none | tested |
| 4 | Rename: if the new name has just become a directory, `mv -n` moves the file *into* it. `mv -n` also returns 0 when it did nothing. | `mv -n -T`, then check that the move happened. | Low | Rare | ~4 | S | none | tested |
| 5 | `confirm` counts characters, not screen columns. Wide names (Chinese/Japanese/Korean, emoji) take twice the room, so the title and first lines can scroll off before `yes` is typed. | Count non-ASCII characters as two columns (overestimating pushes long lists into `less`). | Medium | Rare | ~3 | S | none | code |
| 6 | As root in another user's directory: `e` edits a symlink's target without saying so; `X` changes permissions on a target that can be swapped between the confirmation and `chmod`. `fs.protected_symlinks=1` covers only sticky world-writable directories like `/tmp`, not home directories or web roots. | `e` on a symlink shows the target and asks; `X` refuses symlinks. | High | Rare | ~10 | S | none | code |

## B. Server conditions

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 7 | A hung NFS/CIFS/sshfs mount freezes `sff`, because `print_line` runs `[[ -d ]]` on it. `cd`, `ls -l`, `du` and the mount checks freeze too. Ctrl+C then kills `sff` without restoring the terminal. | Find network mounts with `grep` on `/proc/self/mounts`; don't check them while drawing; probe with `timeout -k 1 3 stat -f` before entering or sizing them; wrap `ls` in `timeout`. | **High** | Rare | ~50 | M–L | +3 ms per directory change; +3 ms per probe | code (needs a hung mount) |
| 8 | When input ends (`sff </dev/null`, `echo x \| sff`), the main loop spins at 101% CPU forever. | Exit when `read` returns 1 (end of input); refuse to start unless input and output are terminals. | Medium | Rare | ~5 | S | none | tested |
| 9 | Terminal size 0×0 (serial and IPMI consoles often report that) or a tiny window: broken drawing and division-by-zero errors in `confirm`. | Fall back to 80×24 when the size is 0; show a "terminal too small" message under a minimum. | Medium | Rare | ~8 | S | none | tested |
| 10 | Huge directories: 37 MB of memory per 100,000 entries (measured), so roughly 350 MB and several seconds per action at 1 million. That risks the out-of-memory killer on a small server. | Cap the listing (for example 200,000 entries, unsorted) with a warning. | Medium | Rare | ~15 | M | +2 ms per directory | tested (100k) |
| 11 | Ctrl+Z leaves `sff`'s screen up at the shell prompt; nothing redraws after `fg`. | Handle suspend and resume (`TSTP`/`CONT`). | Low | Occasional | ~10 | S | none | code |
| 12 | A directory deleted underneath you is shown as `empty`. | Detect it and say so. | Low | Occasional | ~4 | S | none | tested |

## C. Hardening against the environment

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 13 | Exported shell options and variables change `sff`. `BASHOPTS=nocasematch` makes `D` run `d` (mark one) and `c` (clear marks) run `C` (copy path). `SHELLOPTS=errexit` exits at the first failing command, even in the middle of an operation. `TMOUT` (common on hardened servers) closes result screens by itself. | Reset shell options and unset `TMOUT`/`GLOBIGNORE` at startup. | Medium | Rare | ~4 | S | none | tested |
| 14 | The protection at the top of the file can be bypassed. The first line finds `bash` through `PATH`; `BASH_ENV` runs before line 1; an exported function named `unset` takes over the cleanup loop. | `#!/bin/bash`; call the real builtins with `builtin`; state in a comment that sudo's environment reset is the real guard. | Medium | Rare | ~3 | S | none | tested |
| 15 | `less` honours `LESS` and `LESSSECURE_ALLOW` from the environment, and `-R` lets viewed files send colour codes and clickable links. | Clear those variables for `less`; view plain files without `-R`. | Low (High with 24) | Rare | ~3 | S | none | code |
| 16 | The editor is looked up with the trimmed `PATH`; `EDITOR="code --wait"` fails; the error is invisible. | Use your own `PATH` for the editor, split its arguments, report failures. | Low | Occasional | ~8 | S | none | code |
| 17 | On Alpine/busybox or old distros, some GNU-only options are missing (`ls -N`, `--group-directories-first`, `--time-style`, `--one-file-system`, `realpath -e`, `base64 -w0`). It mostly fails safe, but the screen breaks confusingly. | Startup check with a clear "needs GNU coreutils" message. | Medium | Occasional | ~12 | S | about 5 ms at startup | code |

## D. Guards against human error

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 18 | Nothing shows that you're root, or which server you're on. | `root@db01` in the status bar (red for root); optional red background in `-w` (OSC 11). | Medium | Likely | ~8 | S | none (uses `$EUID`, `$HOSTNAME`) | code |
| 19 | The delete confirmation doesn't say how much is inside a directory. | Show the file count and size per directory, giving up after 2 s with "more than …". | High | Occasional | ~20 | M | only at confirmation, at most 2 s | code |
| 20 | As root, `/usr`, `/etc`, `/var`, `/home/*` and other system paths are one `yes` away. `rm`'s `--preserve-root` only protects `/` itself. | Protected-path list: type the directory's name to confirm. | **Critical** | Rare | ~15 | S | none | code |
| 21 | Typing `yes` becomes muscle memory. | For large deletes (directories, more than N items), type the item count instead. | High | Occasional | ~8 | S | none | code |
| 22 | Delete is permanent. | Optional trash: rename into `.sff-trash` in the same directory (instant, same filesystem), with a restore view. It doesn't free space, so it would be a choice per delete. | High | Occasional | ~80 | L | faster than `rm` | code |
| 23 | No record of what was changed. | One syslog line per operation (`logger -t sff`), with no local file written. | Medium | — | ~12 | S | about 2 ms per operation | tested (cost) |
| 24 | *Optional:* make `sff` safe to grant through `sudo` as a read-only browser. | A restricted mode with no `!` and no `e`; needs 15. | Feature | — | ~15 | S–M | none | code |

## E. Correctness and screen

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 25 | Escape doesn't cancel a search; the filter stays. | Restore the full list on Escape and Ctrl+C. | Low | Likely | ~4 | S | none | code |
| 26 | `:` runs `cd` without `--`; at startup `-` jumps to an `OLDPWD` left over from your shell. | Add `--`; ignore the inherited `OLDPWD`. | Low | Rare | ~3 | S | none | code |
| 27 | `chmod` errors (`X`) print over the screen. | Redirect them and show a status message. | Low | Rare | ~2 | S | none | code |
| 28 | `draw_dir`'s loop variable `i` isn't `local`, so it overwrites the caller's `i` (a latent bug). | `local i`. | Low | Rare | 1 | S | none | code |
| 29 | Resizing while `less`, the editor or the shell is open draws `sff` onto your normal screen. | Mark `sff` as busy while they run. | Low | Occasional | ~6 | S | none | code |
| 30 | Keys typed during a long copy can answer `cp -i` and `mv -i` prompts. | Decide conflicts once in `sff`, then run without prompts. | Low | Rare | ~30 | M | none | code |

## F. Freezes on big directories (measured at 100,000 files)

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 31 | Search takes 1.9 s per keystroke. (Twenty odd names in that directory make listing take 36 s; item 1 fixes that.) | Fast path: `split_lines` straight from `grep` when no names were decoded; narrow from the previous results; skip filtering while keys are queued. | Medium | Occasional | ~25 | M | 1.65 s → 0.19 s (fast path), 21 ms (narrowing) | tested |
| 32 | Details mode (`i`) takes 2 s. | Run `ls -ld` only on the rows on screen. | Low | Occasional | ~30 | M | 2 s → about 5 ms | tested |
| 33 | With 100,000 files marked: 68 ms per key, 3 s to mark all. | Test `${#marked_files[@]}` instead of joining `${marked_files[*]}`; compare counts before looping. | Low | Rare | ~10 | S | faster | tested |
| 34 | `read_dir` copies the whole list a second time (167 ms of 565 ms). | Split straight into `list`. | Low | — | ~5 | S | 30% faster | tested |

## G. Checking that it really is bulletproof

| # | Problem | Fix | Severity | Impact | Lines | Effort | Perf | Evidence |
|---|---|---|---|---|---|---|---|---|
| 35 | Tests can't load the functions without starting the program. | `[[ ${BASH_SOURCE[0]} == "$0" ]] && main "$@"` | — | — | 1 | S | none | — |
| 36 | No automated tests. | Function tests, plus terminal-driven tests in a scratch directory (keys in, screen and files checked). | High | — | 300–600 (separate files) | L | none | — |
| 37 | shellcheck now passes with every check on (`.shellcheckrc` sets `enable=all`; 0 findings), but nothing runs it automatically, and there's no version matrix. | Run `shellcheck sff` in CI, plus bash 4.2, 4.4 and 5.x on Debian, RHEL and Alpine with coreutils. | Medium | — | ~30 (CI config) | M | none | — |
| 38 | Version drift between servers: Windows line endings and an old copy were both hit. | `sff --version` with a build hash; `.gitattributes` with `eol=lf`. | Medium | Likely | ~10 | S | none | tested |

## Suggested order

1. **First batch:** 2, 8, 13, 14, 3, 4, 1, 20 + 21, 18, 12, 26–28, 35, 38.
   About 110 lines. All S effort except 1 (M), and no measurable
   performance cost. It fixes both confirmed data-loss cases (1, 2), the
   "one `yes` from disaster" cases (20, 21) and the environment holes.
2. **Second batch:** 7 (network mounts), 19 (sizes in the confirmation),
   23 (syslog), 36 and 37 (tests and CI).
3. **Optional:** 22 (trash), 24 (sudo mode), 31–34 (speed).

## Already solid (tested)

- **Display cleaning:** every byte tried, including 8-bit and Unicode
  control characters, is replaced before display.
- **Terminal restore:** works on Ctrl+C, SIGTERM and SIGHUP.
- **Dead terminal:** `sff` exits cleanly when its terminal goes away.
- **Safety design:**
  - read-only by default, with a typed `yes`
  - mount-point checks before delete, move and rename
  - `--` before every file name
  - `less` in secure mode

## Limits no script can remove

- **Killed outright:** `kill -9` or the out-of-memory killer leaves the
  terminal as `sff` set it; type `reset`.
- **Stuck mounts:** a process stuck in uninterruptible disk sleep (old
  kernels, NFS mounted without `intr`) can't be timed out.
- **SSH drops:** for long operations, running `sff` inside tmux is the real
  protection.
