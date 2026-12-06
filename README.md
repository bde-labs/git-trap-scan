# git-trap-scan

Scan a directory for Git files that can run commands or redirect Git.

[![Checks](https://github.com/bde-labs/git-trap-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/git-trap-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/git-trap-scan git-trap-scan .
pipx install git+https://github.com/bde-labs/git-trap-scan
git-trap-scan .
```

From a source checkout, run the synthetic sample:

```sh
python3 -B -m git_trap_scan --sample-names samples/clean
```

```text
0 errors, 0 warnings, 0 notes
```


An offline pre-flight scan you run on a folder *before* you or a coding agent run any `git` command inside it. It reads the files that can make Git run a program or redirect Git: `.gitmodules` and `.gitattributes` (which travel with every clone), and any `.git/config`, hooks folder, gitfile or nested repository that came along in a zip, tarball, copied folder or CI artifact. It never runs `git` or any subprocess, never imports anything from the scanned tree, and never follows or opens a symlink (it uses `lstat` and `readlink` only).

**This scan reports shapes, not whether your Git version is vulnerable.** Upgrading Git (2.56.1, or the backport for your release series) is the actual fix. A clean result does not make a folder safe, and the scan gives no security guarantee.

```
python3 -B -m git_trap_scan [--json] [--sample-names] [--symlink-manifest FILE] DIR
```

- `--sample-names` reads `dot-git`, `dot-gitmodules` and `dot-gitattributes` as `.git`, `.gitmodules` and `.gitattributes`, so this project can commit samples without real Git files in them (a checkout would honour them).
- `--symlink-manifest FILE` reads lines of `path -> target` as symlinks that are not on disk, for the same reason.
- Output is one line per finding, `<path>:<line> <check-id> <severity>: <message> [source]`, then a count line. Line 0 means the whole file or folder. `--json` prints the findings as a JSON list. Exit 1 if any finding is an `error`, 0 otherwise, 2 if the folder, a file or an option cannot be used.
- Limits: 5000 entries, 40 levels, and 1 MiB per file read. Over a limit the scan stops with exit 2 rather than skipping files.

Checks: `gitmodules` (dash values, `update = !...`, program transports such as `ext::`, `..` and absolute names and paths, a path ending in a control character, duplicate paths, local URLs, long URLs, a symlinked `.gitmodules`), `gitattributes` (`filter`, `diff` and `merge` drivers, an error when a config in the tree defines the driver's command and a note when none does, huge `conflict-marker-size`, long lines), `repo-config` (keys that run a program, shell aliases, promisor remotes, submodule recursion, include paths), and `hooks-and-dirs` (hooks, a gitfile that points somewhere unexpected, nested bare repositories, symlinks into a git folder or outside the scanned folder).

The 1000 limit for `conflict-marker-size` and the 4096-byte path limit are this tool's own choices. Not covered: running Git or fsck, the installed Git version, network access, Windows-only path shapes, editor task files, npm scripts, agent instruction files, commit-history hooks and CI workflow files. All sample folders are invented (`example.invalid` hosts, inert commands such as `sh x`). Git and its documentation are GPL-2.0; no Git code is copied and the documentation is only cited.

## Contributing

Report bugs in [issues](https://github.com/bde-labs/git-trap-scan/issues). Discuss ideas in [Discussions](https://github.com/bde-labs/git-trap-scan/discussions). Run `bash check` before submitting changes.
