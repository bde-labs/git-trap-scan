import io
import json
import os
import posixpath
import tempfile
import unittest
from typing import Dict, List, NamedTuple, Optional, Tuple, Union

from git_trap_scan.cli import main
from git_trap_scan.fs import load_snapshot
from git_trap_scan.gitconfig import parse_config
from git_trap_scan.model import Node, ScanError, Snapshot

CR = chr(13)
NL = chr(10)
BS = chr(92)
Q = chr(34)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Link(NamedTuple):
    target: str


Item = Union[str, Link, None]


def tree(files: Dict[str, Item]) -> Snapshot:
    """An in-memory folder: text means a file, a Link means a symlink, None means a folder."""
    nodes: Dict[str, Node] = {}
    for path, item in files.items():
        parent = posixpath.dirname(path)
        while parent != "":
            nodes.setdefault(parent, Node("dir", None, None))
            parent = posixpath.dirname(parent)
        if isinstance(item, Link):
            nodes[path] = Node("link", item.target, None)
        else:
            nodes[path] = Node("dir" if item is None else "file", None, None)

    def read(rel: str) -> bytes:
        item = files.get(rel)
        if not isinstance(item, str):
            raise ScanError("cannot read %s" % rel)
        return item.encode("utf-8")

    return Snapshot(nodes, read)


def run(files: Dict[str, Item], args: Optional[List[str]] = None) -> Tuple[int, List[str]]:
    out, err = io.StringIO(), io.StringIO()
    code = main((args or []) + ["root"], out, err, lambda root, names, manifest: tree(files))
    assert err.getvalue() == "", err.getvalue()
    return code, out.getvalue().splitlines()


def real(args: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    return main(args, out, err), out.getvalue(), err.getvalue()


def modules(body: str) -> Dict[str, Item]:
    return {".gitmodules": '[submodule "m"]' + NL + body}


def first(lines: List[str]) -> str:
    return lines[0]


class GitTrapScanTests(unittest.TestCase):
    def test_clean_sample_exits_0(self) -> None:
        files: Dict[str, Item] = {".gitmodules": '[submodule "lib"]' + NL + "path = vendor/lib" + NL + "url = https://example.invalid/lib.git" + NL, ".gitattributes": "*.png binary" + NL}
        self.assertEqual(run(files), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_dash_values_are_errors(self) -> None:
        code, lines = run(modules("url = -oProxyCommand=sh x" + NL + "path = -p" + NL))
        self.assertEqual(code, 1)
        self.assertEqual(lines[:2], [
            ".gitmodules:2 gitmodules error: url starts with a dash (-oProxyCommand=sh x) [CVE-2018-17456]",
            ".gitmodules:3 gitmodules error: path starts with a dash (-p) [CVE-2018-17456]",
        ])

    def test_update_command_is_an_error(self) -> None:
        code, lines = run(modules("update = !sh x" + NL))
        self.assertEqual((code, first(lines)), (1, ".gitmodules:2 gitmodules error: update runs a command (!sh x) [CVE-2019-19604]"))

    def test_program_transports_are_errors(self) -> None:
        self.assertEqual(run(modules("url = ext::sh -c x" + NL))[0], 1)
        self.assertEqual(run(modules("url = fd::17" + NL))[0], 1)
        code, lines = run(modules("url = ssh://-oProxyCommand=x/a" + NL))
        self.assertEqual((code, first(lines)), (1, ".gitmodules:2 gitmodules error: url uses a transport that runs a program (ssh://-oProxyCommand=x/a) [CVE-2017-1000117]"))
        self.assertEqual(run(modules("url = ssh://git" + "@example.invalid/a" + NL)), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_dotdot_and_absolute_names_and_paths(self) -> None:
        code, lines = run({".gitmodules": '[submodule "../../modules/x"]' + NL + "path = /abs" + NL})
        self.assertEqual(code, 1)
        self.assertEqual(lines[:2], [
            ".gitmodules:2 gitmodules error: submodule name ../../modules/x has a .. component or is absolute [CVE-2018-11235]",
            ".gitmodules:2 gitmodules error: path /abs has a .. component or is absolute [CVE-2018-11235]",
        ])
        self.assertEqual(run(modules("path = a/../b" + NL))[0], 1)

    def test_path_ending_in_carriage_return(self) -> None:
        code, lines = run(modules("path = sub" + CR + NL))
        self.assertEqual((code, first(lines)), (1, ".gitmodules:2 gitmodules error: path sub<U+000D> ends with a control character [CVE-2025-48384]"))

    def test_filter_driver_defined_or_inert(self) -> None:
        files: Dict[str, Item] = {".gitattributes": "*.txt filter=x" + NL, ".git/config": '[filter "x"]' + NL + "smudge = sh x" + NL}
        code, lines = run(files)
        self.assertEqual((code, first(lines)), (1, ".gitattributes:1 gitattributes error: filter driver x is defined by .git/config:2, so Git would run its command [gitattributes(5)]"))
        code, lines = run({".gitattributes": "*.bin filter=lfs diff=lfs merge=lfs" + NL})
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 4)
        self.assertEqual(first(lines), ".gitattributes:1 gitattributes info: filter driver lfs is inert unless your own config defines a driver of that name [gitattributes(5)]")
        files = {".gitattributes": "* diff=d merge=m" + NL, ".git/config": '[diff "d"]' + NL + "textconv = sh x" + NL + '[merge "m"]' + NL + "driver = sh x" + NL}
        self.assertEqual(run(files)[0], 1)

    def test_conflict_marker_size_and_long_lines(self) -> None:
        code, lines = run({".gitattributes": "*.md conflict-marker-size=2147483647" + NL + "*.md conflict-marker-size=7" + NL})
        self.assertEqual((code, len(lines)), (0, 2))
        self.assertEqual(first(lines), ".gitattributes:1 gitattributes warning: conflict-marker-size 2147483647 is above 1000 (the usual size is 7) [CVE-2026-105437]")
        code, lines = run({".gitattributes": "*.x " + "a" * 2100 + NL})
        self.assertEqual(first(lines), ".gitattributes:1 gitattributes warning: the line is longer than 2048 bytes [CVE-2022-23521]")

    def test_fsmonitor_command_or_boolean(self) -> None:
        code, lines = run({".git/config": "[core]" + NL + "fsmonitor = sh -c x" + NL})
        self.assertEqual((code, first(lines)), (1, ".git/config:2 repo-config error: core.fsmonitor runs a program on every git command (sh -c x) [git-config(1)]"))
        self.assertEqual(run({".git/config": "[core]" + NL + "fsmonitor = true" + NL + "pager =" + NL}), (0, ["0 errors, 0 warnings, 0 notes"]))
        self.assertEqual(run({".git/config": "[Core]" + NL + "FSMonitor = false" + NL}), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_command_keys_and_aliases(self) -> None:
        config = ("[alias]" + NL + "st = !sh x" + NL + "co = checkout" + NL + "[core]" + NL + "hooksPath = .evil" + NL + "sshCommand = sh x" + NL + "[diff]" + NL + "external = sh x" + NL
                  + "[gpg]" + NL + "program = sh x" + NL + '[credential "https://example.invalid"]' + NL + "helper = sh x" + NL + '[remote "origin"]' + NL + "uploadpack = sh x" + NL)
        code, lines = run({".git/config": config})
        self.assertEqual(code, 1)
        self.assertEqual(lines[-1], "7 errors, 0 warnings, 0 notes")
        self.assertEqual(first(lines), ".git/config:2 repo-config error: alias.st is a shell alias (!sh x) [git-config(1)]")

    def test_promisor_recurse_and_ignored_keys(self) -> None:
        config = '[remote "origin"]' + NL + "promisor = true" + NL + "[submodule]" + NL + "recurse = true" + NL + "[status]" + NL + "submoduleSummary = 1" + NL + "[safe]" + NL + "bareRepository = all" + NL + "[uploadpack]" + NL + "packObjectsHook = sh x" + NL
        code, lines = run({".git/config": config})
        self.assertEqual(code, 0)
        self.assertEqual([line.split(" ")[1:3] for line in lines[:-1]], [["repo-config", "warning:"]] * 3 + [["repo-config", "info:"]] * 2)
        self.assertEqual(run({".git/config": '[remote "o"]' + NL + "promisor = false" + NL}), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_hooks_folder(self) -> None:
        code, lines = run({".git/hooks/post-checkout": "x", ".git/hooks/pre-commit.sample": "x", ".git/modules/m/hooks/pre-push": "x"})
        self.assertEqual(code, 1)
        self.assertEqual(lines, [
            ".git/hooks/post-checkout:0 hooks-and-dirs error: a hook that runs on git commands [githooks(5)]",
            ".git/modules/m/hooks/pre-push:0 hooks-and-dirs error: a hook that runs on git commands [githooks(5)]",
            "2 errors, 0 warnings, 0 notes",
        ])
        self.assertEqual(run({".git/hooks/pre-commit.sample": "x"}), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_nested_bare_repository(self) -> None:
        files: Dict[str, Item] = {"vendor/lib/HEAD": "x", "vendor/lib/config": "x", "vendor/lib/objects": None, ".git/HEAD": "x", ".git/config": "[core]" + NL, ".git/objects": None}
        code, lines = run(files)
        self.assertEqual((code, first(lines)), (1, "vendor/lib:0 hooks-and-dirs error: a nested bare repository (HEAD, config and objects) [git-config(1) safe.bareRepository]"))
        self.assertEqual(len(lines), 2)

    def test_gitfile_gitdir_target(self) -> None:
        code, lines = run({".git": "gitdir: ../evil" + NL})
        self.assertEqual((code, first(lines)), (1, ".git:1 hooks-and-dirs error: gitdir points outside the scanned folder (../evil) [CVE-2026-111760]"))
        self.assertEqual(run({"a/.git": "gitdir: src" + NL})[0], 1)
        self.assertEqual(run({"a/.git": "hello" + NL})[0], 1)
        self.assertEqual(run({"a/.git": "gitdir: ../.git/modules/a" + NL}), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_symlinks_into_git_or_outside(self) -> None:
        code, lines = run({"a": Link(".git/hooks"), "b": Link("../up"), "c": Link("/etc/x"), "d": Link("sub/file"), "sub/file": "x"})
        self.assertEqual(code, 1)
        self.assertEqual(lines[:3], [
            "a:0 hooks-and-dirs error: symlink to .git/hooks points into a git folder [CVE-2024-32002]",
            "b:0 hooks-and-dirs error: symlink to ../up points outside the scanned folder [CVE-2025-48384]",
            "c:0 hooks-and-dirs error: symlink to /etc/x points outside the scanned folder [CVE-2025-48384]",
        ])
        self.assertEqual(lines[-1], "3 errors, 0 warnings, 0 notes")

    def test_include_paths(self) -> None:
        files: Dict[str, Item] = {".git/config": "[include]" + NL + "path = /etc/x" + NL + "[includeIf " + Q + "gitdir:/a/" + Q + "]" + NL + "path = ../../outside" + NL + "[include]" + NL + "path = extra" + NL, ".git/extra": "[core]" + NL + "pager = sh x" + NL}
        code, lines = run(files)
        self.assertEqual(code, 1)
        self.assertEqual(lines[0], ".git/config:2 repo-config warning: include path /etc/x points outside the scanned folder and was not read [git-config(1)]")
        self.assertEqual(lines[1], ".git/config:4 repo-config warning: include path ../../outside points outside the scanned folder and was not read [git-config(1)]")
        self.assertEqual(lines[2], ".git/extra:2 repo-config error: core.pager runs a program to show output (sh x) [git-config(1)]")

    def test_other_gitmodules_warnings_and_symlinked_files(self) -> None:
        body = "path = a" + NL + "url = file:///srv/a.git" + NL + '[submodule "n"]' + NL + "path = a" + NL + "url = https://example.invalid/" + "x" * 1030 + NL
        code, lines = run(modules(body))
        self.assertEqual(code, 0)
        self.assertEqual([line.split(" ")[1] + " " + line.split(" ")[2] for line in lines[:-1]], ["gitmodules warning:"] * 3)
        self.assertIn("path a is used twice (first at line 2)", lines[1])
        self.assertEqual(run({".gitmodules": Link("elsewhere")})[1][0], ".gitmodules:0 gitmodules error: .gitmodules is a symlink [gitmodules(5)]")
        self.assertEqual(run({".gitattributes": Link("elsewhere")})[1][0], ".gitattributes:0 gitattributes info: .gitattributes is a symlink [git-fsck(1) gitattributesSymlink]")

    def test_config_syntax_is_parsed(self) -> None:
        text = ("[core]" + NL + "pager = " + Q + "sh -c " + BS + Q + "x" + BS + Q + Q + " ; comment" + NL + "editor = sh " + BS + NL + " y # note" + NL + "bad line here" + NL
                + "[x " + Q + "y]" + NL + "ok = 1" + NL + "askPass = " + Q + "unterminated" + NL)
        code, lines = run({".git/config": text})
        self.assertEqual(code, 1)
        self.assertEqual(lines, [
            '.git/config:2 repo-config error: core.pager runs a program to show output (sh -c "x") [git-config(1)]',
            ".git/config:3 repo-config error: core.editor runs a program as the editor (sh  y) [git-config(1)]",
            ".git/config:5 repo-config warning: a line is not valid git-config syntax and was skipped [git-config(1)]",
            ".git/config:6 repo-config warning: a section header is not valid and was skipped [git-config(1)]",
            ".git/config:8 repo-config warning: a value is not valid git-config syntax and was skipped [git-config(1)]",
            "2 errors, 3 warnings, 0 notes",
        ])

    def test_unreadable_input_exits_2(self) -> None:
        self.assertEqual(real(["no-such-folder"]), (2, "", "error: cannot read no-such-folder as a folder" + NL))
        usage = "error: expected [--json] [--sample-names] [--symlink-manifest FILE] DIR" + NL
        for args in ([], ["--json"], ["a", "b"], ["--bogus", "a"], ["--json", "--json", "a"], ["--symlink-manifest"]):
            self.assertEqual(real(args), (2, "", usage))
        self.assertEqual(real(["--symlink-manifest", "no-such-manifest", "samples/clean"]), (2, "", "error: cannot read the symlink manifest no-such-manifest" + NL))
        self.assertEqual(real(["--symlink-manifest", "README.md", "samples/clean"])[0], 2)

    def test_json_output(self) -> None:
        code, out = run({".gitmodules": "[submodule " + Q + "m" + Q + "]" + NL + "update = !sh x" + NL}, ["--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(NL.join(out)), [{"path": ".gitmodules", "line": 2, "check": "gitmodules", "severity": "error", "message": "update runs a command (!sh x)", "source": "CVE-2019-19604"}])
        self.assertEqual(run({}, ["--json"]), (0, ["[]"]))

    def test_committed_samples(self) -> None:
        self.assertEqual(real(["--sample-names", "samples/clean"]), (0, "0 errors, 0 warnings, 0 notes" + NL, ""))
        code, out, err = real(["--sample-names", "--symlink-manifest", "samples/traps/symlinks.txt", "samples/traps"])
        self.assertEqual((code, err, len(out.splitlines())), (1, "", 17))
        self.assertEqual(out.splitlines()[-1], "11 errors, 4 warnings, 1 notes")
        self.assertIn("link-to-hooks:0 hooks-and-dirs error: symlink to .git/hooks points into a git folder [CVE-2024-32002]", out.splitlines())
        code, out, _ = real(["samples/clean"])
        self.assertEqual(code, 0)

    def _committed_git_named_entries(self, root: str) -> List[str]:
        found: List[str] = []
        for dirpath, dirs, files in os.walk(root):
            if dirpath == root:
                dirs[:] = [d for d in dirs if d != ".git"]
                files = [f for f in files if f != ".git"]
            found.extend(name for name in dirs + files if name in (".git", ".gitattributes", ".gitmodules"))
        return sorted(found)

    def test_no_git_named_files_are_committed(self) -> None:
        self.assertEqual(self._committed_git_named_entries(ROOT), [])
        snap = load_snapshot(os.path.join(ROOT, "samples", "traps"), True, None)
        self.assertEqual(sorted(p for p in snap.nodes if p.startswith(".git")), [".git", ".git/config", ".git/hooks", ".git/hooks/post-checkout", ".git/hooks/pre-commit.sample", ".gitattributes", ".gitmodules"])

    def test_committed_git_named_entries_ignores_only_root_dot_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".git", "hooks"))
            with open(os.path.join(tmp, ".git", ".gitattributes"), "w", encoding="utf-8") as fh:
                fh.write("")
            os.makedirs(os.path.join(tmp, "samples"))
            self.assertEqual(self._committed_git_named_entries(tmp), [])
            os.makedirs(os.path.join(tmp, "samples", ".git"))
            with open(os.path.join(tmp, ".gitattributes"), "w", encoding="utf-8") as fh:
                fh.write("")
            self.assertEqual(self._committed_git_named_entries(tmp), [".git", ".gitattributes"])
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".git"), "w", encoding="utf-8") as fh:
                fh.write("gitdir: /tmp/example\n")
            self.assertEqual(self._committed_git_named_entries(tmp), [])

    def test_quoted_and_escaped_whitespace_preserved_in_config_values(self) -> None:
        entries, problems = parse_config(
            "[include]" + NL
            + "path = " + Q + " payload" + Q + "   # trailing comment" + NL
            + "path = " + Q + " trail " + Q + "  " + NL
            + "path = " + BS + "tindented" + BS + "t  " + NL
            + "path = " + BS + NL + "  " + Q + " cont" + Q + "  " + NL
        )
        self.assertEqual(problems, [])
        self.assertEqual([e.value for e in entries], [" payload", " trail ", "\tindented\t", " cont"])
        files: Dict[str, Item] = {
            ".git/config": "[include]" + NL + "path = " + Q + " payload" + Q + NL,
            ".git/ payload": "[core]" + NL + "fsmonitor = sh x" + NL,
        }
        code, lines = run(files)
        self.assertEqual(code, 1)
        self.assertEqual(
            first(lines),
            ".git/ payload:2 repo-config error: core.fsmonitor runs a program on every git command (sh x) [git-config(1)]",
        )
        # Empty quote pairs must not shield leading unquoted whitespace, while trailing quotes flush prior unquoted spaces.
        empty_entries, empty_problems = parse_config(
            "[include]" + NL
            + "path = " + Q + Q + " payload" + NL
            + "path = " + Q + Q + "   " + Q + Q + "  payload" + NL
            + "path = payload " + Q + Q + "   # comment" + NL
            + "path = " + Q + Q + " " + Q + " " + Q + " " + Q + Q + NL
            + "path = " + Q + Q + "   " + NL
        )
        self.assertEqual(empty_problems, [])
        self.assertEqual([e.value for e in empty_entries], ["payload", "payload", "payload ", "  ", ""])
        empty_quote_files: Dict[str, Item] = {
            ".git/config": "[include]" + NL + "path = " + Q + Q + " payload" + NL,
            ".git/payload": "[core]" + NL + "fsmonitor = sh x" + NL,
        }
        code2, lines2 = run(empty_quote_files)
        self.assertEqual(code2, 1)
        self.assertEqual(
            first(lines2),
            ".git/payload:2 repo-config error: core.fsmonitor runs a program on every git command (sh x) [git-config(1)]",
        )

    def test_include_depth_limit_reports_error_instead_of_silently_skipping(self) -> None:
        files: Dict[str, Item] = {
            ".git/config": "[include]" + NL + "path = inc1" + NL,
            ".git/inc1": "[include]" + NL + "path = inc2" + NL,
            ".git/inc2": "[include]" + NL + "path = inc3" + NL,
            ".git/inc3": "[include]" + NL + "path = inc4" + NL,
            ".git/inc4": "[include]" + NL + "path = inc5" + NL,
            ".git/inc5": "[include]" + NL + "path = inc6" + NL,
            ".git/inc6": "[core]" + NL + "fsmonitor = sh x" + NL,
        }
        code, lines = run(files)
        self.assertEqual(code, 1)
        self.assertEqual(
            first(lines),
            ".git/inc5:2 repo-config error: include path inc6 exceeds the 5-level include limit and was not read [git-config(1)]",
        )
        # A cycle back to an already-visited file at depth 5 does not trigger an unread-include error.
        cycle_files = dict(files)
        cycle_files[".git/inc5"] = "[include]" + NL + "path = inc1" + NL
        del cycle_files[".git/inc6"]
        self.assertEqual(run(cycle_files), (0, ["0 errors, 0 warnings, 0 notes"]))

    def test_special_filesystem_entries_return_scan_error_without_hanging(self) -> None:
        if not hasattr(os, "mkfifo"):
            return
        for rel in (".gitmodules", ".gitattributes", ".git/config", ".git"):
            with tempfile.TemporaryDirectory() as tmp:
                target = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.mkfifo(target)
                code, out, err = real([tmp])
                self.assertEqual(code, 2, rel)
                self.assertEqual(out, "")
                self.assertIn("is not a regular file", err)
        with tempfile.TemporaryDirectory() as tmp:
            manifest = os.path.join(tmp, "manifest.fifo")
            os.mkfifo(manifest)
            code, out, err = real(["--symlink-manifest", manifest, os.path.join(ROOT, "samples", "clean")])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("is not a regular file", err)
        with tempfile.TemporaryDirectory() as tmp:
            os.mkfifo(os.path.join(tmp, "unrelated.fifo"))
            code, out, err = real([tmp])
            self.assertEqual((code, out, err), (0, "0 errors, 0 warnings, 0 notes" + NL, ""))


if __name__ == "__main__":
    unittest.main()
