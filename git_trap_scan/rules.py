import posixpath
from typing import Dict, List, Optional, Set, Tuple

from .gitconfig import Entry, parse_config
from .model import MAX_INCLUDE_DEPTH, Finding, ScanError, Snapshot

TRUE_WORDS = ("true", "yes", "on", "1")
FALSE_WORDS = ("false", "no", "off", "0")
COMMAND_KEYS = {
    ("core", "fsmonitor"): "runs a program on every git command",
    ("core", "hookspath"): "redirects Git to run hooks from another folder",
    ("core", "sshcommand"): "runs a program instead of ssh",
    ("core", "pager"): "runs a program to show output",
    ("core", "editor"): "runs a program as the editor",
    ("core", "askpass"): "runs a program to ask for passwords",
    ("core", "gitproxy"): "runs a program as the connection proxy",
    ("core", "alternaterefscommand"): "runs a program to list refs",
    ("diff", "external"): "runs a program to show diffs",
    ("sequence", "editor"): "runs a program as the rebase editor",
    ("gpg", "program"): "runs a program to verify signatures",
    ("credential", "helper"): "runs a program to supply credentials",
}
REMOTE_COMMAND_KEYS = ("uploadpack", "receivepack")
DRIVER_KEYS = {"filter": ("clean", "smudge", "process"), "diff": ("command", "textconv"), "merge": ("driver",)}
SORT_ORDER = ("gitmodules", "gitattributes", "repo-config", "hooks-and-dirs")


def safe(text: str, limit: int = 60) -> str:
    chars = "".join(c if 32 <= ord(c) < 127 else "<U+%04X>" % ord(c) for c in text[:limit])
    return chars + ("..." if len(text) > limit else "")


def is_truthy(value: Optional[str]) -> bool:
    return value is None or value.strip().lower() in TRUE_WORDS


def is_boolean_word(value: Optional[str]) -> bool:
    return value is None or value.strip().lower() in TRUE_WORDS + FALSE_WORDS


class Scanner:
    def __init__(self, snap: Snapshot) -> None:
        self.snap = snap
        self.nodes = snap.nodes
        self.found: List[Finding] = []
        self.children: Dict[str, List[str]] = {}
        for rel in sorted(self.nodes):
            self.children.setdefault(posixpath.dirname(rel), []).append(posixpath.basename(rel))
        self.drivers: Dict[str, str] = {}

    def add(self, path: str, line: int, check: str, severity: str, message: str, source: str) -> None:
        self.found.append(Finding(safe(path, 200), line, check, severity, message, source))

    def text(self, rel: str) -> str:
        return self.snap.read(rel).decode("utf-8", errors="replace")

    def named(self, name: str) -> List[str]:
        return [rel for rel in sorted(self.nodes) if posixpath.basename(rel) == name]

    def scan(self) -> List[Finding]:
        self.check_paths()
        self.collect_configs()
        self.check_gitmodules()
        self.check_gitattributes()
        self.check_dirs()
        order = {name: i for i, name in enumerate(SORT_ORDER)}
        return sorted(self.found, key=lambda f: (f.path, f.line, order[f.check]))

    def check_paths(self) -> None:
        for rel in sorted(self.nodes):
            if any(len(part.encode("utf-8", "replace")) > 4096 for part in rel.split("/")):
                self.add(rel, 0, "hooks-and-dirs", "warning", "a path component is longer than 4096 bytes", "git-fsck(1) largePathname")

    # repo-config -----------------------------------------------------------
    def collect_configs(self) -> List[str]:
        roots = [rel for rel in self.named(".git") if self.nodes[rel].kind == "dir"]
        queue: List[Tuple[str, int]] = []
        for root in roots:
            for rel in sorted(self.nodes):
                if rel == root + "/config" or (rel.startswith(root + "/modules/") and posixpath.basename(rel) == "config"):
                    queue.append((rel, 0))
        queued: Set[str] = {rel for rel, _ in queue}
        seen: Set[str] = set()
        done: List[str] = []
        while queue:
            rel, depth = queue.pop(0)
            if rel in seen:
                continue
            seen.add(rel)
            node = self.nodes.get(rel)
            if node is None or node.kind != "file":
                if node is not None and node.kind == "link":
                    self.add(rel, 0, "repo-config", "warning", "the config file is a symlink and was not read", "git-config(1)")
                elif node is not None and node.kind == "special":
                    raise ScanError("%s is not a regular file" % rel)
                continue
            done.append(rel)
            entries, problems = parse_config(self.text(rel))
            for number, why in problems:
                self.add(rel, number, "repo-config", "warning", "%s and was skipped" % why, "git-config(1)")
            self.check_entries(rel, entries)
            for entry in entries:
                if entry.section in ("include", "includeif") and entry.key == "path" and entry.value:
                    self.follow_include(rel, entry, depth, queue, queued)
        return done

    def follow_include(self, rel: str, entry: Entry, depth: int, queue: List[Tuple[str, int]], queued: Set[str]) -> None:
        path = entry.value or ""
        target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), path))
        if path.startswith(("/", "~")) or target == ".." or target.startswith("../"):
            self.add(rel, entry.line, "repo-config", "warning", "include path %s points outside the scanned folder and was not read" % safe(path), "git-config(1)")
        elif target in queued:
            return
        elif depth < MAX_INCLUDE_DEPTH:
            queued.add(target)
            queue.append((target, depth + 1))
        else:
            self.add(rel, entry.line, "repo-config", "error", "include path %s exceeds the %d-level include limit and was not read" % (safe(path), MAX_INCLUDE_DEPTH), "git-config(1)")

    def check_entries(self, rel: str, entries: List[Entry]) -> None:
        for e in entries:
            value = e.value if e.value is not None else ""
            name = "%s.%s" % (e.section, e.key)
            if e.section in DRIVER_KEYS and e.sub is not None and e.key in DRIVER_KEYS[e.section] and value.strip() != "":
                self.drivers.setdefault("%s:%s" % (e.section, e.sub), "%s:%d" % (rel, e.line))
            if value.strip() == "":
                if (e.section, e.key) == ("remote", "promisor") and e.sub is not None and e.value is None:
                    self.add(rel, e.line, "repo-config", "warning", "remote.%s.promisor is true" % safe(e.sub), "GHSA-87qg-cmw8-jc5m")
                elif (e.section, e.key) == ("submodule", "recurse") and e.value is None:
                    self.add(rel, e.line, "repo-config", "warning", "submodule.recurse is true, so Git fetches submodules on its own", "git-config(1)")
                elif (e.section, e.key) == ("status", "submodulesummary") and e.value is None:
                    self.add(rel, e.line, "repo-config", "warning", "status.submoduleSummary is on, so git status visits submodules", "git-config(1)")
                continue
            if (e.section, e.key) == ("core", "fsmonitor") and is_boolean_word(value):
                continue
            reason = COMMAND_KEYS.get((e.section, e.key))
            if e.section == "remote" and e.sub is not None and e.key in REMOTE_COMMAND_KEYS:
                reason = "runs a program on the remote side"
                name = "remote.%s.%s" % (safe(e.sub), e.key)
            elif e.section == "credential" and e.key == "helper":
                reason = COMMAND_KEYS[("credential", "helper")]
            elif e.section == "alias" and value.lstrip().startswith("!"):
                reason = "is a shell alias"
                name = "alias.%s" % e.key
            if reason is not None:
                self.add(rel, e.line, "repo-config", "error", "%s %s (%s)" % (name, reason, safe(value, 40)), "git-config(1)")
            elif (e.section, e.key) == ("remote", "promisor") and e.sub is not None and is_truthy(value):
                self.add(rel, e.line, "repo-config", "warning", "remote.%s.promisor is true" % safe(e.sub), "GHSA-87qg-cmw8-jc5m")
            elif (e.section, e.key) == ("submodule", "recurse") and is_truthy(value):
                self.add(rel, e.line, "repo-config", "warning", "submodule.recurse is true, so Git fetches submodules on its own", "git-config(1)")
            elif (e.section, e.key) == ("status", "submodulesummary") and value.strip().lower() not in FALSE_WORDS:
                self.add(rel, e.line, "repo-config", "warning", "status.submoduleSummary is on, so git status visits submodules", "git-config(1)")
            elif (e.section, e.key) in (("uploadpack", "packobjectshook"), ("safe", "barerepository")):
                self.add(rel, e.line, "repo-config", "info", "%s is only respected in protected configuration, so a repo-local value is ignored" % name, "git-config(1)")

    # gitmodules ------------------------------------------------------------
    def check_gitmodules(self) -> None:
        for rel in self.named(".gitmodules"):
            node = self.nodes[rel]
            if node.kind == "link":
                self.add(rel, 0, "gitmodules", "error", ".gitmodules is a symlink", "gitmodules(5)")
                continue
            if node.kind == "special":
                raise ScanError("%s is not a regular file" % rel)
            if node.kind != "file":
                continue
            entries, problems = parse_config(self.text(rel))
            for number, why in problems:
                self.add(rel, number, "gitmodules", "warning", "%s and was skipped" % why, "git-config(1)")
            names: Set[str] = set()
            paths: Dict[str, int] = {}
            for e in entries:
                if e.section != "submodule" or e.sub is None:
                    continue
                if e.sub not in names:
                    names.add(e.sub)
                    if self.escapes(e.sub):
                        self.add(rel, e.line, "gitmodules", "error", "submodule name %s has a .. component or is absolute" % safe(e.sub), "CVE-2018-11235")
                if e.value is None:
                    continue
                if e.key == "path":
                    self.check_module_path(rel, e, paths)
                elif e.key == "url":
                    self.check_module_url(rel, e)
                elif e.key == "update" and e.value.strip().startswith("!"):
                    self.add(rel, e.line, "gitmodules", "error", "update runs a command (%s)" % safe(e.value, 40), "CVE-2019-19604")

    def escapes(self, text: str) -> bool:
        return text.startswith("/") or ".." in text.split("/")

    def check_module_path(self, rel: str, e: Entry, paths: Dict[str, int]) -> None:
        value = e.value or ""
        if value.startswith("-"):
            self.add(rel, e.line, "gitmodules", "error", "path starts with a dash (%s)" % safe(value, 40), "CVE-2018-17456")
        if self.escapes(value):
            self.add(rel, e.line, "gitmodules", "error", "path %s has a .. component or is absolute" % safe(value, 40), "CVE-2018-11235")
        if value != "" and (ord(value[-1]) < 32 or ord(value[-1]) == 127):
            self.add(rel, e.line, "gitmodules", "error", "path %s ends with a control character" % safe(value, 40), "CVE-2025-48384")
        if value in paths:
            self.add(rel, e.line, "gitmodules", "warning", "path %s is used twice (first at line %d)" % (safe(value, 40), paths[value]), "gitmodules(5)")
        paths.setdefault(value, e.line)

    def check_module_url(self, rel: str, e: Entry) -> None:
        url = (e.value or "").strip()
        lower = url.lower()
        host = lower[6:].split("/", 1)[0].rsplit("@", 1)[-1] if lower.startswith("ssh://") else ""
        if url.startswith("-"):
            self.add(rel, e.line, "gitmodules", "error", "url starts with a dash (%s)" % safe(url, 40), "CVE-2018-17456")
        elif lower.startswith(("ext::", "fd::")) or host.startswith("-"):
            self.add(rel, e.line, "gitmodules", "error", "url uses a transport that runs a program (%s)" % safe(url, 40), "CVE-2017-1000117")
        elif lower.startswith("file://") or url.startswith(("/", "./", "../")):
            self.add(rel, e.line, "gitmodules", "warning", "url is a local path (protocol.file.allow is user by default): %s" % safe(url, 40), "git-config(1)")
        if len(url) > 1024:
            self.add(rel, e.line, "gitmodules", "warning", "url is longer than 1024 characters", "CVE-2023-29007")

    # gitattributes ---------------------------------------------------------
    def check_gitattributes(self) -> None:
        for rel in self.named(".gitattributes"):
            node = self.nodes[rel]
            if node.kind == "link":
                self.add(rel, 0, "gitattributes", "info", ".gitattributes is a symlink", "git-fsck(1) gitattributesSymlink")
                continue
            if node.kind == "special":
                raise ScanError("%s is not a regular file" % rel)
            if node.kind != "file":
                continue
            for number, raw in enumerate(self.text(rel).split(chr(10)), 1):
                if len(raw.encode("utf-8", "replace")) > 2048:
                    self.add(rel, number, "gitattributes", "warning", "the line is longer than 2048 bytes", "CVE-2022-23521")
                parts = raw.split()
                if not parts or parts[0].startswith("#"):
                    continue
                for attr in parts[1:]:
                    self.check_attribute(rel, number, attr)

    def check_attribute(self, rel: str, number: int, attr: str) -> None:
        name, equals, value = attr.partition("=")
        if equals == "" or value == "":
            return
        if name in DRIVER_KEYS:
            where = self.drivers.get("%s:%s" % (name, value))
            if where is not None:
                self.add(rel, number, "gitattributes", "error", "%s driver %s is defined by %s, so Git would run its command" % (name, safe(value, 30), safe(where, 100)), "gitattributes(5)")
            else:
                self.add(rel, number, "gitattributes", "info", "%s driver %s is inert unless your own config defines a driver of that name" % (name, safe(value, 30)), "gitattributes(5)")
        elif name == "conflict-marker-size" and value.isdigit() and (len(value) > 7 or int(value) > 1000):
            self.add(rel, number, "gitattributes", "warning", "conflict-marker-size %s is above 1000 (the usual size is 7)" % safe(value, 20), "CVE-2026-105437")

    # hooks-and-dirs --------------------------------------------------------
    def check_dirs(self) -> None:
        for rel in sorted(self.nodes):
            node = self.nodes[rel]
            parts = rel.split("/")
            in_git = ".git" in parts[:-1] or (parts[-1] == ".git" and node.kind == "dir")
            if node.kind == "link":
                self.check_link(rel, node.target or "")
            elif node.kind == "file" and parts[-1] == ".git":
                self.check_gitfile(rel)
            elif node.kind == "special" and parts[-1] == ".git":
                raise ScanError("%s is not a regular file" % rel)
            elif node.kind == "dir" and not in_git:
                names = self.children.get(rel, [])
                if "HEAD" in names and "config" in names and "objects" in names and self.nodes[rel + "/objects"].kind == "dir":
                    self.add(rel, 0, "hooks-and-dirs", "error", "a nested bare repository (HEAD, config and objects)", "git-config(1) safe.bareRepository")
            if len(parts) >= 2 and parts[-2] == "hooks" and ".git" in parts[:-2] and not parts[-1].endswith(".sample"):
                self.add(rel, 0, "hooks-and-dirs", "error", "a hook that runs on git commands", "githooks(5)")

    def check_gitfile(self, rel: str) -> None:
        first = self.text(rel).split(chr(10))[0].strip()
        if not first.startswith("gitdir:"):
            self.add(rel, 1, "hooks-and-dirs", "error", ".git is a file that does not start with gitdir:", "gitrepository-layout(5)")
            return
        target = first[7:].strip()
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
        if target.startswith("/") or resolved == ".." or resolved.startswith("../"):
            self.add(rel, 1, "hooks-and-dirs", "error", "gitdir points outside the scanned folder (%s)" % safe(target, 40), "CVE-2026-111760")
        elif ".git" not in resolved.split("/"):
            self.add(rel, 1, "hooks-and-dirs", "error", "gitdir points at a path inside the working tree (%s)" % safe(target, 40), "CVE-2026-111760")

    def check_link(self, rel: str, target: str) -> None:
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
        if target.startswith("/") or resolved == ".." or resolved.startswith("../"):
            self.add(rel, 0, "hooks-and-dirs", "error", "symlink to %s points outside the scanned folder" % safe(target, 40), "CVE-2025-48384")
        elif ".git" in resolved.split("/"):
            self.add(rel, 0, "hooks-and-dirs", "error", "symlink to %s points into a git folder" % safe(target, 40), "CVE-2024-32002")


def scan(snap: Snapshot) -> List[Finding]:
    return Scanner(snap).scan()
