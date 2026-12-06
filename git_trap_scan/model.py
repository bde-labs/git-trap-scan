from typing import Callable, Dict, NamedTuple, Optional

MAX_FILE_BYTES = 1024 * 1024
MAX_ENTRIES = 5000
MAX_DEPTH = 40
MAX_INCLUDE_DEPTH = 5
SAMPLE_NAMES: Dict[str, str] = {"dot-git": ".git", "dot-gitmodules": ".gitmodules", "dot-gitattributes": ".gitattributes"}
CHECKS = ("gitmodules", "gitattributes", "repo-config", "hooks-and-dirs")


class ScanError(Exception):
    """Input that cannot be scanned: the CLI prints it and exits 2."""


class Node(NamedTuple):
    kind: str
    target: Optional[str]
    phys: Optional[str]


class Snapshot(NamedTuple):
    nodes: Dict[str, Node]
    read: Callable[[str], bytes]


class Finding(NamedTuple):
    path: str
    line: int
    check: str
    severity: str
    message: str
    source: str
