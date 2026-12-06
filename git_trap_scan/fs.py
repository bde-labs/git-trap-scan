import os
import posixpath
from typing import Callable, Dict, List, Optional, Tuple

from .model import MAX_DEPTH, MAX_ENTRIES, MAX_FILE_BYTES, SAMPLE_NAMES, Node, ScanError, Snapshot


def map_name(name: str, sample_names: bool) -> str:
    return SAMPLE_NAMES.get(name, name) if sample_names else name


def read_manifest(path: str, sample_names: bool) -> Dict[str, str]:
    """Lines of 'path -> target' that stand in for symlinks that are not committed."""
    try:
        with open(path, "rb") as handle:
            text = handle.read(MAX_FILE_BYTES + 1).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise ScanError("cannot read the symlink manifest %s" % path)
    links: Dict[str, str] = {}
    for number, line in enumerate(text.split(chr(10)), 1):
        if line.strip() == "" or line.startswith("#"):
            continue
        left, arrow, right = line.partition(" -> ")
        if arrow == "" or left.strip() == "" or right.strip() == "" or len(links) >= 1000:
            raise ScanError("%s line %d is not 'path -> target'" % (path, number))
        links[posixpath.normpath("/".join(map_name(p, sample_names) for p in left.strip().split("/")))] = "/".join(map_name(p, sample_names) for p in right.strip().split("/"))
    return links


def load_snapshot(root: str, sample_names: bool, manifest: Optional[str]) -> Snapshot:
    """Walk root with lstat only. A symlink is recorded, never followed or opened."""
    try:
        if not os.path.isdir(root) or os.path.islink(root):
            raise ScanError("cannot read %s as a folder" % root)
    except OSError:
        raise ScanError("cannot read %s as a folder" % root)
    nodes: Dict[str, Node] = {}
    todo: List[Tuple[str, str, int]] = [("", root, 0)]
    while todo:
        logical, physical, depth = todo.pop()
        if depth > MAX_DEPTH:
            raise ScanError("the folder is nested more than %d levels deep" % MAX_DEPTH)
        try:
            entries = sorted(os.scandir(physical), key=lambda e: e.name)
        except OSError:
            raise ScanError("cannot read %s" % (logical or root))
        for entry in entries:
            name = map_name(entry.name, sample_names)
            rel = logical + "/" + name if logical else name
            if len(nodes) >= MAX_ENTRIES:
                raise ScanError("the folder holds more than %d entries" % MAX_ENTRIES)
            if entry.is_symlink():
                try:
                    nodes[rel] = Node("link", os.readlink(entry.path), entry.path)
                except OSError:
                    raise ScanError("cannot read the symlink %s" % rel)
            elif entry.is_dir(follow_symlinks=False):
                nodes[rel] = Node("dir", None, entry.path)
                todo.append((rel, entry.path, depth + 1))
            else:
                nodes[rel] = Node("file", None, entry.path)
    if manifest is not None:
        for rel, target in read_manifest(manifest, sample_names).items():
            nodes[rel] = Node("link", target, None)
    return Snapshot(nodes, make_reader(nodes))


def make_reader(nodes: Dict[str, Node]) -> Callable[[str], bytes]:
    def read(rel: str) -> bytes:
        node = nodes.get(rel)
        if node is None or node.kind != "file" or node.phys is None:
            raise ScanError("cannot read %s" % rel)
        try:
            with open(node.phys, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            raise ScanError("cannot read %s" % rel)
        if len(data) > MAX_FILE_BYTES:
            raise ScanError("%s is larger than %d bytes" % (rel, MAX_FILE_BYTES))
        return data

    return read
