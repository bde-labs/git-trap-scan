import json
import sys
from typing import Callable, List, NamedTuple, Optional, TextIO

from .fs import load_snapshot
from .model import Finding, ScanError, Snapshot
from .rules import safe, scan

USAGE = "expected [--json] [--sample-names] [--symlink-manifest FILE] DIR"
Loader = Callable[[str, bool, Optional[str]], Snapshot]


class Options(NamedTuple):
    as_json: bool
    sample_names: bool
    manifest: Optional[str]
    root: str


def parse_args(argv: List[str]) -> Options:
    as_json, sample_names, manifest = False, False, None
    roots: List[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--json" and not as_json:
            as_json = True
        elif arg == "--sample-names" and not sample_names:
            sample_names = True
        elif arg == "--symlink-manifest" and manifest is None and i + 1 < len(argv):
            manifest = argv[i + 1]
            i += 1
        elif arg.startswith("--") or len(roots) == 1:
            raise ScanError(USAGE)
        else:
            roots.append(arg)
        i += 1
    if len(roots) != 1:
        raise ScanError(USAGE)
    return Options(as_json, sample_names, manifest, roots[0])


def render_text(findings: List[Finding]) -> str:
    lines = ["%s:%d %s %s: %s [%s]" % (f.path, f.line, f.check, f.severity, f.message, f.source) for f in findings]
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    lines.append("%d errors, %d warnings, %d notes" % (errors, warnings, len(findings) - errors - warnings))
    return chr(10).join(lines) + chr(10)


def render_json(findings: List[Finding]) -> str:
    rows = [f._asdict() for f in findings]
    return json.dumps(rows, indent=2) + chr(10)


def main(argv: List[str], out: Optional[TextIO] = None, err: Optional[TextIO] = None, loader: Loader = load_snapshot) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    try:
        options = parse_args(argv)
        findings = scan(loader(options.root, options.sample_names, options.manifest))
    except ScanError as exc:
        err.write("error: %s%s" % (safe(str(exc), 200), chr(10)))
        return 2
    out.write(render_json(findings) if options.as_json else render_text(findings))
    return 1 if any(f.severity == "error" for f in findings) else 0


def main_cli() -> int:
    import sys
    return main(sys.argv[1:])
