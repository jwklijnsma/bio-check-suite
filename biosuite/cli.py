"""Command line: scan code or a cluster and write a plan, or serve the web GUI."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from . import __version__, advise, cluster, codescan, gitsource, plan as planner
from .intake import Intake
from .model import RANK

WRITERS = {"md": ("plan.md", planner.to_markdown), "json": ("plan.json", planner.to_json), "sarif": ("plan.sarif", planner.to_sarif)}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bio-suite", description="BIO2 baseline checks for code, clusters and hosts, with a plan.md to fix the findings.")
    p.add_argument("--version", action="version", version=f"bio-suite {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    out = argparse.ArgumentParser(add_help=False)
    out.add_argument("-o", "--output", default="plan.md", help="file for the plan; its extension .md, .json or .sarif picks the format; - is stdout (default: plan.md)")
    out.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"], default="high", help="exit with 1 from this severity (default: high)")
    out.add_argument("--ai", action="store_true", help="add suggestions of a local model (BIO_OLLAMA_HOST, BIO_OLLAMA_MODEL)")
    s = sub.add_parser("scan", parents=[out], help="scan code: a folder, file, archive or https git URL")
    s.add_argument("path")
    s.add_argument("--ref", default="", help="branch or tag, for a git URL")
    s = sub.add_parser("cluster", parents=[out], help="scan the cluster this runs in, or the current oc/kubectl login")
    s.add_argument("--name", default="", help="name for in the report")
    s = sub.add_parser("report", parents=[out], help="make a plan from the JSON of rhel10_bio_check.py or openshift_bio_check.py")
    s.add_argument("file", help="the JSON file, or - for stdin")
    s = sub.add_parser("serve", help="start the web GUI")
    s.add_argument("--bind", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--data", default=os.environ.get("BIO_DATA_DIR", "~/.local/share/bio-check-suite"))
    s.add_argument("--no-token", action="store_true", help="no login (loopback only)")
    return p


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    if a.cmd == "serve":
        from .web import serve
        return serve(a.bind, a.port, a.data, a.no_token)
    fmt = "md" if a.output == "-" else Path(a.output).suffix.lstrip(".")
    if fmt not in WRITERS:
        print("ERROR: the output must end in .md, .json or .sarif", file=sys.stderr)
        return 2
    try:
        if a.cmd == "cluster":
            res = cluster.scan(name=a.name)
        elif a.cmd == "report":
            text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8")
            res = cluster.from_report(json.loads(text))
        elif a.path.startswith("https://"):
            with tempfile.TemporaryDirectory(prefix="bio-git-") as tmp:
                commit = gitsource.clone(a.path, a.ref, Path(tmp) / "repo")
                intake = Intake().add_dir(Path(tmp) / "repo")
            res = codescan.scan(intake.result(), gitsource.parse_url(a.path)[1], True)
            res.gaps, res.stats["commit"] = intake.gaps + res.gaps, commit
        else:
            intake = Intake().add_path(a.path)
            files = intake.result()
            files.pop("plan.md", None)          # our own report of last time
            res = codescan.scan(files, Path(a.path).resolve().name, intake.whole_tree)
            res.gaps = intake.gaps + res.gaps
        plan = planner.build(res)
        if a.ai:
            if not advise.configured():
                raise ValueError("--ai needs BIO_OLLAMA_HOST and BIO_OLLAMA_MODEL")
            advise.advise(plan)
        text = WRITERS[fmt][1](plan)
        if a.output == "-":
            sys.stdout.write(text)
        else:
            Path(a.output).write_text(text, encoding="utf-8")
    except (ValueError, OSError, cluster.ClusterError) as exc:       # IntakeError and GitError are ValueErrors
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    counts = ", ".join(f"{n} {s}" for s, n in plan["counts"].items() if n) or "none"
    print(f"{plan['name']}: {len(plan['findings'])} finding(s) ({counts}), {len(plan['steps'])} step(s), "
          f"{len(plan['gaps'])} not checked" + ("" if a.output == "-" else f" -> {a.output}"), file=sys.stderr)
    if a.fail_on == "never":
        return 0
    return int(any(RANK[f["severity"]] <= RANK[a.fail_on] for f in plan["findings"]))
