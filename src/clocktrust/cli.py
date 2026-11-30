"""Command-line contract: 0 pass, 1 policy gate, 2 invalid input/I/O."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import RULES, SEVERITY, audit, regression
from .model import InputError, load_json, parse_policy, parse_snapshot, timestamp


def sarif(report):
    results = []
    for f in report["findings"]:
        entry = {"ruleId": f["rule"], "level": "error" if SEVERITY[f["severity"]] >= 3 else "warning",
                 "message": {"text": f["message"]}, "properties": {"severity": f["severity"], "host": f["host"], "source": f["source"]}}
        if f["host"]:
            entry["locations"] = [{"logicalLocations": [{"name": f["host"], "kind": "resource"}]}]
        results.append(entry)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ClockTrust Guard", "version": __version__,
                     "rules": [{"id": rid, "shortDescription": {"text": title}} for rid, (_, title) in RULES.items()]}}, "results": results}]}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="clocktrust", description="Offline temporal trust audit")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in ("audit", "compare"):
        p = sub.add_parser(cmd)
        p.add_argument("--policy", required=True)
        p.add_argument("--snapshot", required=True)
        p.add_argument("--as-of", required=True, help="Explicit trusted UTC time, e.g. 2026-01-01T12:00:00Z")
        p.add_argument("--fail-on", choices=tuple(SEVERITY)+("none",), default="high")
        p.add_argument("--format", choices=("json", "sarif") if cmd == "audit" else ("json",), default="json")
        p.add_argument("--output", help="New output file; never overwrite existing files")
        if cmd == "compare":
            p.add_argument("--baseline", required=True)
            p.add_argument("--baseline-as-of", required=True)
            p.add_argument("--new-only", action="store_true", help="Gate new findings only (current snapshot freshness still enforced)")
    args = parser.parse_args(argv)
    try:
        policy = parse_policy(load_json(args.policy))
        snapshot = parse_snapshot(load_json(args.snapshot))
        report = audit(policy, snapshot, timestamp(args.as_of, "as_of"))
        gate = report["findings"]
        if args.command == "compare":
            baseline = parse_snapshot(load_json(args.baseline))
            base_time = timestamp(args.baseline_as_of, "baseline_as_of")
            if base_time > timestamp(args.as_of) or baseline.observed_at > snapshot.observed_at:
                raise InputError("baseline must not be later than current evaluation or observation")
            old = audit(policy, baseline, base_time)
            if any(f["rule"] in ("CT001", "CT002") for f in old["findings"]):
                raise InputError("baseline must be fresh at baseline-as-of")
            delta = regression(old, report)
            report["regression"] = delta
            if args.new_only:
                gate = delta["new"] + [f for f in gate if f["rule"] in ("CT001", "CT002")]
        payload = json.dumps(sarif(report) if args.format == "sarif" else report, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
        if args.output:
            with Path(args.output).open("x", encoding="utf-8", newline="\n") as file:
                file.write(payload)
        else:
            sys.stdout.write(payload)
        return int(args.fail_on != "none" and any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on] for f in gate))
    except (InputError, OSError):
        # Fixed I/O message prevents arbitrary paths or source data from leaking.
        exc = sys.exc_info()[1]
        print(f"clocktrust: {exc if isinstance(exc, InputError) else 'output or input I/O failure'}", file=sys.stderr)
        return 2
