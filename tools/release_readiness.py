#!/usr/bin/env python3
"""Erzeugt den maschinellen P37-Release-Readiness-Bericht.

Beispiel:
    python tools/release_readiness.py --test-log /tmp/opencode/p36-final2.log

Es werden nur vorhandene Dateien geprüft. Es findet kein Scan, kein Deployment
und keine Produktivprüfung statt.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from soc.release_readiness import evaluate, render_markdown  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT,
                        help="Repository-Wurzel (Standard: dieses Repo)")
    parser.add_argument("--test-log", type=Path, default=None,
                        help="Echtes pytest-Protokoll als Nachweis")
    parser.add_argument("--json-output", type=Path, default=ROOT / "RELEASE_READINESS.json")
    parser.add_argument("--markdown-output", type=Path, default=ROOT / "RELEASE_READINESS.md")
    args = parser.parse_args()

    report = evaluate(root=args.root, test_log=args.test_log)
    args.json_output.parent.mkdir(parents=True, exist_ok=True)
    args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
    args.json_output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.markdown_output.write_text(render_markdown(report), encoding="utf-8")

    print(json.dumps({
        "json": str(args.json_output),
        "markdown": str(args.markdown_output),
        "summary": report["summary"],
        "release_ready": report["release_ready"],
        "decision": report["release_decision"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
