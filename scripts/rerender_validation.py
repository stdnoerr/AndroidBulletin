"""Re-parse and re-render an existing validation JSON without re-calling the LLM.

Used after improving ``parse_findings`` in validate_corpus.py.
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from validate_corpus import parse_findings, render_markdown


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_json")
    args = ap.parse_args()

    p = Path(args.input_json)
    data = json.loads(p.read_text())

    for r in data["results"]:
        for label in ("with_corpus", "without_corpus"):
            if label not in r:
                continue
            raw = r[label].get("raw", "")
            r[label]["findings"] = parse_findings(raw)

    out_md = p.with_suffix(".md")
    render_markdown(data["results"], out_md)
    out_json_v2 = p.with_name(p.stem + "_reparsed.json")
    out_json_v2.write_text(json.dumps(data, indent=2))
    print(f"re-parsed → {out_md} and {out_json_v2}")


if __name__ == "__main__":
    main()
