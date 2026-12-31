import argparse
import json
from pathlib import Path

from agentgate.scanner import finding_dict, scan_repo


def main() -> int:
    parser = argparse.ArgumentParser(description="Find risky AI agent GitHub Actions workflows.")
    parser.add_argument("path", nargs="?", default=".", help="Repository root (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()
    findings = scan_repo(Path(args.path).resolve())
    if args.json:
        print(json.dumps([finding_dict(item) for item in findings], indent=2))
    elif not findings:
        print("AgentGate: no matching risky workflow patterns found.")
    else:
        for item in findings:
            print(f"{item.risk.upper()} {item.workflow}:{item.line}: {item.evidence}")
            print(f"  Fix: {item.suggestion}")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
