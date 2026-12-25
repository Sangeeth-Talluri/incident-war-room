from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import ActionGate, AuditLog, Commander, IncidentInput


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="war-room", description="Incident war room CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze incident telemetry JSON")
    p_analyze.add_argument("file")
    p_analyze.add_argument("--audit", default="audit.jsonl")
    p_analyze.add_argument("--propose", action="store_true",
                           help="Propose suggested action through the human gate")

    p_verify = sub.add_parser("audit-verify", help="Verify hash-chained audit log")
    p_verify.add_argument("file")

    args = parser.parse_args(argv)

    if args.command == "audit-verify":
        ok = AuditLog(args.file).verify()
        print(json.dumps({"audit_file": args.file, "valid": ok}))
        return 0 if ok else 1

    data = json.loads(Path(args.file).read_text())
    incident = IncidentInput.from_dict(data)
    report = Commander().run(incident)
    audit = AuditLog(args.audit)
    audit.append("incident_analyzed", {"service": incident.service,
                                       "findings": len(report["findings"]),
                                       "suggested_action": report["suggested_action"]})
    if args.propose and report["suggested_action"].startswith("propose_"):
        gate = ActionGate(audit)
        action_id = gate.propose(report["suggested_action"], report["summary"])
        report["gated_action"] = {"id": action_id, "status": "pending_human_approval"}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
