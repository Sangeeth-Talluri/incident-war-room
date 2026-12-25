from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .adapters import ADAPTER_CATALOG, build_adapters
from .config import load_config
from .connectors import PARSERS, FileConnector, default_mock_connectors
from .core import ActionGate, AuditLog, Commander, IncidentInput
from .graph import KnowledgeGraph
from .pipeline import run_pipeline


def _print_trace(result):
    print("\n=== AGENT TRACE ===")
    for span in result["agents"]["trace"]:
        print(f"stage {span['stage']}  {span['agent']:<14} {span['status']:<9} "
              f"{span['duration_ms']:>7.1f}ms  {span['summary']}")
    print(f"\nSuggested action: {result['report']['suggested_action']}")
    print(f"Comms draft: {result['comms_draft']}")
    print(f"Audit valid: {result['audit_valid']}  total {result['duration_ms']}ms")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="war-room", description="Multi-agent incident war room")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("analyze", help="Analyze incident telemetry JSON"); p.add_argument("file")
    p.add_argument("--audit", default="audit.jsonl"); p.add_argument("--propose", action="store_true")
    p = sub.add_parser("trigger", help="Run full multi-agent pipeline from a trigger payload file")
    p.add_argument("file"); p.add_argument("--source", default="pagerduty", choices=list(PARSERS))
    p.add_argument("--graph", default="examples/graph.json"); p.add_argument("--telemetry", default="examples/telemetry.json")
    p.add_argument("--audit", default="audit.jsonl"); p.add_argument("--approve-by", default=None)
    p.add_argument("--config", default=None); p.add_argument("--trace", action="store_true")
    p = sub.add_parser("demo", help="PagerDuty sample -> 11 agents -> gated rollback")
    p.add_argument("--audit", default="audit.jsonl"); p.add_argument("--approve-by", default=None)
    p.add_argument("--config", default=None)
    p = sub.add_parser("blast", help="Blast radius from knowledge graph")
    p.add_argument("service"); p.add_argument("--graph", default="examples/graph.json")
    p = sub.add_parser("agents", help="List the specialist agent roster")
    p = sub.add_parser("adapters", help="List cloud adapter catalog")
    p = sub.add_parser("serve", help="Production webhook server (stdlib only)")
    p.add_argument("--port", type=int, default=None); p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--graph", default=None); p.add_argument("--audit", default="audit.jsonl")
    p.add_argument("--config", default=None)
    p = sub.add_parser("audit-verify", help="Verify hash-chained audit log"); p.add_argument("file")
    p = sub.add_parser("scenarios", help="Real-world scenario library + alarm simulator")
    scen_sub = p.add_subparsers(dest="scenarios_command", required=True)
    sp = scen_sub.add_parser("list", help="List built-in scenarios"); sp.add_argument("--json", action="store_true")
    sp = scen_sub.add_parser("run", help="Fire a simulated alarm for one scenario")
    sp.add_argument("id"); sp.add_argument("--source", default="pagerduty",
                    choices=["pagerduty", "generic", "slack", "teams"])
    sp.add_argument("--audit", default="audit.jsonl"); sp.add_argument("--json", action="store_true")
    sp = scen_sub.add_parser("run-all", help="Run every built-in scenario, pass/fail summary")
    sp.add_argument("--source", default="pagerduty",
                    choices=["pagerduty", "generic", "slack", "teams"])
    sp.add_argument("--audit", default="audit.jsonl"); sp.add_argument("--json", action="store_true")
    p = sub.add_parser("alarm", help="Alarm test / webhook replay")
    alarm_sub = p.add_subparsers(dest="alarm_command", required=True)
    for name in ("test", "replay"):
        ap = alarm_sub.add_parser(name, help=f"{name} an alarm payload or scenario")
        ap.add_argument("--scenario", default=None)
        ap.add_argument("--source", default="pagerduty",
                        choices=["pagerduty", "generic", "slack", "teams"])
        ap.add_argument("--file", default=None, help="webhook payload JSON file")
        ap.add_argument("--telemetry", default=None, help="telemetry JSON file")
        ap.add_argument("--audit", default="audit.jsonl")
        ap.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.command in ("scenarios", "alarm"):
        from .scenarios import (BUILTIN_SCENARIOS, ScenarioRegistry,
                                run_alarm_test, run_scenario)
        registry = ScenarioRegistry()
        if args.command == "scenarios" and args.scenarios_command == "list":
            if args.json:
                print(json.dumps([s.to_dict(full=False) for s in BUILTIN_SCENARIOS], indent=2))
            else:
                for s in BUILTIN_SCENARIOS:
                    print(f"{s.id:<22} {s.service:<14} {s.title}  tags={','.join(s.tags)}")
            return 0
        if args.command == "scenarios" and args.scenarios_command == "run-all":
            results = []
            for s in BUILTIN_SCENARIOS:
                out = run_scenario(s, source=args.source, audit_path=args.audit)
                ev = out["evaluation"]; results.append(
                    {"scenario_id": s.id, "pass": ev["pass"],
                     "groundedness_pct": ev["root_cause"]["groundedness_pct"],
                     "hypothesis": ev["root_cause"]["hypothesis"]
                     or ev["root_cause"]["leading_hypothesis"],
                     "suggested_action": ev["suggested_action"]})
                if not args.json:
                    print(f"{'PASS' if ev['pass'] else 'FAIL'}  {s.id:<22} "
                          f"groundedness={ev['root_cause']['groundedness_pct']}%  "
                          f"{results[-1]['hypothesis']}")
            passed = sum(r["pass"] for r in results)
            if args.json:
                print(json.dumps({"passed": passed, "total": len(results),
                                  "results": results}, indent=2))
            else:
                print(f"\n{passed}/{len(results)} scenarios passed")
            return 0 if passed == len(results) else 1
        # scenarios run / alarm test / alarm replay
        scenario_id = args.id if args.command == "scenarios" else args.scenario
        scenario = registry.get(scenario_id) if scenario_id else None
        if scenario_id and scenario is None:
            print(json.dumps({"error": f"unknown scenario {scenario_id}"})); return 2
        payload = telemetry = None
        if args.command == "alarm" and args.file:
            payload = json.loads(Path(args.file).read_text())
        if args.command == "alarm" and args.telemetry:
            telemetry = json.loads(Path(args.telemetry).read_text())
            telemetry = telemetry.get(scenario.service, telemetry) if scenario else telemetry
        try:
            out = run_alarm_test(source=args.source, scenario=scenario,
                                 payload=payload, telemetry=telemetry,
                                 audit_path=args.audit)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)})); return 2
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            ev = out.get("evaluation")
            if ev:
                print(f"{'PASS' if ev['pass'] else 'FAIL'}  {scenario_id} via {args.source}")
                for c in ev["checks"]:
                    print(f"  {'ok ' if c['pass'] else 'BAD'} {c['check']}: {c['detail']}")
            print(out["result"]["report"]["root_cause"]["statement"])
            _print_trace(out["result"])
        ev = out.get("evaluation")
        return 0 if (ev is None or ev["pass"]) else 1
    if args.command == "agents":
        from .agents import DEFAULT_WORKFLOW, default_agents
        roster = {a.name: a for a in default_agents()}
        for stage, names in enumerate(DEFAULT_WORKFLOW):
            for name in names:
                a = roster[name]
                print(f"stage {stage}  {name:<14} {a.role}  capabilities={list(a.capabilities)}")
        return 0
    if args.command == "adapters":
        for name, meta in sorted(ADAPTER_CATALOG.items()):
            print(f"{name:<26} cloud={meta['cloud']:<8} kind={meta['kind']:<8} {meta['provides']}")
        return 0
    if args.command == "audit-verify":
        ok = AuditLog(args.file).verify(); print(json.dumps({"audit_file": args.file, "valid": ok}))
        return 0 if ok else 1
    if args.command == "serve":
        from .server import serve
        config = load_config(args.config)
        serve(args.port or int(config["server"]["port"]), args.graph, args.audit,
              config=config, host=args.host)
        return 0
    if args.command == "blast":
        graph = KnowledgeGraph.from_dict(json.loads(Path(args.graph).read_text()))
        print(json.dumps(graph.context_for(args.service), indent=2)); return 0
    if args.command in ("trigger", "demo"):
        config = load_config(getattr(args, "config", None))
        payload_file = "examples/pagerduty-webhook.json" if args.command == "demo" else args.file
        source = "pagerduty" if args.command == "demo" else args.source
        graph_file = "examples/graph.json" if args.command == "demo" else args.graph
        telemetry = "examples/telemetry.json" if args.command == "demo" else args.telemetry
        trigger = PARSERS[source](json.loads(Path(payload_file).read_text()))
        graph = KnowledgeGraph.from_dict(json.loads(Path(graph_file).read_text())) if Path(graph_file).exists() else None
        connectors = build_adapters(config)
        if not connectors:
            connectors = [FileConnector("file-telemetry", telemetry)] if Path(telemetry).exists() else default_mock_connectors()
        result = run_pipeline(trigger, graph=graph, connectors=connectors,
                              audit_path=args.audit, approve_by=args.approve_by, config=config)
        print(json.dumps(result, indent=2))
        _print_trace(result)
        return 0
    data = json.loads(Path(args.file).read_text()); incident = IncidentInput.from_dict(data)
    report = Commander().run(incident); audit = AuditLog(args.audit)
    audit.append("incident_analyzed", {"service": incident.service, "findings": len(report["findings"]),
                                       "suggested_action": report["suggested_action"]})
    if args.propose and report["suggested_action"].startswith("propose_"):
        gate = ActionGate(audit); action_id = gate.propose(report["suggested_action"], report["summary"])
        report["gated_action"] = {"id": action_id, "status": "pending_human_approval"}
    print(json.dumps(report, indent=2)); return 0


if __name__ == "__main__":
    sys.exit(main())
