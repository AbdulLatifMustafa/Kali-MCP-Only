"""MCP-only CLI entrypoint: server | status | approvals | approve | deny | level | pause | resume | estop | reset."""

from __future__ import annotations

import argparse
import json
import sys

from pathlib import Path

from .audit import AuditLogger
from .config import load_config
from .mcp_server import run_stdio_server
from .monitor import run_monitor
from .state import ControlStateStore


def main(argv: list[str] | None = None) -> int:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--config", default=None, help="Path to config.json")

    parser = argparse.ArgumentParser(prog="kali-mcp-only", parents=[parent])
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("server", parents=[parent], help="Run the MCP stdio server (44 tools)")
    p_auto = sub.add_parser("auto", parents=[parent], help="Run live monitor if interactive CMD, else MCP stdio server")
    p_auto.add_argument("--watch", action="append", default=[], help="Extra audit.jsonl file path(s) to tail in monitor mode")
    p_auto.add_argument("--history", type=int, default=10, help="Number of recent events to display in monitor mode")
    p_mon = sub.add_parser("monitor", parents=[parent], help="Live CMD monitor & interactive CLI for all AI <-> MCP calls")
    p_mon.add_argument("--watch", action="append", default=[], help="Extra audit.jsonl file path(s) to tail live")
    p_mon.add_argument("--history", type=int, default=8, help="Number of recent events to display on startup")
    sub.add_parser("status", parents=[parent], help="Print current control state JSON")
    sub.add_parser("approvals", parents=[parent], help="List pending Level 3/4 approval requests")

    p_app = sub.add_parser("approve", parents=[parent], help="Approve a pending request by approval_id")
    p_app.add_argument("approval_id", help="Approval token ID")

    p_deny = sub.add_parser("deny", parents=[parent], help="Deny a pending request by approval_id")
    p_deny.add_argument("approval_id", help="Approval token ID")

    p_lvl = sub.add_parser("level", parents=[parent], help="Set active permission level (1-4)")
    p_lvl.add_argument("permission_level", type=int, choices=[1, 2, 3, 4])

    p_pause = sub.add_parser("pause", parents=[parent], help="Pause automation")
    p_pause.add_argument("--reason", default="Paused via CLI")
    sub.add_parser("resume", parents=[parent], help="Resume paused automation")

    p_estop = sub.add_parser("estop", parents=[parent], help="Trigger Emergency Stop immediately")
    p_estop.add_argument("--reason", default="Emergency stop triggered via CLI")
    sub.add_parser("reset", parents=[parent], help="Manually reset Emergency Stop")

    # v2.0 Zero-LLM offline security CLI commands
    p_scope = sub.add_parser("scope", parents=[parent], help="Inspect scope.json and rendered nftables/netns rules")
    p_scope.add_argument("scope_action", choices=["status", "rules", "netns"], default="status", nargs="?")

    p_scan = sub.add_parser("scan", parents=[parent], help="Run authorized structured scan (Zero-LLM)")
    p_scan.add_argument("--target", required=True, help="Authorized target URL, e.g. http://127.0.0.1:8080")
    p_scan.add_argument("--tools", default="nmap,curl,robots,whatweb,nikto")

    sub.add_parser("findings", parents=[parent], help="List deduplicated findings from SQLite")

    p_ver = sub.add_parser("verify", parents=[parent], help="Verify a finding with negative control + PoC bundle")
    p_ver.add_argument("finding_id")

    p_ret = sub.add_parser("retest", parents=[parent], help="Retest a finding after remediation")
    p_ret.add_argument("finding_id")

    sub.add_parser("graph", parents=[parent], help="Show zero-LLM attack graph correlations")
    sub.add_parser("audit-chain", parents=[parent], help="Verify tamper-evident SHA-256 chain & Ed25519 signatures")
    sub.add_parser("calibrate", parents=[parent], help="Show Brier Score, ECE & fitted calibration temperature")

    p_rep = sub.add_parser("report", parents=[parent], help="Export offline verification report")
    p_rep.add_argument("--format", choices=["md", "html", "json"], default="md")

    # v2.1 Tool Intelligence CLI commands
    p_tools = sub.add_parser("tools", parents=[parent], help="Show full 58-tool engineering catalog + Kali CLI discovery")
    p_tools.add_argument("--category", default=None)
    p_tools.add_argument("--no-vm", action="store_true")

    p_guide = sub.add_parser("guide", parents=[parent], help="Recommend an engineering MCP workflow for any goal")
    p_guide.add_argument("goal")
    p_guide.add_argument("--target", default=None)

    sub.add_parser("brief", parents=[parent], help="Show concise engineering situation brief & next actions")

    # v2.2 AI-Learning Engineering Team CLI commands
    sub.add_parser("team-status", parents=[parent], help="Show tool telemetry, AI lessons & team runs")

    p_trun = sub.add_parser("team-run", parents=[parent], help="Execute full 5-role Engineering Team pipeline")
    p_trun.add_argument("--goal", required=True)
    p_trun.add_argument("--target", default=None)
    p_trun.add_argument("--verify-top-n", type=int, default=2)
    p_trun.add_argument("--format", choices=["md", "html", "json"], default="md")

    p_lrn = sub.add_parser("learn", parents=[parent], help="Record an engineering lesson into AI learning memory")
    p_lrn.add_argument("--topic", required=True)
    p_lrn.add_argument("--lesson", required=True)
    p_lrn.add_argument("--tool", default="")
    p_lrn.add_argument("--workflow", default="general")

    args = parser.parse_args(argv)
    if args.command == "server":
        run_stdio_server(args.config)
        return 0

    if args.command == "auto":
        if sys.stdin.isatty() and sys.stdout.isatty():
            cfg = load_config(args.config)
            store = ControlStateStore(cfg.state_file, cfg.default_permission_level)
            audit = AuditLogger(cfg.audit_log_file, cfg.audit_max_bytes, cfg.audit_backup_count)
            return run_monitor(cfg, store, audit, extra_logs=[Path(p) for p in args.watch], history=args.history)
        run_stdio_server(args.config)
        return 0

    cfg = load_config(args.config)
    store = ControlStateStore(cfg.state_file, cfg.default_permission_level)
    audit = AuditLogger(cfg.audit_log_file, cfg.audit_max_bytes, cfg.audit_backup_count)

    if args.command == "monitor":
        extra = [Path(p) for p in args.watch]
        return run_monitor(cfg, store, audit, extra_logs=extra, history=args.history)

    if args.command == "status":
        print(store.read().model_dump_json(indent=2))
        return 0

    if args.command == "approvals":
        st = store.read()
        pending = [a.model_dump() for a in st.pending_approvals.values() if a.status == "pending"]
        print(json.dumps({"pending_count": len(pending), "pending": pending}, indent=2, ensure_ascii=False))
        return 0

    if args.command in ("approve", "deny"):
        approve = args.command == "approve"
        req = store.decide_approval(args.approval_id, approve=approve, decided_by="cli")
        audit.log(
            tool_name=f"cli_{args.command}",
            target_vm=cfg.vm_name or cfg.vm_uuid,
            permission_level=req.permission_level,
            approval_status="human_approved" if approve else "denied",
            parameters={"approval_id": args.approval_id, "requested_tool": req.tool_name},
            result=req.status,
            event_type="approval",
        )
        print(json.dumps({"ok": True, "approval": req.model_dump()}, indent=2, ensure_ascii=False))
        return 0

    if args.command == "level":
        st = store.set_permission_level(args.permission_level, changed_by="cli")
        audit.log(
            tool_name="cli_set_level",
            target_vm=cfg.vm_name or cfg.vm_uuid,
            permission_level=st.permission_level,
            approval_status="human_approved",
            parameters={"level": args.permission_level},
            result="ok",
            event_type="control",
        )
        print(json.dumps({"ok": True, "permission_level": st.permission_level}))
        return 0

    if args.command == "pause":
        st = store.set_paused(True, reason=args.reason, changed_by="cli")
        print(json.dumps({"ok": True, "paused": st.paused, "reason": st.pause_reason}))
        return 0

    if args.command == "resume":
        st = store.set_paused(False, changed_by="cli")
        print(json.dumps({"ok": True, "paused": st.paused}))
        return 0

    if args.command == "estop":
        st = store.trigger_emergency_stop(reason=args.reason, triggered_by="cli")
        audit.log(
            tool_name="kali_emergency_stop",
            target_vm=cfg.vm_name or cfg.vm_uuid,
            permission_level=1,
            approval_status="auto_approved",
            parameters={"reason": args.reason, "triggered_by": "cli"},
            result="emergency_stop_engaged",
            event_type="emergency_stop",
        )
        print(json.dumps({"ok": True, "emergency_stop": st.emergency_stop, "at": st.emergency_stop_at}))
        return 0

    if args.command == "reset":
        st = store.reset_emergency_stop(reset_by="cli")
        audit.log(
            tool_name="cli_manual_reset",
            target_vm=cfg.vm_name or cfg.vm_uuid,
            permission_level=1,
            approval_status="human_approved",
            parameters={},
            result="reset_ok",
            event_type="control",
        )
        print(json.dumps({"ok": True, "emergency_stop": st.emergency_stop, "paused": st.paused}))
        return 0

    if args.command in ("scope", "scan", "findings", "verify", "retest", "graph", "audit-chain", "calibrate", "report", "tools", "guide", "brief", "team-status", "team-run", "learn"):
        from .reporting.report_builder import build_report
        from .session_manager import SessionManager

        mgr = SessionManager(cfg, state_store=store, audit=audit)
        try:
            if args.command == "scope":
                if args.scope_action == "rules":
                    print(mgr.scope.render_nftables_rules())
                elif args.scope_action == "netns":
                    print(mgr.scope.render_namespace_wrapper())
                else:
                    print(json.dumps(mgr.scope.status(), indent=2, ensure_ascii=False))
            elif args.command == "scan":
                tlist = [t.strip() for t in args.tools.split(",") if t.strip()]
                print(json.dumps(mgr.pipeline.run_parsed_scan(args.target, tools=tlist), indent=2, ensure_ascii=False))
            elif args.command == "findings":
                print(json.dumps({"findings": mgr.security_db.list_findings(), "summary": mgr.security_db.summary_stats()}, indent=2, ensure_ascii=False))
            elif args.command == "verify":
                print(json.dumps(mgr.pipeline.verify_finding(args.finding_id), indent=2, ensure_ascii=False))
            elif args.command == "retest":
                print(json.dumps(mgr.pipeline.retest_finding(args.finding_id), indent=2, ensure_ascii=False))
            elif args.command == "graph":
                print(json.dumps({"edges": mgr.security_db.list_attack_edges()}, indent=2, ensure_ascii=False))
            elif args.command == "audit-chain":
                from .evidence.signer import verify_manifest_signature

                res = mgr.security_db.verify_evidence_chain()
                sig_checks = []
                bundles_root = cfg.data_path / "poc_bundles"
                keys_dir = cfg.data_path / "keys"
                if bundles_root.is_dir():
                    for mf in sorted(bundles_root.rglob("PROOF_CHAIN.json")):
                        sf = mf.parent / "signature.json"
                        if not sf.is_file():
                            sig_checks.append({"bundle": mf.parent.name, "ok": False, "reason": "missing_signature"})
                            continue
                        ok, msg = verify_manifest_signature(
                            json.loads(mf.read_text(encoding="utf-8")),
                            json.loads(sf.read_text(encoding="utf-8")),
                            keys_dir,
                        )
                        sig_checks.append({"bundle": mf.parent.name, "ok": ok, "reason": msg})
                res["ed25519_signatures"] = sig_checks
                res["all_ok"] = res["integrity_ok"] and all(s["ok"] for s in sig_checks)
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0 if res["all_ok"] else 2
            elif args.command == "calibrate":
                print(json.dumps(mgr.security_db.get_calibration_stats(), indent=2, ensure_ascii=False))
            elif args.command == "report":
                print(json.dumps(build_report(mgr.security_db, cfg.data_path / "reports", fmt=args.format), indent=2, ensure_ascii=False))
            elif args.command == "tools":
                print(json.dumps(mgr.advisor.get_catalog(category=args.category, include_vm_tools=not args.no_vm), indent=2, ensure_ascii=False))
            elif args.command == "guide":
                print(json.dumps(mgr.advisor.recommend_workflow(args.goal, target_url=args.target), indent=2, ensure_ascii=False))
            elif args.command == "brief":
                print(json.dumps(mgr.advisor.engineering_brief(), indent=2, ensure_ascii=False))
            elif args.command == "team-status":
                print(json.dumps(mgr.team.status(), indent=2, ensure_ascii=False))
            elif args.command == "team-run":
                print(json.dumps(mgr.team.run_team_workflow(
                    goal=args.goal,
                    target_url=args.target,
                    verify_top_n=args.verify_top_n,
                    export_format=args.format,
                ), indent=2, ensure_ascii=False))
            elif args.command == "learn":
                print(json.dumps(mgr.team.learn_feedback(
                    topic=args.topic,
                    lesson=args.lesson,
                    tool_name=args.tool,
                    workflow_type=args.workflow,
                    source="cli",
                ), indent=2, ensure_ascii=False))
        finally:
            mgr.close()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
