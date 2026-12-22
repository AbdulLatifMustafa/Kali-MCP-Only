"""SQLite WAL security database with tamper-evident SHA-256 evidence hash chain."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..core.base import BaseSQLiteRepository
from ..core.helpers import sha256_text as _sha256_text
from ..core.helpers import utc_now_iso as _now_iso

GENESIS_HASH = "0" * 64


_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    authorized_by TEXT DEFAULT '',
    scope_sha256 TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL,
    ip TEXT DEFAULT '',
    port INTEGER DEFAULT 80,
    scheme TEXT DEFAULT 'http',
    env_fingerprint TEXT DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    obs_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    scan_run_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_version TEXT DEFAULT '',
    normalized_json TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_target ON observations(target_id, tool_name);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    fingerprint_key TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    cwe TEXT DEFAULT '',
    owasp TEXT DEFAULT '',
    mitre TEXT DEFAULT '',
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence_score REAL NOT NULL DEFAULT 0.35,
    confidence_breakdown_json TEXT DEFAULT '[]',
    risk_score REAL NOT NULL DEFAULT 0.0,
    tools_seen_json TEXT NOT NULL DEFAULT '[]',
    repro_command TEXT DEFAULT '',
    details_json TEXT DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    verified_at TEXT,
    remediated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target_status ON findings(target_id, status);

CREATE TABLE IF NOT EXISTS verification_runs (
    run_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    baseline_digest TEXT DEFAULT '',
    probe_digest TEXT DEFAULT '',
    control_digest TEXT DEFAULT '',
    diff_score REAL DEFAULT 0.0,
    latency_zscore REAL DEFAULT 0.0,
    repro_ok INTEGER DEFAULT 0,
    fresh_context INTEGER DEFAULT 1,
    verdict TEXT NOT NULL,
    notes TEXT DEFAULT '',
    ran_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    file_path TEXT DEFAULT '',
    sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    meta_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ev_finding ON evidence_chain(finding_id);

CREATE TABLE IF NOT EXISTS baseline_stats (
    stat_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sample_count INTEGER NOT NULL,
    median_ms REAL NOT NULL,
    mad_ms REAL NOT NULL,
    mean_ms REAL NOT NULL,
    stddev_ms REAL NOT NULL,
    status_mode INTEGER NOT NULL,
    norm_body_sha256 TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(target_id, path)
);

CREATE TABLE IF NOT EXISTS counter_evidence (
    ce_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS defense_rules (
    rule_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL UNIQUE,
    sigma_yaml TEXT DEFAULT '',
    suricata_rule TEXT DEFAULT '',
    hardening_snippet TEXT DEFAULT '',
    retest_command TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_edges (
    edge_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    src_node TEXT NOT NULL,
    dst_node TEXT NOT NULL,
    relation TEXT NOT NULL,
    weight REAL NOT NULL DEFAULT 1.0,
    explanation TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(target_id, src_node, dst_node, relation)
);

CREATE TABLE IF NOT EXISTS ai_lessons (
    lesson_id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    workflow_type TEXT NOT NULL DEFAULT 'general',
    tool_name TEXT DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'success',
    lesson_text TEXT NOT NULL,
    confidence_boost REAL NOT NULL DEFAULT 0.1,
    source TEXT NOT NULL DEFAULT 'ai',
    uses_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_metrics (
    tool_name TEXT PRIMARY KEY,
    calls INTEGER NOT NULL DEFAULT 0,
    successes INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    total_ms REAL NOT NULL DEFAULT 0.0,
    last_used TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS team_runs (
    run_id TEXT PRIMARY KEY,
    goal TEXT NOT NULL,
    target_url TEXT DEFAULT '',
    status TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    lessons_applied_json TEXT DEFAULT '[]',
    summary_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS calibration_outcomes (
    cal_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    predicted_prob REAL NOT NULL,
    actual_outcome INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'verifier',
    recorded_at TEXT NOT NULL
);
"""


class SecurityDB(BaseSQLiteRepository):
    """Thread-safe SQLite WAL database powering proof-driven security analysis without LLMs."""

    def __init__(self, db_path: str | Path) -> None:
        super().__init__(db_path, _SCHEMA_SQL)

    def prune_old_observations(self, max_age_days: int = 30) -> int:
        """Delete stale raw observations older than max_age_days (never touches evidence_chain)."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(max_age_days)))).isoformat()
        with self.tx() as conn:
            cur = conn.execute("DELETE FROM observations WHERE observed_at < ?", (cutoff,))
            return int(cur.rowcount or 0)

    def vacuum(self) -> None:
        """Compact SQLite database file after pruning."""
        with self._lock:
            self._conn.execute("VACUUM")

    def ensure_engagement(self, engagement_id: str, authorized_by: str = "", scope_sha256: str = "") -> str:
        eid = engagement_id or "default-lab"
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO engagements (engagement_id, authorized_by, scope_sha256, started_at) VALUES (?,?,?,?)",
                (eid, authorized_by, scope_sha256, _now_iso()),
            )
            self._conn.commit()
        return eid

    def upsert_target(self, engagement_id: str, url: str, host: str, port: int, scheme: str = "http", ip: str = "") -> str:
        tid = "tgt_" + _sha256_text(url.rstrip("/").lower())[:12]
        now = _now_iso()
        with self._lock:
            row = self._conn.execute("SELECT target_id FROM targets WHERE url=?", (url.rstrip("/"),)).fetchone()
            if row:
                tid = row["target_id"]
                self._conn.execute(
                    "UPDATE targets SET last_seen=?, ip=COALESCE(NULLIF(?,''), ip) WHERE target_id=?",
                    (now, ip, tid),
                )
            else:
                self._conn.execute(
                    "INSERT INTO targets (target_id, engagement_id, url, host, ip, port, scheme, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (tid, engagement_id, url.rstrip("/"), host, ip, int(port), scheme, now, now),
                )
            self._conn.commit()
        return tid

    def record_observation(
        self,
        target_id: str,
        scan_run_id: str,
        tool_name: str,
        normalized: dict[str, Any],
        raw_output: str,
        tool_version: str = "",
    ) -> str:
        oid = f"obs_{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                "INSERT INTO observations (obs_id, target_id, scan_run_id, tool_name, tool_version, normalized_json, raw_sha256, observed_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (oid, target_id, scan_run_id, tool_name, tool_version, json.dumps(normalized, ensure_ascii=False), _sha256_text(raw_output), _now_iso()),
            )
            self._conn.commit()
        return oid

    def upsert_finding(
        self,
        *,
        target_id: str,
        fingerprint_key: str,
        category: str,
        title: str,
        severity: str,
        source_tool: str,
        cwe: str = "",
        owasp: str = "",
        mitre: str = "",
        repro_command: str = "",
        details: dict[str, Any] | None = None,
    ) -> tuple[str, bool]:
        """Insert or update a deduplicated finding. Returns (finding_id, is_new)."""
        now = _now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT finding_id, tools_seen_json, status FROM findings WHERE fingerprint_key=?",
                (fingerprint_key,),
            ).fetchone()
            if row:
                fid = row["finding_id"]
                tools = json.loads(row["tools_seen_json"] or "[]")
                if source_tool and source_tool not in tools:
                    tools.append(source_tool)
                # Preserve stronger states; re-open REMEDIATED only via drift/retest
                self._conn.execute(
                    "UPDATE findings SET tools_seen_json=?, last_seen=?, details_json=?, repro_command=COALESCE(NULLIF(?,''), repro_command) "
                    "WHERE finding_id=?",
                    (json.dumps(tools), now, json.dumps(details or {}, ensure_ascii=False), repro_command, fid),
                )
                self._conn.commit()
                return fid, False

            fid = "fnd_" + _sha256_text(fingerprint_key)[:10]
            tools = [source_tool] if source_tool else []
            self._conn.execute(
                "INSERT INTO findings (finding_id, target_id, fingerprint_key, category, cwe, owasp, mitre, title, severity, status, "
                "tools_seen_json, repro_command, details_json, first_seen, last_seen) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    fid, target_id, fingerprint_key, category, cwe, owasp, mitre,
                    title, severity.upper(), "OBSERVED" if tools else "HYPOTHESIS",
                    json.dumps(tools), repro_command, json.dumps(details or {}, ensure_ascii=False),
                    now, now,
                ),
            )
            self._conn.commit()
            return fid, True

    def update_finding_state(
        self,
        finding_id: str,
        *,
        status: str,
        confidence_score: float,
        breakdown: list[str],
        risk_score: float | None = None,
    ) -> None:
        now = _now_iso()
        with self._lock:
            verified_at = now if status == "VERIFIED" else None
            remediated_at = now if status == "REMEDIATED" else None
            self._conn.execute(
                "UPDATE findings SET status=?, confidence_score=?, confidence_breakdown_json=?, "
                "risk_score=COALESCE(?, risk_score), last_seen=?, "
                "verified_at=COALESCE(?, verified_at), remediated_at=COALESCE(?, remediated_at) "
                "WHERE finding_id=?",
                (status, round(float(confidence_score), 4), json.dumps(breakdown, ensure_ascii=False), risk_score, now, verified_at, remediated_at, finding_id),
            )
            self._conn.commit()

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        return self._row_to_finding(row) if row else None

    def list_findings(
        self,
        *,
        target_id: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        min_confidence: float = 0.0,
    ) -> list[dict[str, Any]]:
        clauses = ["confidence_score >= ?"]
        args: list[Any] = [float(min_confidence)]
        if target_id:
            clauses.append("target_id = ?")
            args.append(target_id)
        if status:
            clauses.append("status = ?")
            args.append(status.upper())
        if severity:
            clauses.append("severity = ?")
            args.append(severity.upper())
        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)} ORDER BY risk_score DESC, confidence_score DESC"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._row_to_finding(r) for r in rows]

    @staticmethod
    def _row_to_finding(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "finding_id": r["finding_id"],
            "target_id": r["target_id"],
            "fingerprint_key": r["fingerprint_key"],
            "category": r["category"],
            "cwe": r["cwe"],
            "owasp": r["owasp"],
            "mitre": r["mitre"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "confidence_score": r["confidence_score"],
            "confidence_breakdown": json.loads(r["confidence_breakdown_json"] or "[]"),
            "risk_score": r["risk_score"],
            "tools_seen": json.loads(r["tools_seen_json"] or "[]"),
            "repro_command": r["repro_command"],
            "details": json.loads(r["details_json"] or "{}"),
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "verified_at": r["verified_at"],
            "remediated_at": r["remediated_at"],
        }

    def record_verification_run(self, finding_id: str, **kwargs: Any) -> str:
        rid = f"ver_{uuid.uuid4().hex[:10]}"
        with self._lock:
            self._conn.execute(
                "INSERT INTO verification_runs (run_id, finding_id, baseline_digest, probe_digest, control_digest, "
                "diff_score, latency_zscore, repro_ok, fresh_context, verdict, notes, ran_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    rid, finding_id,
                    kwargs.get("baseline_digest", ""), kwargs.get("probe_digest", ""), kwargs.get("control_digest", ""),
                    float(kwargs.get("diff_score", 0.0)), float(kwargs.get("latency_zscore", 0.0)),
                    1 if kwargs.get("repro_ok") else 0, 1 if kwargs.get("fresh_context", True) else 0,
                    kwargs.get("verdict", "UNCONFIRMED"), kwargs.get("notes", ""), _now_iso(),
                ),
            )
            self._conn.commit()
        return rid

    def append_evidence(
        self,
        finding_id: str,
        kind: str,
        sha256: str,
        file_path: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a tamper-evident node linked to the previous chain_hash."""
        now = _now_iso()
        with self._lock:
            prev_row = self._conn.execute("SELECT chain_hash FROM evidence_chain ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = prev_row["chain_hash"] if prev_row else GENESIS_HASH
            chain_hash = _sha256_text(f"{prev_hash}|{finding_id}|{kind}|{sha256}|{now}")
            cur = self._conn.execute(
                "INSERT INTO evidence_chain (finding_id, kind, file_path, sha256, prev_hash, chain_hash, meta_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (finding_id, kind, file_path, sha256, prev_hash, chain_hash, json.dumps(meta or {}, ensure_ascii=False), now),
            )
            self._conn.commit()
            return {"seq": cur.lastrowid, "finding_id": finding_id, "kind": kind, "sha256": sha256, "prev_hash": prev_hash, "chain_hash": chain_hash, "created_at": now}

    def get_evidence_for_finding(self, finding_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM evidence_chain WHERE finding_id=? ORDER BY seq ASC", (finding_id,)).fetchall()
        return [dict(r) for r in rows]

    def verify_evidence_chain(self) -> dict[str, Any]:
        """Mathematically verify the entire hash chain against tampering."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM evidence_chain ORDER BY seq ASC").fetchall()
        prev = GENESIS_HASH
        broken_at: int | None = None
        missing_files: list[str] = []
        for r in rows:
            if r["prev_hash"] != prev:
                broken_at = r["seq"]
                break
            expected = _sha256_text(f"{prev}|{r['finding_id']}|{r['kind']}|{r['sha256']}|{r['created_at']}")
            if r["chain_hash"] != expected:
                broken_at = r["seq"]
                break
            fp = r["file_path"]
            if fp and Path(fp).is_file():
                actual_file_hash = hashlib.sha256(Path(fp).read_bytes()).hexdigest()
                if actual_file_hash != r["sha256"]:
                    broken_at = r["seq"]
                    break
            elif fp:
                missing_files.append(fp)
            prev = r["chain_hash"]
        return {
            "total_links": len(rows),
            "integrity_ok": broken_at is None and not missing_files,
            "broken_at_seq": broken_at,
            "missing_files": missing_files,
            "head_hash": prev,
        }

    def record_counter_evidence(self, finding_id: str, reason_code: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO counter_evidence (ce_id, finding_id, reason_code, detail, created_at) VALUES (?,?,?,?,?)",
                (f"ce_{uuid.uuid4().hex[:10]}", finding_id, reason_code, detail, _now_iso()),
            )
            self._conn.commit()

    def count_counter_evidence(self, finding_id: str) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM counter_evidence WHERE finding_id=?", (finding_id,)).fetchone()
        return int(row["c"]) if row else 0

    def upsert_baseline_stat(
        self,
        target_id: str,
        path: str,
        *,
        sample_count: int,
        median_ms: float,
        mad_ms: float,
        mean_ms: float,
        stddev_ms: float,
        status_mode: int,
        norm_body_sha256: str,
    ) -> None:
        sid = "bs_" + _sha256_text(f"{target_id}|{path}")[:12]
        with self._lock:
            self._conn.execute(
                "INSERT INTO baseline_stats (stat_id, target_id, path, sample_count, median_ms, mad_ms, mean_ms, stddev_ms, status_mode, norm_body_sha256, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(target_id, path) DO UPDATE SET sample_count=excluded.sample_count, median_ms=excluded.median_ms, "
                "mad_ms=excluded.mad_ms, mean_ms=excluded.mean_ms, stddev_ms=excluded.stddev_ms, status_mode=excluded.status_mode, "
                "norm_body_sha256=excluded.norm_body_sha256, updated_at=excluded.updated_at",
                (sid, target_id, path, sample_count, median_ms, mad_ms, mean_ms, stddev_ms, status_mode, norm_body_sha256, _now_iso()),
            )
            self._conn.commit()

    def upsert_defense_rule(
        self,
        finding_id: str,
        *,
        sigma_yaml: str,
        suricata_rule: str,
        hardening_snippet: str,
        retest_command: str,
    ) -> None:
        rid = "def_" + finding_id
        with self._lock:
            self._conn.execute(
                "INSERT INTO defense_rules (rule_id, finding_id, sigma_yaml, suricata_rule, hardening_snippet, retest_command, created_at) "
                "VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(finding_id) DO UPDATE SET sigma_yaml=excluded.sigma_yaml, suricata_rule=excluded.suricata_rule, "
                "hardening_snippet=excluded.hardening_snippet, retest_command=excluded.retest_command",
                (rid, finding_id, sigma_yaml, suricata_rule, hardening_snippet, retest_command, _now_iso()),
            )
            self._conn.commit()

    def get_defense_rule(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM defense_rules WHERE finding_id=?", (finding_id,)).fetchone()
        return dict(row) if row else None

    def replace_attack_edges(self, target_id: str, edges: list[dict[str, Any]]) -> None:
        now = _now_iso()
        with self._lock:
            self._conn.execute("DELETE FROM attack_edges WHERE target_id=?", (target_id,))
            for e in edges:
                eid = "edge_" + _sha256_text(f"{target_id}|{e['src_node']}|{e['dst_node']}|{e['relation']}")[:12]
                self._conn.execute(
                    "INSERT OR REPLACE INTO attack_edges (edge_id, target_id, src_node, dst_node, relation, weight, explanation, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (eid, target_id, e["src_node"], e["dst_node"], e["relation"], float(e.get("weight", 1.0)), e.get("explanation", ""), now),
                )
            self._conn.commit()

    def list_attack_edges(self, target_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if target_id:
                rows = self._conn.execute("SELECT * FROM attack_edges WHERE target_id=? ORDER BY weight DESC", (target_id,)).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM attack_edges ORDER BY weight DESC").fetchall()
        return [dict(r) for r in rows]

    # --- v2.2 AI Learning Memory, Tool Telemetry & Team Runs ---

    def record_lesson(
        self,
        *,
        topic: str,
        lesson_text: str,
        workflow_type: str = "general",
        tool_name: str = "",
        outcome: str = "success",
        confidence_boost: float = 0.1,
        source: str = "ai",
    ) -> dict[str, Any]:
        lid = "lsn_" + _sha256_text(f"{topic}|{workflow_type}|{tool_name}|{lesson_text}")[:10]
        now = _now_iso()
        boost = max(-0.5, min(float(confidence_boost), 0.5))
        with self._lock:
            self._conn.execute(
                "INSERT INTO ai_lessons (lesson_id, topic, workflow_type, tool_name, outcome, lesson_text, confidence_boost, source, uses_count, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,0,?) "
                "ON CONFLICT(lesson_id) DO UPDATE SET uses_count=uses_count+1, confidence_boost=excluded.confidence_boost",
                (lid, topic.strip(), workflow_type.strip().lower(), tool_name.strip(), outcome.strip().lower(), lesson_text.strip(), boost, source.strip(), now),
            )
            self._conn.commit()
        return {
            "lesson_id": lid,
            "topic": topic.strip(),
            "workflow_type": workflow_type.strip().lower(),
            "tool_name": tool_name.strip(),
            "outcome": outcome.strip().lower(),
            "lesson_text": lesson_text.strip(),
            "confidence_boost": boost,
            "source": source.strip(),
            "created_at": now,
        }

    def list_lessons(self, *, workflow_type: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 200))
        with self._lock:
            if workflow_type:
                rows = self._conn.execute(
                    "SELECT * FROM ai_lessons WHERE workflow_type=? OR workflow_type='general' ORDER BY created_at DESC LIMIT ?",
                    (workflow_type.strip().lower(), lim),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM ai_lessons ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
        return [dict(r) for r in rows]

    def bump_lesson_use(self, lesson_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE ai_lessons SET uses_count=uses_count+1 WHERE lesson_id=?", (lesson_id,))
            self._conn.commit()

    def record_tool_metric(self, tool_name: str, *, result: str, duration_ms: float) -> None:
        now = _now_iso()
        ok = 1 if result == "ok" else 0
        fail = 1 if result == "error" else 0
        blk = 1 if result == "blocked" else 0
        with self._lock:
            self._conn.execute(
                "INSERT INTO tool_metrics (tool_name, calls, successes, failures, blocked, total_ms, last_used) "
                "VALUES (?,1,?,?,?,?,?) "
                "ON CONFLICT(tool_name) DO UPDATE SET "
                "calls=calls+1, successes=successes+excluded.successes, failures=failures+excluded.failures, "
                "blocked=blocked+excluded.blocked, total_ms=total_ms+excluded.total_ms, last_used=excluded.last_used",
                (tool_name, ok, fail, blk, float(duration_ms), now),
            )
            self._conn.commit()

    def list_tool_metrics(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tool_metrics ORDER BY calls DESC, tool_name ASC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            calls = max(1, int(r["calls"]))
            succ = int(r["successes"])
            avg_ms = round(float(r["total_ms"]) / calls, 2)
            succ_rate = round(succ / calls, 3)
            # Composite effectiveness favors reliable, reasonably fast tools
            speed_factor = 1.0 if avg_ms <= 500 else (0.9 if avg_ms <= 2500 else 0.78)
            eff = round(succ_rate * speed_factor, 3)
            out.append({
                "tool_name": r["tool_name"],
                "calls": int(r["calls"]),
                "successes": succ,
                "failures": int(r["failures"]),
                "blocked": int(r["blocked"]),
                "avg_ms": avg_ms,
                "success_rate": succ_rate,
                "effectiveness_score": eff,
                "last_used": r["last_used"],
            })
        return out

    def record_team_run(
        self,
        *,
        run_id: str,
        goal: str,
        target_url: str,
        status: str,
        roles: list[dict[str, Any]],
        lessons_applied: list[str],
        summary: dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO team_runs (run_id, goal, target_url, status, roles_json, lessons_applied_json, summary_json, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    run_id, goal, target_url, status,
                    json.dumps(roles, ensure_ascii=False),
                    json.dumps(lessons_applied, ensure_ascii=False),
                    json.dumps(summary, ensure_ascii=False),
                    _now_iso(),
                ),
            )
            self._conn.commit()

    def list_team_runs(self, limit: int = 15) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 100))
        with self._lock:
            rows = self._conn.execute("SELECT * FROM team_runs ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
        out = []
        for r in rows:
            out.append({
                "run_id": r["run_id"],
                "goal": r["goal"],
                "target_url": r["target_url"],
                "status": r["status"],
                "roles": json.loads(r["roles_json"] or "[]"),
                "lessons_applied": json.loads(r["lessons_applied_json"] or "[]"),
                "summary": json.loads(r["summary_json"] or "{}"),
                "created_at": r["created_at"],
            })
        return out

    # --- v2.3 Brier Score Self-Calibration ---

    def record_calibration_outcome(
        self,
        finding_id: str,
        predicted_prob: float,
        actual_outcome: int,
        source: str = "verifier",
    ) -> dict[str, Any]:
        cid = f"cal_{uuid.uuid4().hex[:10]}"
        p = max(0.0, min(1.0, float(predicted_prob)))
        y = 1 if int(actual_outcome) else 0
        now = _now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO calibration_outcomes (cal_id, finding_id, predicted_prob, actual_outcome, source, recorded_at) VALUES (?,?,?,?,?,?)",
                (cid, finding_id, p, y, source, now),
            )
            self._conn.commit()
        return {"cal_id": cid, "finding_id": finding_id, "predicted_prob": p, "actual_outcome": y, "source": source, "recorded_at": now}

    def get_calibration_stats(self) -> dict[str, Any]:
        from ..verification.calibration import (
            compute_brier_score,
            compute_ece,
            fit_temperature,
        )

        with self._lock:
            rows = self._conn.execute("SELECT predicted_prob, actual_outcome FROM calibration_outcomes").fetchall()
        preds = [(float(r["predicted_prob"]), int(r["actual_outcome"])) for r in rows]
        return {
            "sample_count": len(preds),
            "brier_score": compute_brier_score(preds),
            "temperature": fit_temperature(preds),
            "calibration": compute_ece(preds),
        }

    def summary_stats(self) -> dict[str, Any]:
        with self._lock:
            by_status = {r["status"]: r["c"] for r in self._conn.execute("SELECT status, COUNT(*) AS c FROM findings GROUP BY status")}
            by_sev = {r["severity"]: r["c"] for r in self._conn.execute("SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity")}
            targets = self._conn.execute("SELECT COUNT(*) AS c FROM targets").fetchone()["c"]
            obs = self._conn.execute("SELECT COUNT(*) AS c FROM observations").fetchone()["c"]
            ce = self._conn.execute("SELECT COUNT(*) AS c FROM counter_evidence").fetchone()["c"]
        total_f = sum(by_status.values())
        verified = by_status.get("VERIFIED", 0) + by_status.get("REMEDIATED", 0)
        refuted = by_status.get("REFUTED", 0)
        return {
            "targets": targets,
            "observations": obs,
            "total_findings": total_f,
            "by_status": by_status,
            "by_severity": by_sev,
            "counter_evidence_count": ce,
            "verification_rate": round(verified / max(1, total_f), 3),
            "false_positive_rate": round(refuted / max(1, total_f), 3),
            "calibration": self.get_calibration_stats(),
            "evidence_chain": self.verify_evidence_chain(),
        }
