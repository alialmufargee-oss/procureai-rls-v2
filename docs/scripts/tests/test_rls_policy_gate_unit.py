from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "rls_policy_gate.py"


def _run_gate(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def test_strict_fails_on_baseline_without_sql(tmp_path: Path) -> None:
    out = tmp_path / "rls_gate_report.json"
    res = _run_gate("--output", str(out), "--strict")

    assert res.returncode == 1
    assert out.is_file()

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["passed"] is False
    assert isinstance(data["policy_counts"], dict)
    assert "public.vendor_quotes" in data["zero_policy_tables"]


def test_strict_passes_when_tables_have_policies_and_safe_functions(tmp_path: Path) -> None:
    sql_file = tmp_path / "schema.sql"
    sql_file.write_text(
        """
        CREATE TABLE public.contracts (id uuid primary key);
        CREATE POLICY contracts_select ON public.contracts FOR SELECT USING (true);

        CREATE FUNCTION public.fn_safe() RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public
        AS $$ BEGIN NULL; END; $$;
        """,
        encoding="utf-8",
    )
    out = tmp_path / "rls_gate_report.json"
    res = _run_gate("--sql", str(sql_file), "--output", str(out), "--strict")

    assert res.returncode == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["passed"] is True
    assert data["zero_policy_tables"] == []
    assert data["untrusted_functions"] == []
    assert data["policy_counts"] == {"public.contracts": 1}


def test_detects_untrusted_security_definer_function(tmp_path: Path) -> None:
    sql_file = tmp_path / "schema.sql"
    sql_file.write_text(
        """
        CREATE TABLE public.audit_logs (id int);
        CREATE POLICY audit_read ON public.audit_logs FOR SELECT USING (true);

        CREATE FUNCTION public.fn_risky() RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $$ BEGIN NULL; END; $$;
        """,
        encoding="utf-8",
    )
    out = tmp_path / "rls_gate_report.json"
    res = _run_gate("--sql", str(sql_file), "--output", str(out), "--strict")

    assert res.returncode == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["passed"] is False
    assert "public.fn_risky" in data["untrusted_functions"]
