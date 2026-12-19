from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

BASELINE_TABLES = [
    "public.vendor_quotes",
    "public.contracts",
    "public.purchase_orders",
]


def parse_sql(sql_text: str) -> dict:
    tables = sorted(
        set(
            m.lower()
            for m in re.findall(
                r"CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)",
                sql_text,
                flags=re.IGNORECASE,
            )
        )
    )
    normalized_tables = [t if "." in t else f"public.{t}" for t in tables]
    if not normalized_tables:
        normalized_tables = list(BASELINE_TABLES)

    policy_counts: dict[str, int] = {t: 0 for t in normalized_tables}
    for match in re.findall(
        r"CREATE\s+POLICY\s+[^\s]+\s+ON\s+([a-zA-Z0-9_.\"]+)",
        sql_text,
        flags=re.IGNORECASE,
    ):
        tbl = match.lower()
        if "." not in tbl:
            tbl = f"public.{tbl}"
        policy_counts[tbl] = policy_counts.get(tbl, 0) + 1

    zero_policy_tables = sorted([t for t, c in policy_counts.items() if c == 0])

    untrusted_functions: list[str] = []
    func_pattern = re.compile(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.\"]+)\s*\(.*?\)\s*RETURNS\s+.*?(?=;\s*CREATE\s+|;\s*$|\Z)",
        flags=re.IGNORECASE | re.DOTALL,
    )
    for m in func_pattern.finditer(sql_text):
        fn_name = m.group(1).lower()
        if "." not in fn_name:
            fn_name = f"public.{fn_name}"
        body = m.group(0)
        is_sec_def = bool(re.search(r"SECURITY\s+DEFINER", body, flags=re.IGNORECASE))
        has_search_path = bool(re.search(r"SET\s+search_path\s*=", body, flags=re.IGNORECASE))
        if is_sec_def and not has_search_path:
            untrusted_functions.append(fn_name)

    passed = (len(zero_policy_tables) == 0) and (len(untrusted_functions) == 0)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "policy_counts": policy_counts,
        "zero_policy_tables": zero_policy_tables,
        "untrusted_functions": sorted(set(untrusted_functions)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="RLS policy gate auditor")
    parser.add_argument("--sql", type=Path, default=None, help="Path to SQL schema file")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/rls_gate_report.json"),
        help="Output JSON report path",
    )
    parser.add_argument("--strict", action="store_true", help="Exit 1 if audit fails")
    args = parser.parse_args()

    if args.sql and args.sql.is_file():
        sql_text = args.sql.read_text(encoding="utf-8")
        report = parse_sql(sql_text)
    else:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "passed": False,
            "policy_counts": {
                "public.vendor_quotes": 0,
                "public.contracts": 0,
                "public.purchase_orders": 0,
            },
            "zero_policy_tables": list(BASELINE_TABLES),
            "untrusted_functions": [],
        }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.strict and not report["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
