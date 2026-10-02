"""Slither JSON adapter (`slither . --json out.json`)."""
from __future__ import annotations

from app.findings.schema import NormalizedFinding, norm_confidence

_IMPACT = {"high": "high", "medium": "medium", "low": "low", "informational": "info", "optimization": "info"}


def parse(data: dict) -> list[NormalizedFinding]:
    out = []
    for d in ((data or {}).get("results") or {}).get("detectors", []) or []:
        elems = d.get("elements") or []
        loc = next((e for e in elems if e.get("source_mapping")), {})
        sm = loc.get("source_mapping") or {}
        lines = sm.get("lines") or [0]
        fn_el = next((e for e in elems if e.get("type") == "function"), {})
        parent = (fn_el.get("type_specific_fields") or {}).get("parent") or {}
        contract = parent.get("name", "") if parent.get("type") == "contract" else ""
        desc = (d.get("description") or d.get("check", "")).strip().splitlines()
        check = d.get("check", "unknown")
        out.append(NormalizedFinding(
            tool="slither", rule_id=check, title=(desc[0] if desc else check)[:300],
            severity=_IMPACT.get(str(d.get("impact", "")).lower(), "medium"), category="smart_contract",
            file_path=sm.get("filename_relative", ""), line=min(lines), end_line=max(lines),
            confidence=norm_confidence(d.get("confidence")),
            references=[f"https://github.com/crytic/slither/wiki/Detector-Documentation#{check}"],
            extra={"contract": contract, "function": fn_el.get("name", "")},
        ).finalize(discriminator=f"{contract}.{fn_el.get('name', '')}"))
    return out
