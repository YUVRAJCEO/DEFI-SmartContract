"""DeFiSentinel Solidity detectors (heuristic, regex-assisted; Slither is the deep static engine).
Findings are 'detected'/'suspected' only. Promotion to 'verified' needs an executed exploit test."""
from __future__ import annotations

import re

from app.contracts.solparse import Parsed
from app.findings.detectors.base import iter_files, register
from app.findings.schema import NormalizedFinding

SWC = "https://swcregistry.io/docs/SWC-"
_EXCLUDE = ("lib/", "node_modules/", "test/", "tests/", "script/", "scripts/")
_SENSITIVE = re.compile(
    r"^(set|update|change|transfer|renounce|accept)_?(owner|ownership|admin|governance|governor|oracle|fee\w*|"
    r"treasury|guardian|implementation)$|^(mint|burn\w*|pause|unpause|upgrade\w*|sweep\w*|emergency\w*|kill|"
    r"destroy|selfdestruct\w*|withdrawAll|withdrawFees|drain\w*|rescue\w*)$", re.I)
_GUARD_MOD = re.compile(r"(?i)only|auth|role|owner|admin|restrict|governance|guardian|whitelist|permission")
_GUARD_BODY = re.compile(r"(require|if|assert)\s*\([^;]*(msg\.sender|_msgSender\(\)|tx\.origin)|"
                         r"\b_?check\w*(Owner|Role|Auth)\w*\s*\(|\bhasRole\s*\(|\bonlyRole\s*\(")
_INIT_NAME = re.compile(r"^(init|initiali[sz]e)\w*$", re.I)
_ETH_CALL = re.compile(r"\.call\s*\{[^}]*value\s*:|\.call\.value\s*\(")
_DANGEROUS = re.compile(r"\b(selfdestruct|suicide)\s*\(|\.delegatecall\s*\(")


def _f(rule, title, sev, path, line, fix, cwe, swc, conf, contract, fn):
    return NormalizedFinding(
        tool="defisentinel", rule_id=rule, title=title, severity=sev, category="smart_contract",
        file_path=path, line=line, confidence=conf, remediation=fix, cwe=cwe,
        references=[SWC + swc] if swc else [], extra={"contract": contract, "function": fn},
    ).finalize(discriminator=f"{contract}.{fn}")


def _statements(fn, parsed):
    off = fn.body_start
    for st in fn.body.split(";"):
        yield st, off
        off += len(st) + 1


@register("solidity")
def detect_solidity(root: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for rel, raw in iter_files(root):
        low = rel.lower()
        if not low.endswith(".sol") or low.startswith(_EXCLUDE) or low.endswith((".t.sol", ".s.sol")) \
                or "mock" in low:
            continue
        p = Parsed(raw)

        for m in re.finditer(r"pragma\s+solidity\s+([^;]+);", p.text):
            expr, ln = m.group(1).strip(), p.line_of(m.start())
            if re.match(r"[\^>~<]", expr):
                out.append(_f("sol.floating-pragma", f"Floating compiler pragma '{expr}'", "low", rel, ln,
                              "Pin an exact, audited compiler version.", "CWE-1104", "103", "high", "", ""))
            v = re.search(r"(\d+)\.(\d+)", expr)
            if v and v.group(1) == "0" and int(v.group(2)) < 8 and "SafeMath" not in p.text:
                out.append(_f("sol.legacy-arithmetic",
                              f"Compiler {v.group(0)}.x has no built-in overflow checks and SafeMath is not used",
                              "medium", rel, ln, "Upgrade to >=0.8 or use SafeMath consistently.", "CWE-190",
                              "101", "medium", "", ""))

        for c in p.contracts:
            if c.kind in ("interface", "library"):
                continue
            for fn in c.functions:
                if fn.body is None:
                    continue
                pub = fn.visibility in ("public", "external", "")
                guarded = any(_GUARD_MOD.search(mm) for mm in fn.modifiers) or bool(_GUARD_BODY.search(fn.body))
                name, ctr = fn.name, c.name

                for st, off in _statements(fn, p):
                    if "tx.origin" in st and re.search(r"require|if|assert|==|!=", st):
                        if re.search(r"tx\.origin\s*==\s*msg\.sender|msg\.sender\s*==\s*tx\.origin", st):
                            out.append(_f("sol.tx-origin-eoa-check", "tx.origin used as an EOA check", "low", rel,
                                          p.line_of(off + max(st.find("tx.origin"), 0)),
                                          "Avoid tx.origin; it breaks smart-contract wallets.", "CWE-477", "115",
                                          "medium", ctr, name))
                        else:
                            out.append(_f("sol.tx-origin-auth", "tx.origin used for authorization", "high", rel,
                                          p.line_of(off + max(st.find("tx.origin"), 0)),
                                          "Use msg.sender for authorization; tx.origin is phishable.", "CWE-284",
                                          "115", "high", ctr, name))
                    if re.match(r"^\s*[\w\.\[\]\(\)]+\.(call|send|delegatecall|staticcall)\b", st):
                        out.append(_f("sol.unchecked-low-level-call", "Return value of a low-level call is ignored",
                                      "medium", rel, p.line_of(off + len(st) - len(st.lstrip())),
                                      "Capture the success flag and revert (or handle) on failure.", "CWE-252",
                                      "104", "high", ctr, name))
                    if re.search(r"\b(block\.timestamp|now|blockhash|block\.difficulty|block\.prevrandao)\b", st) \
                            and "%" in st:
                        out.append(_f("sol.weak-randomness", "Block data used as a source of randomness", "medium",
                                      rel, p.line_of(off + len(st) - len(st.lstrip())),
                                      "Use a verifiable randomness source (e.g. VRF).", "CWE-330", "120",
                                      "medium", ctr, name))

                if pub and _DANGEROUS.search(fn.body) and not guarded and fn.mutability not in ("view", "pure"):
                    out.append(_f("sol.missing-access-control",
                                  f"{ctr}.{name}() can selfdestruct/delegatecall and has no access control",
                                  "high", rel, fn.line, "Restrict with an owner/role check.", "CWE-284", "106",
                                  "medium", ctr, name))
                elif pub and not guarded and fn.mutability not in ("view", "pure") and name != "constructor" \
                        and _SENSITIVE.match(name):
                    weak = name.lower().startswith(("mint", "burn"))
                    out.append(_f("sol.missing-access-control",
                                  f"Sensitive function {ctr}.{name}() has no visible access control", "high", rel,
                                  fn.line, "Restrict with an owner/role check.", "CWE-284", "105",
                                  "low" if weak else "medium", ctr, name))

                if pub and _INIT_NAME.match(name) and not guarded and not any(
                        re.search(r"(?i)initializer|onlyInitializing", mm) for mm in fn.modifiers) \
                        and not re.search(r"(?i)\b_?initiali[sz]ed\b|\binited\b", fn.body):
                    out.append(_f("sol.unprotected-initializer",
                                  f"{ctr}.{name}() can be called by anyone and re-called", "high", rel, fn.line,
                                  "Use an initializer guard (e.g. OpenZeppelin Initializable).", "CWE-284", "118",
                                  "medium", ctr, name))

                if pub and not any("reentran" in mm.lower() or "lock" in mm.lower() for mm in fn.modifiers):
                    call = _ETH_CALL.search(fn.body)
                    if call:
                        after = fn.body[call.end():]
                        writes = [m for m in re.finditer(
                            r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*(?:[-+*/]=|=)(?!=)", after) if m.group(1) in c.state_vars]
                        if writes:
                            out.append(_f("sol.reentrancy-eth",
                                          f"{ctr}.{name}() updates state after sending ETH (checks-effects-interactions)",
                                          "high", rel, p.line_of(fn.body_start + call.start()),
                                          "Update state before the external call and/or add a nonReentrant guard.",
                                          "CWE-841", "107", "medium", ctr, name))

                if "getReserves" in fn.body and "/" in fn.body:
                    out.append(_f("sol.spot-price-oracle", "Price derived from AMM spot reserves (manipulable)",
                                  "medium", rel, fn.line, "Use a TWAP or a manipulation-resistant oracle.",
                                  "CWE-345", "", "low", ctr, name))
    return out
