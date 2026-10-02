import json
import os
import re
from types import SimpleNamespace

from app.contracts.forge import parse_forge_json
from app.contracts.solparse import Parsed, blank_comments_strings
from app.contracts.testgen import find_annotated_tests, generate_test
from app.findings.adapters import PARSERS
from app.findings.detectors import run_all
from app.findings.sarif import to_sarif
from app.services.analyze import run_analysis
from app.services.sandbox import SandboxResult
from app.services.verify import canonical_rule, run_verification

VULN = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() { owner = msg.sender; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] = 0;
    }

    function setOwner(address newOwner) external { owner = newOwner; }

    function kill() external { selfdestruct(payable(msg.sender)); }

    function auth() external view returns (bool) { return tx.origin == owner; }

    function pay(address a) external { a.call{value: 1}(""); }

    function initialize(address o) external { owner = o; }
}
'''

SAFE = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract SafeVault {
    mapping(address => uint256) public balances;
    address public owner;
    bool private initialized;
    bool private locked;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
    modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }

    constructor() { owner = msg.sender; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
    }

    function setOwner(address n) external onlyOwner { owner = n; }
    function kill() external onlyOwner { selfdestruct(payable(owner)); }
    function initialize(address o) external { require(!initialized, "done"); initialized = true; owner = o; }
    function isOwner() external view returns (bool) { return msg.sender == owner; }
}
'''


def write_tree(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(data)


def sol_findings(root):
    return [f for f in run_all(str(root)) if f.category == "smart_contract"]


# ---------- parser ----------
def test_blank_preserves_length_and_lines():
    src = 'a // c\n/* x\ny */ b "str // no" c\n'
    out = blank_comments_strings(src)
    assert len(out) == len(src) and out.count("\n") == src.count("\n")
    assert "c\n" not in out.split("\n")[0] and "no" not in out


def test_parser_functions_modifiers_state():
    p = Parsed(VULN + SAFE)
    v = next(c for c in p.contracts if c.name == "Vault")
    assert {"balances", "owner"} <= v.state_vars
    fns = {f.name: f for f in v.functions}
    assert fns["deposit"].mutability == "payable" and fns["auth"].mutability == "view"
    s = next(c for c in p.contracts if c.name == "SafeVault")
    w = next(f for f in s.functions if f.name == "withdraw")
    assert w.modifiers == ["nonReentrant"] and w.line > 0
    assert {"initialized", "locked"} <= s.state_vars


# ---------- detectors ----------
def test_detectors_flag_vulnerable_vault(tmp_path):
    write_tree(tmp_path, {"src/Vault.sol": VULN})
    got = {(f.rule_id, f.extra.get("function")) for f in sol_findings(tmp_path)}
    assert ("sol.reentrancy-eth", "withdraw") in got
    assert ("sol.missing-access-control", "setOwner") in got
    assert ("sol.missing-access-control", "kill") in got
    assert ("sol.tx-origin-auth", "auth") in got
    assert ("sol.unchecked-low-level-call", "pay") in got
    assert ("sol.unprotected-initializer", "initialize") in got
    assert ("sol.floating-pragma", "") in got
    assert ("sol.missing-access-control", "deposit") not in got


def test_detectors_quiet_on_safe_vault(tmp_path):
    write_tree(tmp_path, {"src/SafeVault.sol": SAFE})
    assert sol_findings(tmp_path) == []


def test_detectors_skip_tests_libs_mocks(tmp_path):
    write_tree(tmp_path, {"test/V.t.sol": VULN, "lib/dep/V.sol": VULN, "src/MockVault.sol": VULN})
    assert sol_findings(tmp_path) == []


def test_legacy_arithmetic_and_weak_randomness(tmp_path):
    write_tree(tmp_path, {"src/L.sol": "pragma solidity 0.6.12;\ncontract L { function r() public view returns (uint) "
                                        "{ return uint(blockhash(block.number - 1)) % 10; } }\n"})
    rules = {f.rule_id for f in sol_findings(tmp_path)}
    assert {"sol.legacy-arithmetic", "sol.weak-randomness"} <= rules


# ---------- slither adapter ----------
def test_slither_adapter():
    data = {"success": True, "results": {"detectors": [{
        "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
        "description": "Reentrancy in Vault.withdraw():\n\tExternal calls: ...",
        "elements": [{"type": "function", "name": "withdraw",
                      "source_mapping": {"filename_relative": "src/Vault.sol", "lines": [12, 13, 14]},
                      "type_specific_fields": {"parent": {"type": "contract", "name": "Vault"}}}]}]}}
    f = PARSERS["slither"](data)[0]
    assert (f.severity, f.file_path, f.line, f.end_line, f.category) == ("high", "src/Vault.sol", 12, 14, "smart_contract")
    assert f.extra == {"contract": "Vault", "function": "withdraw"}
    assert canonical_rule(f) == "sol.reentrancy-eth"
    assert PARSERS["slither"]({}) == []


# ---------- test generation ----------
def test_generate_access_control_test(tmp_path):
    write_tree(tmp_path, {"src/Vault.sol": VULN})
    tc = generate_test("sol.missing-access-control", "Vault", "setOwner", "src/Vault.sol", str(tmp_path))
    assert tc and tc.name.startswith("testDSVerify_") and tc.filename.endswith(".t.sol")
    assert 'import {Vault} from "../src/Vault.sol";' in tc.code
    assert 'abi.encodeWithSignature("setOwner(address)", attacker)' in tc.code
    assert "vm.prank(attacker)" in tc.code and "assertTrue(ok" in tc.code


def test_generate_initializer_and_reentrancy(tmp_path):
    write_tree(tmp_path, {"src/Vault.sol": VULN})
    init = generate_test("sol.unprotected-initializer", "Vault", "initialize", "src/Vault.sol", str(tmp_path))
    assert init and "ok1 && ok2" in init.code
    re_ = generate_test("sol.reentrancy-eth", "Vault", "withdraw", "src/Vault.sol", str(tmp_path))
    assert re_ and "receive() external payable" in re_.code and "assertGt(address(atk).balance" in re_.code
    # regression: pre-funding the attacker would make even a SAFE vault "verify" as vulnerable
    assert "vm.deal(address(atk)" not in re_.code and "vm.deal(attacker" not in re_.code


def test_generate_refuses_when_unsafe(tmp_path):
    ctor = "pragma solidity 0.8.20;\ncontract C { address o; constructor(address a) { o = a; } function setOwner(address n) external { o = n; } }\n"
    tup = "pragma solidity 0.8.20;\ncontract D { struct S{uint a;} function setOwner((uint,uint) x) external {} }\n"
    write_tree(tmp_path, {"src/C.sol": ctor, "src/D.sol": tup, "src/V.sol": VULN})
    assert generate_test("sol.missing-access-control", "C", "setOwner", "src/C.sol", str(tmp_path)) is None
    assert generate_test("sol.missing-access-control", "D", "setOwner", "src/D.sol", str(tmp_path)) is None
    assert generate_test("sol.tx-origin-auth", "Vault", "auth", "src/V.sol", str(tmp_path)) is None  # no generator
    assert generate_test("sol.missing-access-control", "Vault", "setOwner", "../../etc/passwd", str(tmp_path)) is None


def test_annotated_tests_discovered(tmp_path):
    write_tree(tmp_path, {"test/E.t.sol": "contract E {\n  // defisentinel:verifies sol.reentrancy-eth Vault.withdraw\n"
                                          "  function testExploitReentrancy() public {}\n"
                                          "  function testOther() public {}\n}\n"})
    assert find_annotated_tests(str(tmp_path)) == [("sol.reentrancy-eth", "Vault", "withdraw", "testExploitReentrancy")]


# ---------- forge json ----------
def test_parse_forge_json():
    out = json.dumps({"test/A.t.sol:A": {"test_results": {"testX()": {"status": "Success"},
                                                          "testFuzz_y(uint256)": {"status": "Failure"}}}})
    assert parse_forge_json(out) == {"testX": "Success", "testFuzz_y": "Failure"}
    assert parse_forge_json("warning: x\n" + out) == {"testX": "Success", "testFuzz_y": "Failure"}
    assert parse_forge_json("garbage") is None


# ---------- verification orchestration ----------
def settings(enabled=True):
    return SimpleNamespace(sandbox_enabled=enabled, sandbox_image_prefix="d/", sandbox_image_tag="t",
                           engine_timeout_s=5, verify_timeout_s=5, max_verifications=10)


PROFILE = {"smart_contracts": {"frameworks": ["Foundry"]}}


def _project(tmp_path):
    write_tree(tmp_path / "src", {"src/Vault.sol": VULN, "foundry.toml": "[profile.default]"})
    return str(tmp_path / "src")


def _fake_forge(status_by_rule):
    """Reads generated tests from /output/gen and reports pass/fail by generated-test rule."""
    def runner(policy, workspace, command, output_dir):
        assert "foundry" in policy.image and "forge test" in command[-1]
        gen = os.path.join(output_dir, "gen")
        results = {}
        for fn in os.listdir(gen):
            code = open(os.path.join(gen, fn)).read()
            name = re.search(r"function (testDSVerify_\w+)\(", code).group(1)
            kind = "reentrancy" if "DSAttacker" in code else ("init" if "ok1 && ok2" in code else "ac")
            results[name + "()"] = {"status": status_by_rule.get(kind, "Failure")}
        with open(os.path.join(output_dir, "forge.json"), "w") as f:
            json.dump({"x:X": {"test_results": results}}, f)
        return SandboxResult(1, "", "", False)
    return runner


def test_verification_promotes_only_reproduced(tmp_path):
    src = _project(tmp_path)
    fs = sol_findings(src)
    st = run_verification(src, str(tmp_path), fs, PROFILE, settings(),
                          runner=_fake_forge({"reentrancy": "Success", "ac": "Failure", "init": "Success"}))
    by = {(f.rule_id, f.extra.get("function")): f for f in fs}
    re_f = by[("sol.reentrancy-eth", "withdraw")]
    assert re_f.evidence_level == "verified" and re_f.extra["verification"]["status"] == "verified"
    assert by[("sol.unprotected-initializer", "initialize")].evidence_level == "verified"
    ac = by[("sol.missing-access-control", "setOwner")]
    assert ac.evidence_level != "verified" and ac.extra["verification"]["status"] == "unverified_needs_review"
    tx = by[("sol.tx-origin-auth", "auth")]  # no generator -> honest "not attempted"
    assert tx.extra["verification"]["status"] == "not_attempted" and tx.evidence_level == "detected"
    assert st["status"] == "ok" and st["verified"] >= 2 and st["attempted"] >= 3


def test_verification_never_verifies_when_build_fails(tmp_path):
    src = _project(tmp_path)
    fs = sol_findings(src)
    calls = []

    def broken(policy, workspace, command, output_dir):
        calls.append(1)
        return SandboxResult(1, "", "compile error", False)   # no forge.json at all

    st = run_verification(src, str(tmp_path), fs, PROFILE, settings(), runner=broken)
    assert not any(f.evidence_level == "verified" for f in fs)
    assert st["verified"] == 0 and len(calls) > 1  # batch failed, then per-test fallback ran
    assert any("no forge output" in f.extra["verification"].get("reason", "") for f in fs)


def test_verification_fallback_isolates_bad_test(tmp_path):
    src = _project(tmp_path)
    fs = sol_findings(src)
    good = _fake_forge({"reentrancy": "Success", "ac": "Success", "init": "Success"})

    def flaky(policy, workspace, command, output_dir):
        gen = os.listdir(os.path.join(output_dir, "gen"))
        if len(gen) > 1:                                       # batch: one broken test breaks the build
            return SandboxResult(1, "", "compile error", False)
        return good(policy, workspace, command, output_dir)

    run_verification(src, str(tmp_path), fs, PROFILE, settings(), runner=flaky)
    assert sum(f.evidence_level == "verified" for f in fs) >= 3


def test_verification_skips(tmp_path):
    src = _project(tmp_path)
    fs = sol_findings(src)
    assert run_verification(src, str(tmp_path), fs, PROFILE, settings(False))["detail"] == "sandbox disabled"
    assert all(f.extra["verification"]["status"] == "not_attempted" for f in fs)
    fs = sol_findings(src)
    assert run_verification(src, str(tmp_path), fs, {"smart_contracts": {"frameworks": ["Hardhat"]}},
                            settings())["detail"] == "no Foundry project"
    assert run_verification(src, str(tmp_path), [], PROFILE, settings())["status"] == "skipped"


def test_project_annotated_test_is_used(tmp_path):
    write_tree(tmp_path / "src", {"src/Vault.sol": VULN, "foundry.toml": "",
                                  "test/E.t.sol": "contract E {\n// defisentinel:verifies sol.reentrancy-eth Vault.withdraw\n"
                                                  "function testExploitReentrancy() public {}\n}\n"})
    src = str(tmp_path / "src")
    fs = [f for f in sol_findings(src) if f.rule_id == "sol.reentrancy-eth"]

    def runner(policy, workspace, command, output_dir):
        assert "testExploitReentrancy" in command[-1]
        with open(os.path.join(output_dir, "forge.json"), "w") as f:
            json.dump({"E": {"test_results": {"testExploitReentrancy()": {"status": "Success"}}}}, f)
        return SandboxResult(1, "", "", False)

    run_verification(src, str(tmp_path), fs, PROFILE, settings(), runner=runner)
    assert fs[0].evidence_level == "verified" and fs[0].extra["verification"]["method"] == "project_test"


def test_sarif_carries_verification_and_slither_engine_wired(tmp_path):
    src = _project(tmp_path)
    fs = sol_findings(src)
    run_verification(src, str(tmp_path), fs, PROFILE, settings(),
                     runner=_fake_forge({"reentrancy": "Success"}))
    s = to_sarif(fs)
    props = [r["properties"] for r in s["runs"][0]["results"]]
    assert any(p["evidenceLevel"] == "verified" and p["verification"]["status"] == "verified" for p in props)

    seen = []

    def runner(policy, workspace, command, output_dir):
        seen.append(policy.image)
        with open(os.path.join(output_dir, "slither.json"), "w") as f:
            json.dump({"results": {"detectors": []}}, f)
        return SandboxResult(1, "", "", False)

    plan = [{"analyzer": "smart_contract", "tool": "slither"}, {"analyzer": "dynamic_verification", "tool": "foundry+anvil"}]
    _, st = run_analysis(src, str(tmp_path), plan, settings(), runner=runner)
    assert seen == ["d/slither:t"] and st["slither"]["status"] == "ok" and "foundry+anvil" not in st
