"""Curated security-reference corpus for retrieval. Short, original summaries (not scraped text),
keyed to the rule ids DeFiSentinel's own detectors emit, plus general CWE background. This is
deliberately small and hand-written; a production RAG layer would index the full SWC/CWE/OWASP
corpora plus prior investigations, with pgvector as the synopsis specifies.
"""
from __future__ import annotations

CORPUS: list[dict] = [
    {"id": "swc-107", "title": "SWC-107: Reentrancy",
     "text": "An external call that transfers control to another contract before the calling "
             "contract's state is updated lets the callee re-enter and act on stale state. "
             "Fix with checks-effects-interactions ordering and/or a reentrancy guard.",
     "tags": ["sol.reentrancy-eth", "reentrancy-eth"]},
    {"id": "swc-105", "title": "SWC-105 / SWC-106: Unprotected functions",
     "text": "A function that changes ownership, mints tokens, upgrades code, or can self-destruct "
             "the contract must restrict callers, typically with an owner or role check.",
     "tags": ["sol.missing-access-control", "suicidal", "unprotected-upgrade"]},
    {"id": "swc-118", "title": "SWC-118: Incorrect constructor / unprotected initializer",
     "text": "Upgradeable contracts use a separate initializer instead of a constructor. If it has "
             "no guard, anyone can call it, including a second time, to seize control of the contract.",
     "tags": ["sol.unprotected-initializer"]},
    {"id": "swc-115", "title": "SWC-115: Authorization through tx.origin",
     "text": "tx.origin is the original externally-owned account that started the transaction chain, "
             "not the immediate caller. Using it for authorization is bypassed by a phishing contract "
             "that gets the victim to call it, which then calls the vulnerable contract.",
     "tags": ["sol.tx-origin-auth", "sol.tx-origin-eoa-check", "tx-origin"]},
    {"id": "swc-104", "title": "SWC-104: Unchecked call return value",
     "text": "Low-level call/send/delegatecall return a boolean rather than reverting on failure. "
             "Ignoring that value lets a failed transfer be silently treated as a success.",
     "tags": ["sol.unchecked-low-level-call"]},
    {"id": "swc-120", "title": "SWC-120: Weak sources of randomness",
     "text": "Block attributes (timestamp, blockhash, difficulty/prevrandao) are known to or "
             "influenceable by miners/validators and must not be used as the sole source of "
             "randomness for anything of value.",
     "tags": ["sol.weak-randomness"]},
    {"id": "swc-101", "title": "SWC-101: Integer overflow and underflow",
     "text": "Before Solidity 0.8, arithmetic wrapped silently on overflow/underflow. Pre-0.8 "
             "contracts need SafeMath or explicit checks around every arithmetic operation.",
     "tags": ["sol.legacy-arithmetic"]},
    {"id": "swc-103", "title": "SWC-103: Floating pragma",
     "text": "A pragma like ^0.8.20 allows compilation with any compatible later compiler, so the "
             "exact bytecode deployed can differ from what was audited. Pin an exact version.",
     "tags": ["sol.floating-pragma"]},
    {"id": "price-oracle", "title": "AMM spot-price manipulation",
     "text": "Deriving a price directly from a single AMM pool's reserves lets an attacker move the "
             "price within one transaction (often funded by a flash loan), manipulating anything "
             "priced off that pool. Use a time-weighted average price or a dedicated oracle instead.",
     "tags": ["sol.spot-price-oracle"]},
    {"id": "cwe-798", "title": "CWE-798: Use of hard-coded credentials",
     "text": "A credential embedded in source code is exposed to everyone with read access to that "
             "code or its history, and cannot be rotated without a code change.",
     "tags": ["secret"]},
    {"id": "cwe-829", "title": "CWE-829: Inclusion of untrusted functionality (CI/CD)",
     "text": "A CI workflow that runs third-party actions unpinned, or that executes untrusted "
             "pull-request content with access to repository secrets, lets an attacker alter what "
             "the pipeline runs.",
     "tags": ["gha"]},
]
