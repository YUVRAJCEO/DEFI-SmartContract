# Vulnerable Vault (demo target)

Intentionally vulnerable. Do not deploy. Expected DeFiSentinel results: reentrancy (verified via the
annotated project test in `test/Vault.t.sol`), missing access control on `setOwner`/`kill`, tx.origin
auth, an unchecked low-level call, an unprotected initializer, and a floating pragma.

Before zipping this for upload, vendor the test library so the sandbox can build offline:
`forge install foundry-rs/forge-std --no-commit` (creates `lib/forge-std`).
