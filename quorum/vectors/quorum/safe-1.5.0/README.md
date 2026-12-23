# Safe 1.5.0 Test Fixtures

These precompiled runtime binaries (`Safe.bin`, `SafeProxy.bin`) are **test-only fixtures** used by [`quorum/examples/safe-9of12/Safe9of12E2E.t.sol`](../../../examples/safe-9of12/Safe9of12E2E.t.sol) to exercise the ERC-1271 `9-of-12` quorum signer against a local Safe 1.5.0 proxy in Foundry. They are never compiled into or deployed with production verifier contracts.

- **Upstream provenance:** [`safe-global/safe-smart-account`](https://github.com/safe-global/safe-smart-account) at tag `v1.5.0`.
- **License:** LGPL-3.0-only (full text in [`LICENSE`](LICENSE); the LGPL-3.0 incorporates terms of the GPL-3.0, available upstream from the Free Software Foundation and the Safe repository).
