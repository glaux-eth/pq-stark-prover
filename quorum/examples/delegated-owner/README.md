# Delegated EOA as a quorum owner

**Unaudited research example.**

[`QuorumSigner7702.t.sol`](QuorumSigner7702.t.sol) puts an EOA delegated via EIP-7702 to a deployed
`ZeroDkgSafeTxSigner` where a quorum-only Safe owner is expected. `SELF` makes the delegated EOA return
`0xffffffff` from `isValidSignature`, but the EOA still:

| Test | What it shows |
|---|---|
| `testSelfStopsTheDelegatedEoaAnsweringButNotItsConfiguration` | `ROSTER_ROOT()`, `policy()` and `SELF()` read back the council's values |
| `testEoaKeyPassesSafeEcdsaBranch` | Its key passes Safe 1.5.0 `v = 27/28` |
| `testEoaKeyPassesSafeEthSignBranch` | Its key passes `v > 30` (eth_sign) |
| `testEoaPassesSafeSenderAndApprovedHashBranch` | It passes `v = 1` as `msg.sender` or through `approveHash` |
| `testRedelegationReplacesTheSignerForPure1271Consumers` | After a Type-4 re-delegation to code without `SELF`, a pure ERC-1271 consumer accepts any signature |
| `testConfigurationCheckRejectsEmptyAndEfPrefixedCode` | Rejects empty and `0xef`-prefixed code even when its hash matches. Accepts code that starts with `0x00ef01` |
| `testConfigurationCheckRejectsTheDelegatedEoa` | The [configuration check](../README.md) (non-empty code, no `0xef` prefix, expected code hash) rejects it and accepts the canonical signer |

`SafeOwnerBranchProbe` reproduces only the non-contract owner branches of Safe 1.5.0 `checkNSignatures`
for one owner. It is not Safe code.

## Reproduce

After the [offline reproduction steps](../../README.md#offline-reproduction), run the tests with a separate `--out` directory (keeping `quorum/out` and `quorum/out-osaka` clean for `check_runtime.py`) and `--match-path` (excluding the base suite pulled in through `QuorumVerifierWire.t.sol`):

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/delegated-owner \
  forge test --out quorum/target/delegated-owner-out --cache-path quorum/target/delegated-owner-cache \
  --match-path 'quorum/examples/delegated-owner/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/delegated-owner \
  forge test --out quorum/target/delegated-owner-out-osaka --cache-path quorum/target/delegated-owner-cache-osaka \
  --match-path 'quorum/examples/delegated-owner/*.t.sol' -vv
```
