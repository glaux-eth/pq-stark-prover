# Delegated EOA as a quorum owner

**Unaudited research example.**

[`QuorumSigner7702.t.sol`](QuorumSigner7702.t.sol) puts an EOA delegated via EIP-7702 to a deployed
`ZeroDkgSafeTxSigner` where a quorum-only Safe owner is expected. `SELF` makes the delegated EOA return
`0xffffffff` from `isValidSignature`, but the EOA still:

| Test | What it shows |
|---|---|
| `testSelfStopsTheDelegatedEoaAnsweringButNotItsConfiguration` | `rosterRoot()`, `policy()` and `SELF()` read back the council's values |
| `testEoaKeyPassesSafeEcdsaBranch` | Its key passes Safe 1.5.0 `v = 27/28` |
| `testEoaKeyPassesSafeEthSignBranch` | Its key passes `v > 30` (eth_sign) |
| `testEoaPassesSafeSenderAndApprovedHashBranch` | It passes `v = 1` as `msg.sender` or through `approveHash` |
| `testRedelegationReplacesTheSignerForPure1271Consumers` | After a Type-4 re-delegation to code without `SELF`, a pure ERC-1271 consumer accepts any signature |
| `testConfigurationCheckRejectsTheDelegatedEoa` | The [configuration check](../README.md) (non-empty code, no `0xef01` prefix, expected code hash) rejects it and accepts the canonical signer |

`SafeOwnerBranchProbe` reproduces only the non-contract owner branches of Safe 1.5.0 `checkNSignatures`
for one owner. It is not Safe code.

## Reproduce

After the [offline reproduction steps](../../README.md#offline-reproduction):

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/delegated-owner \
  forge test --match-path 'quorum/examples/delegated-owner/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/delegated-owner \
  forge test --match-path 'quorum/examples/delegated-owner/*.t.sol' -vv
```
