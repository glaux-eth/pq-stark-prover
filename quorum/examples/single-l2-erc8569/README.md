# Single-Statement L2 for ERC-8569 and Safe 1.5.0

**Unaudited research prototype. Do not use for real funds or upgrades.**

Deploy [QuorumSingleL2AirEval](../../contracts/src/generated/QuorumSingleL2AirEval.sol), then [QuorumSingleL2RecursiveVerifier](../../contracts/src/QuorumSingleL2RecursiveVerifier.sol), [SingleL2Erc8569Adapter](SingleL2Erc8569Adapter.sol) and [SafeSingleL2Signer](SafeSingleL2Signer.sol). The example uses a threshold-one Safe 1.5.0 with the signer as its only owner and no enabled modules.

- The adapter implements `IQuorumVerifier` (`0xcf61b5e4`) and ERC-165. Supply the Keccak-256 hash of the canonical 48-byte roster root, the expected action digest, the policy word and the complete wire proof. The adapter checks the 113-byte prefix and supports execute, cancel and rotate at C16, C64 and C128.
- The signer takes the adapter address, roster root split into `bytes32` and `bytes16`, and policy word. Prove `actionDigest(safeTxHash, validAfter, validUntil)`. The 448-byte preimage binds the chain, signer, program, roster, policy, Safe transaction hash and window. Use Safe contract signatures (`v = 0`) with payload `uint64BE(validAfter) || uint64BE(validUntil) || proof`. Only execute (`0xa0`) within the inclusive window with nonzero end can return `0x1626ba7e`.
- Both contracts reject delegated verification and pin the immediate dependency by code hash. The adapter probes the verifier program ID. The signer probes ERC-165 for `0xcf61b5e4` and `0xffffffff`. Verify deployment code and immutables independently because an arbitrary contract can self-report these values. The shared [VerifierCall](../ZeroDkgQuorumVerifierAdapter.sol) copies at most one return word and accepts only canonical ABI `true`. Failure yields `false` or `0xffffffff`.

## Prague and Osaka measurements

[Foundry tests](SafeSingleL2.t.sol) gave identical results on both forks with solc 0.8.30. Safe calls use the [vendored 1.5.0 singleton and proxy](../../vectors/quorum/safe-1.5.0/), transfer 1 wei with data `quorum`, check the target and nonce, and reject replay.

**Fixture limitation.** All three committed STARKs sign fixed test actions with a zero calldata hash. The unmodified signer rejects those proofs for the measured Safe transactions. For the Safe rows only, `SingleL2FixtureSigner` maps one computed Safe digest, including its window, to the corresponding fixture digest. The adapter, recursive verifier and AIR evaluator verify each real proof. A separate Safe execution tests the unmodified signer against the real wire parser with the STARK backend replaced by a test probe. A fully bound production-path transaction would need a new proof for that Safe action.

| Path | Capacity | Wire B | Calldata B | Tokens | Execution gas | EIP-7623 total gas | Osaka headroom |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Adapter | 16 | 171,705 | 171,876 | 683,046 | 5,696,043 | 8,449,227 | 8,327,989 |
| Adapter | 64 | 171,545 | 171,716 | 682,352 | 5,696,381 | 8,446,789 | 8,330,427 |
| Adapter | 128 | 172,105 | 172,292 | 684,335 | 5,718,218 | 8,476,558 | 8,300,658 |
| Safe `execTransaction` | 16 | 171,705 | 172,260 | 683,340 | 6,630,763 | 9,385,123 | 7,392,093 |
| Safe `execTransaction` | 64 | 171,545 | 172,100 | 682,646 | 6,629,990 | 9,381,574 | 7,395,642 |
| Safe `execTransaction` | 128 | 172,105 | 172,644 | 684,597 | 6,655,631 | 9,415,019 | 7,362,197 |

Each benchmark starts with cold dependencies. `vm.lastCallGas()` measures execution with zero refunds. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) charges `21,000 + max(execution + 4 × tokens, 10 × tokens)` here, counting one token per zero calldata byte and four per nonzero byte. Headroom subtracts that total from 16,777,216. [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) caps the gas **limit**. Each call also succeeds with a 10,000,000 execution allowance, at most 12,759,388 gas including intrinsic costs for these inputs.

**Gossip limit.** The 171.5–172.1 KB proof alone exceeds [Geth's default 128 KiB transaction pool limit](https://github.com/ethereum/go-ethereum/blob/master/core/txpool/legacypool/legacypool.go#L41-L52) for the entire signed transaction. Standard Geth txpool gossip cannot carry these transactions. Inclusion would require a submission path that accepts oversized transactions.

## Offline reproduction

Run from the repository root with cached Rust dependencies, Foundry and solc 0.8.30. The default quorum suite imports this example. Build both profiles before testing runtime parity.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true FOUNDRY_CONFIG=quorum/foundry.toml
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- generate --out-dir quorum/target/generated
forge fmt --check quorum/examples/single-l2-erc8569/
for profile in default osaka; do
  FOUNDRY_PROFILE="$profile" forge build --force --build-info --ast --sizes
done
for profile in default osaka; do
  FOUNDRY_PROFILE="$profile" forge test --match-path quorum/examples/single-l2-erc8569/SafeSingleL2.t.sol -vv
  FOUNDRY_PROFILE="$profile" forge test
done
python3 quorum/scripts/check_runtime.py
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
```

The adapter and signer runtimes are 2,291 B and 3,274 B respectively. The checker compares both forks, enforces EIP-170 and checks each wrapper's single `STATICCALL` against its immutable target and code hash.
