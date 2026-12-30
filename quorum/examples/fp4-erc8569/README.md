# Fp4Compact128 (V1 & V2) ERC-8569 Adapters and Safe 1.5.0 Signers

**Unaudited research prototype. Do not use it to authorize real funds or upgrades.**

**Safe 1.5.0 fund-lock warning (#128).** Do not deploy either `Fp4Compact128` signer (V1 or V2) as the sole owner on a chain with Osaka's EIP-7825 `16,777,216` transaction gas cap. EIP-150 forwarding through nested calls can push the required `execTransaction` gas limit above the cap and lock the Safe's funds. The [Single-Statement L2 signer](../single-l2-erc8569/README.md) is a lower-gas option. An independent backup owner can provide a recovery path if the Safe threshold lets that owner act without the quorum.

This standalone example wires two `< 128 KiB` recursive STARK verifiers into draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400) `IQuorumVerifier` adapters and [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) Safe 1.5.0 contract owners:

- **V1 (`Fp4Compact128`)**: [`QuorumCompact128RecursiveVerifier`](../../contracts/src/QuorumCompact128RecursiveVerifier.sol) (`< 128 KiB` execute wire, `130.14` finite classical Johnson bits at `C = 16`, `64`, `128`, wire tags `0x90..0x92`).
- **V2 (`Fp4Compact128 V2`)**: [`QuorumCompact128V2RecursiveVerifier`](../../contracts/src/QuorumCompact128V2RecursiveVerifier.sol) (mixed-radix `(8, 8, 4)` K320 FRI, `123,033 B` analytical execute wire bound, `129.16` finite classical Johnson bits at `C = 64` and `C = 128`, wire tags `0xb0..0xb2`; **`C = 16` is explicitly rejected**).

| File | Role |
| --- | --- |
| [`Fp4Compact128Erc8569Adapter.sol`](Fp4Compact128Erc8569Adapter.sol) | V1 `IQuorumVerifier` (`0xcf61b5e4`) and `IERC165` (`0x01ffc9a7`) adapter pinning `QuorumCompact128RecursiveVerifier` by `EXTCODEHASH` and `PROGRAM_ID`, plus shared `Fp4VerifierCall` library |
| [`SafeFp4Compact128Signer.sol`](SafeFp4Compact128Signer.sol) | V1 stateless ERC-1271 (`0x1626ba7e`) Safe 1.5.0 owner pinning the V1 adapter by `EXTCODEHASH` and `IERC165`, plus `safe9of12Policy(epoch)` (`C = 16`) |
| [`Fp4Compact128Safe.t.sol`](Fp4Compact128Safe.t.sol) | V1 Foundry unit, negative, revert-isolation, 9-of-12 Safe wire-binding, and live Safe 1.5.0 `execTransaction` gas benchmark tests |
| [`Fp4Compact128V2Erc8569Adapter.sol`](Fp4Compact128V2Erc8569Adapter.sol) | V2 `IQuorumVerifier` (`0xcf61b5e4`) and `IERC165` (`0x01ffc9a7`) adapter pinning `QuorumCompact128V2RecursiveVerifier` by `EXTCODEHASH` and `QuorumCompact128V2Wire.PROGRAM_ID`, enforcing `C = 64` or `C = 128` |
| [`SafeFp4Compact128V2Signer.sol`](SafeFp4Compact128V2Signer.sol) | V2 standalone stateless ERC-1271 (`0x1626ba7e`) Safe 1.5.0 owner pinning the V2 adapter by `EXTCODEHASH` and `IERC165`, rejecting `C = 16`, plus `safe9of12PolicyV2(epoch)` (`C = 64`) |
| [`Fp4Compact128V2Safe.t.sol`](Fp4Compact128V2Safe.t.sol) | V2 Foundry unit, negative (`C = 16`, cross-profile, delegated EOA, code-hash drift), 9-of-12 `C = 64` Safe wire-binding, and live `C = 64` / `C = 128` Safe 1.5.0 `execTransaction` gas benchmark tests |

## Design invariants

- **Code-hash and program-ID pinning.** Both `Fp4Compact128Erc8569Adapter` and `Fp4Compact128V2Erc8569Adapter` reject empty code and all `0xef`-prefixed bytecode, including EIP-7702 `0xef0100 || address` and future `0xef`-prefixed indicators, verify `verifier.PROGRAM_ID()` against their respective wire library (`QuorumCompact128Wire.PROGRAM_ID` for V1; `QuorumCompact128V2Wire.PROGRAM_ID = keccak256("glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320")` for V2) at deployment, and recheck `PROOF_VERIFIER.codehash == VERIFIER_CODE_HASH` before every `STATICCALL`. Both recursive verifiers pin and recheck all six helper code hashes on every call.
- **Revert isolation.** All four concrete contracts execute their single runtime downstream call through `Fp4VerifierCall.check` (low-level `staticcall` copying at most 32 bytes and accepting only canonical ABI `true`). Reverts in the verifier or any helper, malformed/padded return data, code-hash drift, and delegated execution (`address(this) != SELF`) cleanly return `false` or `0xffffffff`.
- **Statement, capacity, and window binding.** V1 accepts `0x90..0x92` at `C = 16`, `64`, `128`. V2 accepts `0xb0..0xb2` and **explicitly enforces `C = 64` or `C = 128`** in both `Fp4Compact128V2Erc8569Adapter.verifyQuorum` and `SafeFp4Compact128V2Signer`'s constructor (reverting `InvalidPolicy()` on `C = 16` or epoch `0`). Both signers accept only `TAG_EXECUTE` (`0x90` for V1, `0xb0` for V2), enforce a 16-byte big-endian `(validAfter, validUntil)` signature prefix with `validUntil != 0 && validAfter <= block.timestamp <= validUntil`, and bind `safeTxHash` inside the 448-byte execute preimage.
- **Safe 1.5.0 only.** Only `isValidSignature(bytes32,bytes)` (`0x1626ba7e`) is implemented; the legacy Safe 1.4.1 `isValidSignature(bytes,bytes)` (`0x20c13b0b`) overload is absent in both V1 and V2 signers.

## Measured gas and wire sizes

### V1 (`Fp4Compact128`, `C = 16`)

**Historical `v0.7.0` baseline.** V1 gas measurements with the [`v1.2.0` `QuorumFp4WindowEval`](../../docs/fp4-v120-gas-cut.md) are pending.

Measurements use the committed production-L2 `Fp4Compact128` C16 vector [`fp4-compact128-c16-test.bin`](../../vectors/quorum/fp4-compact128-c16-test.bin) (`125,985 B`, Keccak-256 `0xfd59c17dfcfcef222dd67ddd172a87f8f994762fe777d290ed13cf56d17862a1`) and vendored Safe 1.5.0 bytecode (`Safe.bin`, `SafeProxy.bin`) on both **Prague** and **Osaka** (identical figures on both forks). Total transaction gas uses EIP-7623: `21,000 + max(execution + 4 * tokens, 10 * tokens)` with `tokens = 4 * calldata_bytes - 3 * zero_bytes`, compared against the Osaka EIP-7825 per-transaction cap of `16,777,216` gas.

| Path | Wire / Calldata (B) | Zero bytes | EIP-7623 tokens | Execution gas | Total EIP-7623 tx gas | Delta vs `16,777,216` cap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct `QuorumCompact128RecursiveVerifier.verifyQuorumProof` | 125,985 / 126,148 | 1,011 | 501,559 | 14,138,612 | **16,165,848** | `-611,368` (fits) |
| `Fp4Compact128Erc8569Adapter.verifyQuorum` | 125,985 / 126,180 | 1,011 | 501,687 | 14,199,264 | **16,227,012** | `-550,204` (fits) |
| `SafeFp4Compact128Signer.isValidSignature` | 126,001 / 126,116 | 981 | 501,521 | 14,257,346 | **16,284,430** | `-492,786` (fits) |
| Real Safe 1.5.0 `execTransaction` (non-isolated test call) | 125,985 / 126,532 | 1,393 | 501,949 | 14,807,733 | **16,836,529** | `+59,313` (over cap) |
| Real Safe 1.5.0 `execTransaction` (cold `--isolate` standalone tx) | 125,985 / 126,532 | 1,393 | 501,949 | 14,840,733 | **16,869,529** | `+92,313` (over cap) |

Key takeaways from the live Safe 1.5.0 measurement:

- **Wire size fits under 128 KiB.** The proof is `125,985 B` (`< 128,225 B` analytical bound) and the full Safe 1.5.0 `execTransaction` calldata is `126,532 B`. The `131,072 B` P2P limit applies to the whole signed transaction, not only calldata. The [envelope model](../../docs/wire-pack-l2-compact128.md#wire-and-signing) gives `126,648 B` for this proof (`4,424 B` spare) and `128,888 B` at the analytical wire bound (`2,184 B` spare).
- **Adapter and ERC-1271 overhead are near the EVM floor.** Forwarding a `126 KB` calldata slice across a `STATICCALL` has an irreducible memory-expansion + `CALLDATACOPY` cost of ~`54k` gas. `Fp4Compact128Erc8569Adapter` adds `+60,652` gas over direct verification and `SafeFp4Compact128Signer` adds `+58,082` gas over the adapter. In a non-isolated run the signer constructor has already warmed the adapter, so a standalone `isValidSignature` transaction costs `2,500` gas more.
- **Safe 1.5.0 `bytes memory signatures` overhead pushes single-tx Safe execution over Osaka.** Safe 1.5.0's immutable `execTransaction(..., bytes memory signatures)` plus `SafeProxy` delegatecall adds ~`550k–583k` gas (decoding `signatures` into memory, allocating a second copy for `isValidSignature`, and executing the 1-wei `"quorum"` target call). That puts a single-transaction Safe 1.5.0 execution `59,313` gas (warm) to `92,313` gas (cold standalone) above Osaka's `16,777,216` per-tx cap. **This Safe transaction cannot be included on Osaka.**
- **The deltas compare gas used, but EIP-7825 caps the gas limit.** [EIP-150](https://eips.ethereum.org/EIPS/eip-150) withholds 1/64 of the remaining gas at every nested call, so the required limit exceeds gas used. These are calculations from the table, not measurements with a capped limit, and they exclude any extra headroom for the verifier's own helper calls:
  - A transaction at the cap leaves about `320k` gas of usable headroom on the adapter path, but only about `36k` on the ERC-1271 path. A wire at the `128,225 B` bound adds up to `35,840` calldata gas plus Merkle hashing, so the ERC-1271 path may not fit for every proof.
  - The Safe path nests four calls above the verifier and needs a gas limit roughly `0.9M` above gas used. Fitting it under the cap requires a verifier saving on the order of `1M` gas, not only the `92,313` gas excess.
  - A `calldata`-only account or controller calling `Fp4Compact128Erc8569Adapter` directly avoids the Safe memory copies. No such integration is implemented or measured here.

### V2 (`Fp4Compact128 V2`, `C = 64` and `C = 128`)

V2 measurements use the committed production-geometry `K320` `(8, 8, 4)` fixtures [`fp4-compact128-v2-c64-test.bin`](../../vectors/quorum/fp4-compact128-v2-c64-test.bin) (`120,833 B`, Keccak-256 `0x80562a21d09d8eebc76e68a5432ec4f4d62e7fa39a5bdb2295092d3c607cfaa6`) and [`fp4-compact128-v2-c128-test.bin`](../../vectors/quorum/fp4-compact128-v2-c128-test.bin) (`120,473 B`, Keccak-256 `0x0a80561bbc0397d0e4e1ddf1efff0f51d9ac9717e25c4ab28c297d109214c15d`) with `v1.2.0` [`QuorumFp4WindowEval`](../../docs/fp4-v120-gas-cut.md#release-measurements) (`22,464 B`, `2,112 B` EIP-170 headroom) and vendored Safe 1.5.0 bytecode on both **Prague** and **Osaka** under `--isolate` (identical figures on both forks). The proofs are `10,239 B` and `10,599 B` below the `131,072 B` (128 KiB) mempool limit. At the `123,033 B` analytical execute wire bound, the modeled signed adapter transaction is `123,320 B` and the Safe envelope is `123,704 B`.

| Path | Capacity | Wire / Calldata (B) | Zero bytes | EIP-7623 tokens | Execution gas | Total EIP-7623 gas used | Fits Osaka gas limit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Direct `QuorumCompact128V2RecursiveVerifier.verifyQuorumProof` | 64 | 120,833 / — | — | — | 13,891,273 | **15,837,613** | Yes |
| Direct `QuorumCompact128V2RecursiveVerifier.verifyQuorumProof` | 128 | 120,473 / — | — | — | 14,046,409 | **15,986,137** | Yes |
| `Fp4Compact128V2Erc8569Adapter.verifyQuorum` | 64 | 120,833 / 121,028 | 882 | 481,466 | 13,948,576 | **15,895,440** | Yes |
| `Fp4Compact128V2Erc8569Adapter.verifyQuorum` | 128 | 120,473 / 120,644 | 922 | 479,810 | 14,103,490 | **16,043,730** | Yes |
| Standalone ERC-1271 (fixture signer) | 64 | 120,849 / 120,964 | 852 | 481,300 | 14,005,739 | **15,951,939** | Yes |
| Standalone ERC-1271 (fixture signer) | 128 | 120,489 / 120,612 | 924 | 479,676 | 14,160,403 | **16,100,107** | Yes |
| Real Safe 1.5.0 `execTransaction` (cold `--isolate`) | 64 | 120,833 / 121,380 | 1,264 | 481,728 | 14,559,976 | **16,507,888** | No |
| Real Safe 1.5.0 `execTransaction` (cold `--isolate`) | 128 | 120,473 / 121,028 | 1,336 | 480,104 | 14,712,838 | **16,654,254** | No |

- **Direct, adapter, and standalone ERC-1271 fit Osaka's `16,777,216` gas limit.** Pricing all calldata bytes as nonzero, direct verification totals `15,848,209` (`C = 64`) and `15,997,201` (`C = 128`). The `v1.2.0` `WindowEval` cut brings both standalone ERC-1271 checks under the capped budget (flipping them from `No` to `Yes` under [EIP-150](https://eips.ethereum.org/EIPS/eip-150) forwarding).
- **Safe 1.5.0 `execTransaction` gas *used* drops below `16,777,216`, but its required gas *limit* still exceeds the Osaka cap.** Total gas *used* is `16,507,888` fixture / `16,523,056` all-nonzero at `C = 64`, and `16,654,254` fixture / `16,670,286` all-nonzero at `C = 128`. Under EIP-150's 63/64 rule across four nested calls, both transactions still fail at the capped limit (`_checkSafeFailsAtOsakaCap` in `Fp4Compact128V2Safe.t.sol` verifies this). Foundry includes intrinsic gas in the isolated Safe `CALL` measurement; the execution column subtracts it once. The [Single-Statement L2 example](../single-l2-erc8569/README.md) measures `9.38M–9.42M` total gas for Safe 1.5.0 execution.

## Runtime bytecode and fork parity

Built with `solc 0.8.30`, `via_ir = false`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, `cbor_metadata = false`. `quorum/scripts/check_example_runtime.py fp4-erc8569` verified that all **51** compiled non-test runtimes in the build output are byte-for-byte identical across Prague and Osaka, fit within the `24,576 B` EIP-170 limit, and contain no `CLZ`. In the four concrete adapters and signers, `HARDENED_CALLS["fp4-erc8569"]` checks for the absence of storage opcodes and requires exactly one `STATICCALL` at the pinned `Fp4VerifierCall` source site.

| Contract | Runtime (B) | EIP-170 (`<= 24,576 B`) | Prague == Osaka | `CLZ` / `MODEXP` | Artifact runtime Keccak-256 |
| --- | ---: | --- | --- | --- | --- |
| `Fp4Compact128Erc8569Adapter` | 2,316 | Pass | Identical | 0 / 0 | `0xb04308b698c00ebf816093171023a97b35103896de4ee0808611aea62030e76b` |
| `SafeFp4Compact128Signer` | 3,277 | Pass | Identical | 0 / 0 | `0x2234f1cda00856d1bd18391ef160546399d9aa2723f68559c50de988baef6292` |
| `Fp4Compact128V2Erc8569Adapter` | 2,338 | Pass | Identical | 0 / 0 | `0x8ad9df1e7b0f42b017531935fc0f8d6977e1ae0e89654b403de2c3085194c007` |
| `SafeFp4Compact128V2Signer` | 3,277 | Pass | Identical | 0 / 0 | `0x91e6bcfad5f0b580abfafeb083836e97df9704bb1d898ee67588099dcf276613` |
| `Fp4VerifierCall` (library stub) | 31 | Pass | Identical | 0 / 0 | `0x66076029b06c42591444336c42abc937e305980247827a8802a8486c6d97919b` |

Artifact hashes above reflect template runtime bytecode with zeroed immutable slots; deployed instances embed their constructor immutables (`SELF`, verifier address, code hash, roster root, policy word).

## Honest limits

- **Fixture digest binding in the Safe benchmarks.** The committed V1 (`fp4-compact128-c16-test.bin`, `C = 16`) and V2 (`fp4-compact128-v2-c64-test.bin`, `C = 64`; `fp4-compact128-v2-c128-test.bin`, `C = 128`) vectors sign fixed test preimages (threshold `1`, epoch `1`). `testSafeLiveFp4Compact128ExecTransactionAndGas`, `testV2SafeLiveC64ExecTransactionAndGas`, and `testV2SafeLiveC128ExecTransactionAndGas` therefore use test-only subclasses (`FixtureSafeBenchmarkSigner` and `FixtureSafeV2BenchmarkSigner`) that run full window validation and `actionDigest` hashing, remap only the single expected `safeTxHash` to the fixture digest, and verify the real STARK proofs through the respective adapter and all six pinned recursive verifier helpers. Production 9-of-12 execute preimage binding is exercised end to end against real Safe 1.5.0 in `testSafe9of12WireBindingE2E` (V1 `safe9of12Policy(1)`, `C = 16`, `0x90`) and `testV2Safe9of12WireBindingE2E` (V2 `safe9of12PolicyV2(1)`, `C = 64`, `0xb0`).
- **The hash pins are trust on first use (TOFU).** Each constructor records whatever code is at the supplied address. `PROGRAM_ID()` and `supportsInterface` are self-reported, so they catch wiring mistakes, not a malicious dependency. Before use, independently verify the deployed adapter and recursive verifier runtimes, including immutables, and use no proxy for either.
- **Unaudited prototype.** Neither the `Fp4Compact128` V1/V2 verifier stacks nor this example has undergone an external security audit.

## Reproduction

Run from the repository root (after staging `quorum/target/solidity-deps` via `quorum-prover generate --out-dir quorum/target/generated`):

```sh
FOUNDRY_CONFIG=quorum/foundry.toml forge fmt --check quorum/examples/fp4-erc8569/
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/fp4-erc8569 \
  forge test --offline --out quorum/target/fp4-erc8569-out \
  --cache-path quorum/target/fp4-erc8569-cache \
  --match-path 'quorum/examples/fp4-erc8569/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/fp4-erc8569 \
  forge test --offline --out quorum/target/fp4-erc8569-out-osaka \
  --cache-path quorum/target/fp4-erc8569-cache-osaka \
  --match-path 'quorum/examples/fp4-erc8569/*.t.sol' -vv
python3 quorum/scripts/check_example_runtime.py fp4-erc8569
```

Cold standalone gas rows need `--isolate`. Add `FOUNDRY_PROFILE=osaka` and the Osaka output paths above for the second fork:

```sh
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/fp4-erc8569 \
  forge test --offline --isolate --out quorum/target/fp4-erc8569-out \
  --cache-path quorum/target/fp4-erc8569-cache \
  --match-path 'quorum/examples/fp4-erc8569/*.t.sol' \
  --match-test 'testSafeLiveFp4Compact128ExecTransactionAndGas|testV2AdapterLiveVerifyQuorumAndGas|testV2SafeLiveC(64|128)ExecTransactionAndGas' -vv
```
