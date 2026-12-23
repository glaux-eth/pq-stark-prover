# Fp4Compact128 ERC-8569 Adapter and Safe 1.5.0 Signer

**Unaudited research prototype. Do not use it to authorize real funds or upgrades.**

This standalone example wires [`QuorumCompact128RecursiveVerifier`](../../contracts/src/QuorumCompact128RecursiveVerifier.sol) (`Fp4Compact128`, `< 128 KiB` execute wire, `130.14` finite classical Johnson bits at `C = 16`, `64`, `128`) into a draft [ERC-8569](https://github.com/ethereum/ERCs/pull/2400) `IQuorumVerifier` adapter and an [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) Safe 1.5.0 contract owner.

| File | Role |
| --- | --- |
| [`Fp4Compact128Erc8569Adapter.sol`](Fp4Compact128Erc8569Adapter.sol) | `IQuorumVerifier` (`0xcf61b5e4`) and `IERC165` (`0x01ffc9a7`) adapter pinning `QuorumCompact128RecursiveVerifier` by `EXTCODEHASH` and `PROGRAM_ID` |
| [`SafeFp4Compact128Signer.sol`](SafeFp4Compact128Signer.sol) | Stateless ERC-1271 (`0x1626ba7e`) Safe 1.5.0 owner pinning the ERC-8569 adapter by `EXTCODEHASH` and `IERC165`, plus `safe9of12Policy(epoch)` |
| [`Fp4Compact128Safe.t.sol`](Fp4Compact128Safe.t.sol) | Foundry unit, negative, revert-isolation, 9-of-12 Safe wire-binding, and live Safe 1.5.0 `execTransaction` gas benchmark tests |

## Design invariants

- **Code-hash and program-ID pinning.** `Fp4Compact128Erc8569Adapter` rejects EOAs and `0xef01`-prefixed delegation indicators (including EIP-7702 `0xef0100 || address`), verifies `verifier.PROGRAM_ID() == QuorumCompact128Wire.PROGRAM_ID` at deployment, and rechecks `PROOF_VERIFIER.codehash == VERIFIER_CODE_HASH` before every `STATICCALL`. `QuorumCompact128RecursiveVerifier` itself pins and rechecks all six helper code hashes on every call.
- **Revert isolation.** Both `Fp4Compact128Erc8569Adapter.verifyQuorum` and `SafeFp4Compact128Signer.isValidSignature` execute their downstream call through low-level `staticcall` and accept only a successful, canonical 32-byte ABI `true`. Reverts in the verifier or any helper, malformed/padded return data, code-hash drift, and delegated execution (`address(this) != SELF`) cleanly return `false` or `0xffffffff`.
- **Statement and window binding.** `Fp4Compact128Erc8569Adapter` checks the 113-byte prefix, `Fp4Compact128` tag range (`0x90..0x92`), canonical 48-byte Poseidon2 roster root, `rosterRoot`, `actionDigest`, `policy`, and `QuorumCompact128Wire.PROGRAM_ID`. `SafeFp4Compact128Signer` accepts only `TAG_EXECUTE` (`0x90`), enforces a 16-byte big-endian `(validAfter, validUntil)` signature prefix with `validUntil != 0 && validAfter <= block.timestamp <= validUntil`, and binds `safeTxHash` inside the 448-byte `QuorumCompact128Wire` execute preimage.
- **Safe 1.5.0 only.** Only `isValidSignature(bytes32,bytes)` (`0x1626ba7e`) is implemented; the legacy Safe 1.4.1 `isValidSignature(bytes,bytes)` (`0x20c13b0b`) overload is absent.

## Measured gas and wire sizes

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

## Runtime bytecode and fork parity

Built with `solc 0.8.30`, `via_ir = false`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, `cbor_metadata = false`. All 39 compiled non-test runtimes in the build output are byte-for-byte identical across Prague and Osaka, within the `24,576 B` EIP-170 limit, and contain `0 CLZ`, `0 MODEXP`, and `0` storage/state-changing opcodes in the new contracts.

| Contract | Runtime (B) | EIP-170 (`<= 24,576 B`) | Prague == Osaka | `CLZ` / `MODEXP` | Artifact runtime Keccak-256 |
| --- | ---: | --- | --- | --- | --- |
| `Fp4Compact128Erc8569Adapter` | 2,316 | Pass | Identical | 0 / 0 | `0xb04308b698c00ebf816093171023a97b35103896de4ee0808611aea62030e76b` |
| `SafeFp4Compact128Signer` | 3,277 | Pass | Identical | 0 / 0 | `0x2234f1cda00856d1bd18391ef160546399d9aa2723f68559c50de988baef6292` |
| `Fp4VerifierCall` (library stub) | 31 | Pass | Identical | 0 / 0 | `0x66076029b06c42591444336c42abc937e305980247827a8802a8486c6d97919b` |

Artifact hashes above reflect template runtime bytecode with zeroed immutable slots; deployed instances embed their constructor immutables (`SELF`, verifier address, code hash, roster root, policy word).

## Honest limits

- **Fixture digest binding in the Safe benchmark.** The committed `fp4-compact128-c16-test.bin` vector signs a fixed test preimage (`C = 16`, threshold `1`, epoch `1`). `testSafeLiveFp4Compact128ExecTransactionAndGas` therefore uses a test-only subclass (`FixtureSafeBenchmarkSigner`) that runs the full `SafeFp4Compact128Signer` window validation and `actionDigest` hashing, remaps only the single expected `safeTxHash` to the fixture digest, and verifies the real 125,985-byte STARK proof through `Fp4Compact128Erc8569Adapter` and all six pinned `QuorumCompact128RecursiveVerifier` helpers. Production 9-of-12 `SafeFp4Compact128Signer` preimage binding (`safe9of12Policy(1)`, `TAG_EXECUTE = 0x90`, 448-byte execute preimage) is exercised end to end against real Safe 1.5.0 in `testSafe9of12WireBindingE2E`.
- **The hash pins are trust on first use.** Each constructor records whatever code is at the supplied address. `PROGRAM_ID()` and `supportsInterface` are self-reported, so they catch wiring mistakes, not a malicious dependency. Before use, check the deployed adapter and `QuorumCompact128RecursiveVerifier` runtimes, including immutables, and use no proxy for either.
- **Unaudited prototype.** Neither the `Fp4Compact128` verifier stack nor this example has undergone an external security audit.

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

The cold standalone Safe row needs `--isolate`. Add `FOUNDRY_PROFILE=osaka` and the Osaka output paths above for the second fork:

```sh
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/fp4-erc8569 \
  forge test --offline --isolate --out quorum/target/fp4-erc8569-out \
  --cache-path quorum/target/fp4-erc8569-cache \
  --match-path 'quorum/examples/fp4-erc8569/*.t.sol' \
  --match-test testSafeLiveFp4Compact128ExecTransactionAndGas -vv
```
