# Quartic Goldilocks on the EVM (`fp4-bench`)

**Unaudited research benchmark. Nothing in the quorum verifier uses this code.**

The example ports the [`fp4-goldilocks`](../../../fp4/README.md) arithmetic and K384 transcript to Solidity
and checks them bit for bit against the Rust golden vectors. The design rationale, parity matrix and v0.5.0
constraints live in [`quorum/docs/fp4-leansphincs-v050-bench.md`](../../docs/fp4-leansphincs-v050-bench.md).

| File | Role |
| --- | --- |
| [`GoldilocksExt4.sol`](GoldilocksExt4.sol) | `GoldilocksExt4` library and the standalone deployable `GoldilocksExt4Bench` harness |
| [`GoldilocksExt4.t.sol`](GoldilocksExt4.t.sol) | Golden parity tests and the six isolated gas probes |

An `Fp4` value `a + b w + c w² + d w³` with `w⁴ = 7` is one word `(a << 192) | (b << 128) | (c << 64) | d`,
the same 32 bytes as `Fp4::to_be_bytes`. Arithmetic always returns canonical limbs. `isCanonical` rejects
any limb `≥ p` and must guard every untrusted word.

## Reproduce

Follow the [offline reproduction steps](../../README.md#offline-reproduction) first. Forge also compiles
`quorum/contracts/src`, which imports the staged `quorum/target/solidity-deps`. Separate `--out` and
`--cache-path` directories keep `quorum/out` and `quorum/out-osaka` clean for `check_runtime.py`.

```sh
export CARGO_NET_OFFLINE=true FOUNDRY_OFFLINE=true
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/fp4-bench \
  forge test --offline --out quorum/target/fp4-bench-out --cache-path quorum/target/fp4-bench-cache \
  --match-path 'quorum/examples/fp4-bench/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_PROFILE=osaka FOUNDRY_TEST=quorum/examples/fp4-bench \
  forge test --offline --out quorum/target/fp4-bench-out-osaka --cache-path quorum/target/fp4-bench-cache-osaka \
  --match-path 'quorum/examples/fp4-bench/*.t.sol' -vv
FOUNDRY_CONFIG=quorum/foundry.toml forge fmt --check quorum/examples/
```

`-vv` prints one `log_named_uint` line per probe (`testBenchMul`, `testBenchSquare`, `testBenchInv`,
`testBenchHorner65`, `testBenchK384SqueezeFp4`, `testBenchFriFold8`) and the runtime size of
`GoldilocksExt4Bench` (`testBenchRuntimeSize`). Compare the two forks' runtime bytecode with:

```sh
diff <(jq -r .deployedBytecode.object quorum/target/fp4-bench-out/GoldilocksExt4.sol/GoldilocksExt4Bench.json) \
  <(jq -r .deployedBytecode.object quorum/target/fp4-bench-out-osaka/GoldilocksExt4.sol/GoldilocksExt4Bench.json)
```

## Measurements

Measured with Solidity 0.8.30 (`via_ir = false`, 10,000 optimizer runs, no metadata) on both Prague and
Osaka profiles (`22/22` tests passing, byte-identical `GoldilocksExt4Bench` runtime bytecode):

| Probe | Prague gas | Osaka gas |
| --- | ---: | ---: |
| `mul` | 507 | 507 |
| `square` | 378 | 378 |
| `inv` | 6,016 | 6,016 |
| `horner65` (degree 64) | 59,418 | 59,418 |
| `k384SqueezeFp4` (golden `d75717e4…` state) | 1,519 | 1,519 |
| `friFold8Fp4` | 14,452 | 14,452 |
| `GoldilocksExt4Bench` runtime bytes | 5,620 | 5,620 |
