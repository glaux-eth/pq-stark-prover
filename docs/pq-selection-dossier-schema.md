# Signature selection dossier schema

[`render_pq_selection_dossier.py`](../scripts/render_pq_selection_dossier.py) turns a JSON bundle of measurement receipts into a Markdown comparison of six post-quantum signature schemes. It needs Python 3 and nothing outside the standard library.

The script never estimates a number. A value without a receipt appears as `UNMEASURED`, even if a similar scheme, capacity or fork has one.

The output is a research comparison. Do not use it to protect real funds.

## Usage

```sh
# Write an empty bundle. An existing file is never overwritten.
python3 scripts/render_pq_selection_dossier.py template --out bundle.json

# Check the bundle.
python3 scripts/render_pq_selection_dossier.py validate bundle.json

# Write the dossier.
python3 scripts/render_pq_selection_dossier.py render bundle.json --out dossier.md

# In CI, fail if the committed dossier is out of date.
python3 scripts/render_pq_selection_dossier.py render bundle.json --check dossier.md
```

| Exit status | Meaning |
| ---: | --- |
| 0 | Success |
| 1 | The bundle is invalid, or the dossier differs from the rendered output |
| 2 | Wrong arguments, a file could not be read or written, or `template` found an existing file |

The same bundle content gives the same output bytes. The order of object keys does not matter. The header of the dossier records a SHA-256 of the bundle.

## Schemes

A bundle must contain all six schemes under these keys. The script fixes each scheme's tier and flags.

| Key | Tier | `experimental` | `stateful` |
| --- | --- | --- | --- |
| `slh-dsa-sha2-128s` | `NIST_FINAL` | `false` | `false` |
| `leansphincs-160` | `ETHEREUM_RESEARCH` | `false` | `false` |
| `falcon-512` | `NIST_DRAFT` | `false` | `false` |
| `ml-dsa-65` | `NIST_FINAL` | `false` | `false` |
| `calendar-shrincs` | `EXPERIMENTAL` | `true` | `true` |
| `lean-xmss-poseidon2` | `ETHEREUM_RESEARCH` | `false` | `true` |

A stateful scheme carries a warning: restoring an old backup, cloning a key or losing a state write can reuse a one-time leaf and allow forgery.

The notes on hardware signing and durability beyond 2029 are fixed qualitative judgments. They are not measurements, and a bundle cannot change them.

## Bundle layout

```json
{
  "schema": "pq-selection-dossier/1",
  "release": "v1.0.0",
  "schemes": {
    "slh-dsa-sha2-128s": {
      "experimental": false,
      "stateful": false,
      "direct_1sig": null,
      "direct_2sig": null,
      "stark_l2": { "C16": null },
      "offchain_prover_distinct_keys": { "C16": null },
      "testnet_receipts": null
    }
  }
}
```

This example shows one scheme. A valid bundle has all six.

| Section | Holds |
| --- | --- |
| `direct_1sig` | One transaction verifying one signature |
| `direct_2sig` | One transaction verifying a two-signature wallet quorum |
| `stark_l2` | One proof transaction for each capacity |
| `offchain_prover_distinct_keys` | Prover time and memory for each capacity, using a different key for each signature |
| `testnet_receipts` | A list of transactions included on a chain |

The capacities are `C16`, `C64` and `C128` for the single-statement proof, and `C256`, `C1024`, `C4096` and `C16384` for the merge tree.

A cell or a section that is `null` or absent is unmeasured. Unknown fields, schemes and capacities are errors, so a misspelled name cannot silently hide a result.

## Receipts

A receipt must contain every field listed for its section. A measured value may be `null` if that run did not record it, but at least one must be present. All other fields must have a value. Do not add a computed field. The script derives those itself.

| Section | Fields that need a value | Measured values that may be `null` |
| --- | --- | --- |
| `direct_1sig`, `direct_2sig` | `fork`, `source` | `exec_gas`, `tx_gas_eip7623`, `wire_bytes`, `runtime_bytes` |
| `stark_l2` | `fork`, `source`, `soundness_bits`, `signature_verification` | `exec_gas`, `tx_gas_eip7623`, `proof_bytes`, `wire_bytes`, `runtime_bytes` |
| `offchain_prover_distinct_keys` | `source`, `soundness_bits`, `signature_verification`, `distinct_keys`, `runs`, `hardware` | `prover_median_s`, `peak_rss_mb` |
| `testnet_receipts` | `path`, `chain_id`, `tx_hash`, `fork`, `tx_gas_eip7623`, `rpc_receipt`, `source`, and the `capacity` field | `exec_gas`, `wire_bytes` |

Every `calendar-shrincs` receipt also needs `signing_path`. Use `fast` or `fallback`. Proofs and prover runs may also use `mixed`.

| Field | Meaning |
| --- | --- |
| `fork` | `prague` or `osaka` |
| `exec_gas` | Execution gas of the measured call, without intrinsic or calldata gas |
| `tx_gas_eip7623` | Gas charged for the whole transaction under EIP-7623 |
| `proof_bytes` | Bare serialized proof payload before ABI framing and the signed transaction envelope (`stark_l2` only) |
| `wire_bytes` | Size of the whole signed RLP transaction as sent to the transaction pool (envelope, ABI framing and signature or proof payload). Never put bare `proof_bytes`, raw signature bytes or unframed calldata here |
| `runtime_bytes` | Total deployed code size of the verifier contracts |
| `soundness_bits` | Soundness estimate of the proof profile, above 0 and at most 512 |
| `signature_verification` | `in_proof` if the proof checks the signatures, or `external` if they are checked elsewhere |
| `distinct_keys` | Number of signatures proved, each with its own key. It cannot exceed the capacity |
| `runs` | Number of runs behind the median |
| `prover_median_s` | Median prover time in seconds |
| `peak_rss_mb` | Peak resident memory, where 1 MB is 1,000,000 bytes |
| `hardware` | The machine that ran the prover, on one line |
| `source` | The command, file or page that produced the numbers, on one line |
| `path` | `direct_1sig`, `direct_2sig` or `stark_l2` |
| `capacity` | A capacity for `stark_l2`, otherwise `null` |
| `chain_id` | Chain of the transaction. Local development chains 1337 and 31337 are rejected |
| `tx_hash` | `0x` and 64 hex digits. Each hash may appear once in a bundle |
| `rpc_receipt` | The `result` object returned by `eth_getTransactionReceipt` |

## Checks

Validation rejects:

- duplicate JSON keys, `NaN` and infinity
- numbers that are zero, negative or of the wrong type
- `tx_gas_eip7623` below 21,000, or below `exec_gas` plus 21,000
- `stark_l2` receipts where `wire_bytes <= proof_bytes` (the signed transaction must exceed the bare proof payload)
- an included Osaka transaction above the 16,777,216 gas cap of EIP-7825
- an `rpc_receipt` that failed, contains non-finite numbers, or whose hash or `gasUsed` differs from the receipt fields
- a `prover_median_s` too small to produce a finite throughput

A local measurement above the cap is accepted and marked `OVER CAP`, since it shows that the transaction does not fit.

These checks run offline. They catch missing context and copying mistakes, but they cannot prove that a number is real. A person could write a false source or RPC receipt. Before relying on an on-chain row, fetch the transaction from a node and confirm the chain and gas used:

```sh
cast receipt <tx_hash> gasUsed --rpc-url <url>
cast chain-id --rpc-url <url>
```

On-chain receipts are listed in their own table. They never fill a `direct_1sig`, `direct_2sig` or `stark_l2` cell.

## Derived values

| Value | Definition |
| --- | --- |
| `osaka_headroom_gas` | `16,777,216 - tx_gas_eip7623` on `osaka` receipts; `NOT_COMPARABLE` on `prague` receipts |
| `txpool_128kib_ok` | `wire_bytes <= 131,072` (measured on the full signed RLP transaction, never bare `proof_bytes`) |
| `break_even_signers_vs_1sig` | Smallest number of separate `direct_1sig` transactions whose total gas is greater than the proof's `tx_gas_eip7623` |
| `prover_throughput_sigs_per_hour` | `distinct_keys * 3600 / prover_median_s` |

A derived value is `UNMEASURED` if an input is missing. It is `NOT_COMPARABLE`, listing every active reason, when the inputs exist but do not describe the same thing:

- `osaka_headroom_gas` is requested for a `prague` receipt
- the two receipts use different forks
- the two `calendar-shrincs` receipts use different signing paths
- the proof does not check the signatures itself
- the proof has fewer than 96 soundness bits

The last two rules also apply to prover throughput.

A break-even count above the capacity of the proof is marked `above capacity`.
