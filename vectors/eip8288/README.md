# EIP-8288 adapter vectors

Each profile has a tab-separated `cases.tsv` with an ID, origin, operation,
arguments, and expected result. The expected column uses `err:ErrorName` for
input rejections. An exceeded circuit bound is represented by `false`.

| Origin | Provenance |
| --- | --- |
| `upstream` | PR #13057's two dependency hashes and stripped transaction fixture, extracted by the offline checker |
| `derived` | Deterministic inputs and expected outcomes from the pinned specifications, with Keccak-256 and SSZ commitments cross-checked independently of the Rust adapter |
| `local` | Quorum-prefixed messages or local deployment-key bytes and hashes |

Hex byte strings use lower-case digits. `-` is empty, `+` concatenates runs,
and `*N` repeats the preceding hex run N times. Cases use decimals for integer
fields. Arguments are comma-separated. A nested list uses `/`, and SSZ
transaction cases use semicolons between frames and colons between frame fields.
The [wire format](../../docs/eip8288-wire-format.md) defines the byte fields.
The [Python checker](../../scripts/check_eip8288_vectors.py) defines the operand
order for each operation and independently recomputes expected results.

Run the checkers and tests from the repository root.

```sh
python3 -B scripts/check_upstream_lock.py --offline
python3 -B scripts/check_eip8288_vectors.py --offline
python3 -B -m unittest scripts/test_eip8288_adapter_tools.py -v
cargo test --release --locked --offline -p eip8288-adapter
```

The [lockfile](upstream-lock.json) records the origin and SHA-256 digest of each
unmodified CC0 snapshot in [upstream](upstream/). Repository pins preserve the
revision identifiers supplied with the snapshots (`ethereum/evm-pq-verifiers`
uses Git's SHA-256 object format, so its commit ID has 64 hex digits). The
offline checker validates only the format of repository pins. The local
merge-key inventory is separate from Lean's program commitments. See the
[compatibility status](../../docs/eip8288-compatibility.md) for proof coverage.
