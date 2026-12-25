# v1.0.0 testnet benchmark runbook

**Unaudited research. Testnets only. Never use these contracts, keys or proofs to protect real funds.**

This runbook covers the six-scheme `v0.9.0 -> v1.0.0` testnet pipeline (`slh-dsa-sha2-128s`,
`leansphincs-160`, `falcon-512`, `ml-dsa-65`, `calendar-shrincs`, and `lean-xmss-poseidon2`):

- [`scripts/deploy_v1_testnet_verifiers.py`](../../scripts/deploy_v1_testnet_verifiers.py) plans
  the 32-role deployment DAG, estimates static gas, and verifies manifests read-only (see the
  [deployment guide](../../docs/v1-testnet-deployment-guide.md)).
- [`run_v1_testnet_campaign.py`](../scripts/run_v1_testnet_campaign.py) plans, preflights,
  broadcasts (with a durable write-before-sign journal), and checks receipts across all six schemes.
- [`v1_testnet_matrix.py`](../scripts/v1_testnet_matrix.py) reads live receipts without signing
  and renders the *Glaux Signature Selection* report. `collect` calls `eth_chainId`,
  `eth_getTransactionReceipt`, `eth_getTransactionByHash`, `eth_getCode`, `eth_call` and
  `eth_getBlockByNumber`, takes no private key, and omits RPC URLs from its output.
- [`verify_v1_publication_bundle.py`](../../scripts/verify_v1_publication_bundle.py) checks saved
  campaign evidence, receipts, and independent local runtime pins offline before publication.

Published live 4-chain Sepolia direct verification receipts (`48/48` `distinct_keys` transactions)
and Ethereum Sepolia `Fp4Compact128V2` receipts (`C64`/`C128`, under `128 KiB`; repeated-inactive-group
fixtures, not `distinct_keys` evidence) are in
[`quorum/reports/v1-testnet/README.md`](../reports/v1-testnet/README.md).

Run every command from the repository root.

## 1. What can be measured today

| Scheme | Direct 1 and 2 signatures | STARK aggregated |
| --- | --- | --- |
| `slh-dsa-sha2-128s` | Yes (`DirectSlhQuorumErc8569Verifier.sol`, section 3.4) | Yes (`Fp3` N = 2, 16, 64, 128; single-L2 C16/C64/C128; `Fp4Compact128V2` C64/C128). Merge Tree L2 verifier has C16–C16384 keys (only C16 Compact proof measured; synthetic records) |
| `leansphincs-160` | Yes (`DirectLeanSphincsQuorumErc8569Verifier.sol`, section 3.4) | Yes (L0 + L1 + L2 Solidity in `quorum/examples/leansphincs-stark-l2/`) |
| `falcon-512` | Yes (`quorum/examples/direct-falcon512/`) | Yes (L0 + L1 + L2 Solidity in `quorum/examples/falcon512-stark-l2/`) |
| `ml-dsa-65` | Yes (`quorum/examples/direct-mldsa65/`) | Yes (L0 + L1 + L2 Solidity in `quorum/examples/mldsa65-stark-l2/`) |
| `calendar-shrincs` (experimental) | Yes (`DirectCalendarShrincsVerifier.sol` & `DirectCalendarShrincsQuorumErc8569Verifier.sol`) | Yes (L0 + L1 + L2 Solidity in `quorum/examples/calendar-shrincs-stark-l2/`) |
| `lean-xmss-poseidon2` (stateful) | Yes (`quorum/examples/direct-lean-xmss/`) | Yes (L0 + L1 + L2 Solidity in `quorum/examples/lean-xmss-stark-l2/`) |

Leave the other slots empty. The report prints them as `TBD (unmeasured)`. The harness accepts rows
from a verifier you supply yourself; record its source and commit beside your plan.
The [merge tree](merge-tree-scaling.md) is a prototype that cannot authorize a transaction.

## 2. Before you send anything

- **Fork and gas cap.** The derived fields `eip7623FloorGas` and the 21,000 base in `t*_gas`
  describe the Prague/Osaka schedule. Ethereum Sepolia, Base Sepolia, and OP Sepolia enforce the
  EIP-7825 transaction gas cap (`16,777,216`). Arbitrum Sepolia enforces ArbOS 51's `32,000,000`
  L2 execution cap (excluding `gasUsedForL1`). If a testnet runs a later fork that reprices
  transactions, `gasUsed` is still what the chain charged, but those derived figures no longer
  apply. Check first.
- **Public mempool `128 KiB` ceiling.** Geth's default transaction pool rejects signed Type-2
  transactions above `128 KiB` (`131,072` B). By default, `run_v1_testnet_campaign.py` enforces
  signed Type-2 RLP `<= 131,072` B (which implies `len(calldata) < 131,072` B). Pass
  `--scope direct-only` to run only the direct regimes while recording oversized STARK/Merge Tree
  fixtures in `excluded_over_128kib`, or pass `--allow-over-128kib-builder` to permit oversized
  STARK/Merge Tree transactions (tagged `L2_SEQUENCER_OR_PRIVATE_BUILDER_ONLY`; direct regimes
  remain capped at `131,072` B).
  - *Fits the `128 KiB` size limit:* the `Fp3` SLH-DSA proof
    (`controller-execute.bin`, `103,993` B payload) and the `Fp4Compact128` C16 proof
    (`fp4-compact128-c16-test.bin`, `125,985` B payload, `126,148` B direct ABI call; modeled
    upper bound `128,225` B execute wire / `128,888` B Safe Type-2 envelope — see
    [wire-pack-l2-compact128.md](wire-pack-l2-compact128.md)). The checked-in `Fp4Compact128`
    vector is a repeated-witness test fixture, and its C64/C128 bounds are analytical. The
    [measured Safe 1.5.0 execution](../examples/fp4-erc8569/README.md#measured-gas-and-wire-sizes)
    still exceeds the Osaka transaction gas cap. `Fp4Compact128 V2` has two checked-in
    fixtures, [`fp4-compact128-v2-c64-test.bin`](../vectors/quorum/fp4-compact128-v2-c64-test.bin)
    (`120,833 B`) and [`fp4-compact128-v2-c128-test.bin`](../vectors/quorum/fp4-compact128-v2-c128-test.bin)
    (`120,473 B`), with a `123,033 B` analytical execute wire bound for both capacities. Use the
    Osaka replay harness ([`quorum/scripts/replay_compact128_v2.py`](../scripts/replay_compact128_v2.py))
    to check signed transaction size and gas on local Anvil.
  - *Exceeds `128 KiB` (requires an L2 sequencer, private builder, or custom node with raised
    limits):* the checked-in `v0.9.0` single-L2 vectors (C16, plus SLH-DSA C64 and C128) and the
    Merge Tree C16 vector before ABI framing and RLP overhead:
    `calendar-shrincs-l2-c16.bin` (`136,587` B), `leansphincs-l2-c16.bin`
    (`138,483` B), `mldsa65-l2-c16.bin` (`138,911` B), `falcon512-l2-c16.bin` (`171,536` B),
    `fp4-single-l2-c16-test.bin` (`171,705` B), `fp4-single-l2-c64-test.bin` (`171,545` B),
    `fp4-single-l2-c128-test.bin` (`172,105` B), `lean-xmss-l2-c16.bin` (`198,760` B), and
    `merge-compact-c16-k320.bin` (`217,649` B). See
    [single-statement-l2.md](single-statement-l2.md) and [merge-tree-l2.md](merge-tree-l2.md).
    Verify the target L2 sequencer or private builder's current transaction size cap before
    submitting them. By default, `run_v1_testnet_campaign.py` rejects transactions whose signed
    Type-2 RLP exceeds `131,072` B; pass `--allow-over-128kib-builder` to submit oversized STARK
    or Merge Tree transactions to a willing sequencer or private builder (or use `--scope direct-only`
    to exclude them from a public-mempool campaign).
- **L2 choice.** Base Sepolia and OP Sepolia return `l1Fee`. Arbitrum Sepolia returns
  `gasUsedForL1` instead, and its sequencer has its own transaction size limit that can be below
  128 KiB. Check the current limit before choosing it for STARK rows.
- **Wallet funding.** Before broadcasting, use
  [`scripts/check_v1_testnet_funding.py`](../../scripts/check_v1_testnet_funding.py) to compare the
  wallet balance with the estimated budget for the selected scope on each chain. For Sepolia, run
  `python3 -B scripts/check_v1_testnet_funding.py --address "$PUBLIC_ADDRESS" --chain 11155111 --rpc-env 11155111=SEPOLIA_RPC_URL`.
  The checker defaults to `direct-only`. See the [funding guide](../../docs/v1-testnet-deployment-guide.md#check-testnet-funding)
  for deployment and STARK scopes, offline inputs, and exit codes.
- **RPC URL and secret hygiene.** `run_v1_testnet_campaign.py` refuses raw URLs (`://`) and
  64-hex secrets on the command line. Pass environment variable names via `--rpc-env` and
  `--key-env`. Default HTTP(S) endpoints must omit userinfo and queries and avoid hex host labels
  of 16 or more characters and `sk-` key-like labels. The allowed paths are `""`, `"/"`, `"/rpc"`,
  `"/sepolia"`, `"/eth_sepolia"`, and `"/ethereum/sepolia"`.
  `--allow-keyed-rpc` also permits keyed paths, queries and credentials over HTTPS on port 443
  (implicit or explicit) for `g.alchemy.com`, `infura.io`, `quiknode.pro`, `rpc.ankr.com`, and
  their subdomains. Backslashes and fragments are rejected in both modes.
- **State history.** `collect` reads code and replays calls at each transaction's block. Many public
  RPC nodes keep only recent state, so use an archive endpoint or collect soon after sending.
- **Shell limits.** Large STARK commands pass more than 131,072 bytes as a single argument (for
  example, about 208,000 characters for `Fp3`). macOS accepts this. Linux limits a single argument
  to 131,072 bytes, so submit from a Forge script there.

## 3. Deploy, run the campaign, and verify

### 3.1 Ordered six-scheme deployment (`deploy_v1_testnet_verifiers.py`)

With `--schemes all`, [`deploy_v1_testnet_verifiers.py`](../../scripts/deploy_v1_testnet_verifiers.py)
emits `32` canonically ordered DAG roles: five roles per scheme across all six schemes
(`direct-verifier`, `direct-erc8569-adapter`, `stark-l2-air-eval`, `stark-l2-verifier`,
`stark-l2-erc8569-adapter`) plus `merge-tree-l2.air-eval` and `merge-tree-l2.verifier`.
This repository contains `30` of the contracts; the two baseline direct verifiers
(`slh-dsa-sha2-128s.direct-verifier` and `leansphincs-160.direct-verifier`) expect optional
checkouts under `deploy-companions/`. There are `0` `implementation_unavailable` roles.

Build the Foundry artifacts and check the special constructor inputs (`@calendar_shrincs_domain_hash`
and `calendar-shrincs-l2-c16.vk`, `192` B; `merge-compact-c16-k320.vk`, `187` B; and the separate
`quorum/examples/direct-calendar-shrincs/foundry.toml` project) using the
[deployment guide](../../docs/v1-testnet-deployment-guide.md). Then plan, estimate gas, deploy
manually in plan order with a Foundry keystore (`--account`), and verify the resulting manifest:

```sh
python3 scripts/deploy_v1_testnet_verifiers.py plan \
  --chain-id 11155111 \
  --schemes all \
  --out deployment-plan-sepolia.json

python3 scripts/deploy_v1_testnet_verifiers.py estimate-budget \
  --plan deployment-plan-sepolia.json \
  --gas-price-gwei 2.5

# After executing forge create manually in plan order (never pass raw private keys):
python3 scripts/deploy_v1_testnet_verifiers.py verify-manifest \
  --manifest manifest-sepolia.json \
  --rpc-url "$SEPOLIA_RPC"
```

Supported `--chain-id` values are `11155111` (Ethereum Sepolia), `421614` (Arbitrum Sepolia),
`84532` (Base Sepolia), and `11155420` (OP Sepolia). Chain `1` (Mainnet) is refused unless
`--allow-mainnet-dry-run` is passed, which keeps `read_only: true` and sets `forge_create: null`.
`verify-manifest` calls only `eth_chainId` and `eth_getCode`, enforces EIP-170 (`1..24,576` B),
and rejects EIP-7702 delegation designators (`0xef01`).

### 3.2 Six-scheme campaign runner (`run_v1_testnet_campaign.py`)

[`run_v1_testnet_campaign.py`](../scripts/run_v1_testnet_campaign.py) executes the full six-scheme
matrix against deployed contracts. Repeat `--manifest` to supply either native deployer manifests
(`contracts[]` with `codehash`) or flat `glaux-v1-testnet-deployments` indexes (`deployments[]`
with `codeHash`). Each `*.json` file in `--fixtures` describes one call with `scheme`, `regime`,
`contract_name`, `calldata_hex`, `fixture_mode`, `distinctKeys`, `successCheck`, and `exec_gas`
(plus optional `refund_gas`, `chainId`, and `signers >= 256` for merge rows). Every selected chain
must provide fixtures covering all supported scheme/regime slots (`34` slots per chain under
`--scope all` — all 7 regimes for `slh-dsa-sha2-128s` and `falcon-512`, and 5 regimes omitting
`stark_n64`/`stark_n128` for the other four schemes — or `12` direct slots per chain under
`--scope direct-only`) within the `128 KiB` signed RLP ceiling unless `--allow-over-128kib-builder`
is passed for STARK/Merge Tree rows (see section 2).

Run `plan`, `preflight --dry-run`, and `execute --dry-run` first. Dry runs use placeholder
signatures, default to `dry-run-campaign.jsonl` and `dry-run-receipts.json`, and label every
record `fixture_mode: "repeated_witness"` with `distinctKeys: false` so simulated data cannot pass
the publication gate. Live runs read the RPC URL from `--rpc-env` and the signing key from
`--key-env` (delivered to `cast wallet` over a hidden PTY prompt, never on argv), and write a
private (`0600`) write-before-sign JSONL journal so interrupted runs resume safely.

```sh
# 1. Offline plan and dry-run simulation
python3 -B quorum/scripts/run_v1_testnet_campaign.py plan \
  --manifest manifest-sepolia.json \
  --fixtures quorum/target/v1/fixtures \
  --chain 11155111 \
  --max-fee-gwei 10 --l1-blob-gwei 1 \
  --out quorum/target/v1/campaign-plan.json

python3 -B quorum/scripts/run_v1_testnet_campaign.py preflight \
  --manifest manifest-sepolia.json \
  --fixtures quorum/target/v1/fixtures \
  --chain 11155111 --dry-run

python3 -B quorum/scripts/run_v1_testnet_campaign.py execute \
  --manifest manifest-sepolia.json \
  --fixtures quorum/target/v1/fixtures \
  --chain 11155111 --dry-run \
  --journal quorum/target/v1/dry-run-campaign.jsonl \
  --out quorum/target/v1/dry-run-receipts.json

# 2. Live execution (set SEPOLIA_RPC_URL and GLAUX_TESTNET_PK in your shell; never commit them)
python3 -B quorum/scripts/run_v1_testnet_campaign.py preflight \
  --manifest manifest-sepolia.json \
  --fixtures quorum/target/v1/fixtures \
  --chain 11155111 --rpc-env SEPOLIA_RPC_URL

python3 -B quorum/scripts/run_v1_testnet_campaign.py execute \
  --manifest manifest-sepolia.json \
  --fixtures quorum/target/v1/fixtures \
  --chain 11155111 \
  --rpc-env SEPOLIA_RPC_URL \
  --key-env GLAUX_TESTNET_PK \
  --receipt-timeout 120 \
  --journal quorum/target/v1/campaign.jsonl \
  --out quorum/target/v1/receipts.json

# 3. Offline receipt bundle verification
python3 -B quorum/scripts/run_v1_testnet_campaign.py check-receipts \
  --input quorum/target/v1/receipts.json \
  --manifest manifest-sepolia.json \
  --out quorum/target/v1/receipt-summary.json
```

### 3.3 Publication bundle gate (`verify_v1_publication_bundle.py`)

Before publishing `v1.0.0` numbers, verify the saved output directory from
[`run_v1_full_benchmark_suite.py`](../scripts/run_v1_full_benchmark_suite.py) together with the
raw `run_v1_testnet_campaign.py` receipts. For each receipt chain, pass a native deployer manifest
(`--manifest`, with `contracts[]` and `codehash`) and a separate manifest in the same format with
independent local build runtime pins (`--local-build-manifest`). Both manifests must cover all
32 roles. All paths must be inside the current working directory, and `--out-json` / `--out-md`
must be new files.

Generate the `--local-build-manifest` for each chain with
[`scripts/generate_v1_local_pins.py`](../../scripts/generate_v1_local_pins.py). Use `plan-replay --format sh`
with the deployment plan, the live deployer's public address and starting nonce, and the live
Calendar-SHRINCS domain hash if the plan includes that scheme. Run the generated commands on fresh,
unforked Anvil with the plan's chain ID. Use `collect-local` with the same plan, address and nonce to
write the pin manifest. See the [deployment guide commands](../../docs/v1-testnet-deployment-guide.md#4-generate-local-build-pins---local-build-manifest).

```sh
# Offline preview without live receipts (always watermarked LOCAL PREVIEW — NOT FOR PUBLICATION)
python3 -B scripts/verify_v1_publication_bundle.py \
  --mode local-preview \
  --campaign-dir campaign \
  --out-json preview-verdict.json \
  --out-md preview-verdict.md

# Full publication gate (repeat --manifest and --local-build-manifest once per receipt chain)
python3 -B scripts/verify_v1_publication_bundle.py \
  --mode publish \
  --campaign-dir campaign \
  --receipts testnet/receipts.json \
  --manifest testnet/deployments.json \
  --local-build-manifest local/runtime-pins.json \
  --gas-tolerance 0 \
  --out-json verdict.json \
  --out-md verdict.md
```

`--mode publish` fails closed if any required live receipt or runtime pin is missing, if a
receipt's signed transaction exceeds `128 KiB` (unless `--allow-over-128kib-builder` is passed
for STARK/Merge Tree receipts, while direct receipts remain capped; pass `--scope direct-only` to
verify direct-only bundles), if gas parity drifts beyond `--gas-tolerance`
(absolute gas units, inclusive, excluding recorded `gasUsedForL1` on Arbitrum), or if the scanned
JSON evidence contains `--repeat`, `--skip-l2`, `--synthetic`, non-builtin `--checkpoint-dir`,
`repeated_witness`, or `distinctKeys: false` markers.

### 3.4 Manual single-scheme submission (SLH-DSA, leanSPHINCS, and `Fp3`)

To deploy and submit individual SLH-DSA, leanSPHINCS, or `Fp3` calls directly with Foundry, keep
the deployer key in an encrypted keystore. Never put it in a plan, manifest or `.env`.

```sh
export FOUNDRY_CONFIG=quorum/foundry.toml
export SEPOLIA_RPC=...   L2_RPC=...
export ACCOUNT=testnet-deployer      # cast wallet import testnet-deployer --interactive
mkdir -p quorum/target/v1
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  generate --out-dir quorum/target/generated

export RPC="$SEPOLIA_RPC"            # repeat section 3.4 with RPC="$L2_RPC"

deploy() {  # deploy <path:Contract> [--constructor-args ...]
  forge create "$1" --rpc-url "$RPC" --account "$ACCOUNT" --broadcast --json \
    --out quorum/target/v1/out --cache-path quorum/target/v1/cache "${@:2}" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["deployedTo"])'
}

deploy_runtime() {  # deploy_runtime <runtime.bin>: deploys exactly these bytes
  local code size
  code=$(xxd -p "$1" | tr -d '\n')
  size=$(printf '%04x' $(( ${#code} / 2 )))
  cast send --rpc-url "$RPC" --account "$ACCOUNT" --json \
    --create "0x61${size}80600a3d393df3${code}" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])'
}

send() {  # send <to> <signature> [args...]: prints the transaction hash
  cast send "$@" --rpc-url "$RPC" --account "$ACCOUNT" --json |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["transactionHash"])'
}
```

### Direct verifiers

The signature verifiers are deployed from the runtime fixtures that the Foundry tests pin, then
wrapped by the [direct ERC-8569 contracts](../examples/README.md).

```sh
SLH=$(deploy_runtime quorum/examples/direct-slh/fixtures/glaux-slh-verifier-runtime.bin)
SLH_DIRECT=$(deploy quorum/examples/DirectSlhQuorumErc8569Verifier.sol:DirectSlhQuorumErc8569Verifier \
  --constructor-args "$SLH")

LEAN=$(deploy_runtime quorum/examples/direct-leansphincs/fixtures/leansphincs-verifier-runtime.bin)
LEAN_DIRECT=$(deploy \
  quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol:DirectLeanSphincsQuorumErc8569Verifier \
  --constructor-args "$LEAN")
```

The committed test signatures bind no chain ID or contract address, so they verify on any testnet.
This builds the call arguments for one or two of them:

```sh
direct_args() {  # direct_args <slh|lean> <1|2>
python3 -B - "$@" <<'EOF'
import sys
from pathlib import Path

sys.path.insert(0, "quorum/scripts")
from v1_testnet_matrix import keccak256 as h

scheme, k = sys.argv[1], int(sys.argv[2])
folder, name, tag, members, key_size, sig_size = {
    "slh": ("direct-slh", "real-fips205-k4.bin",
            b"glaux.quorum.direct.action.v1", 4, 32, 7856),
    "lean": ("direct-leansphincs", "real-leansphincs-k9.bin",
             b"glaux.quorum.direct.leansphincs.action.v1", 12, 40, 6772),
}[scheme]
assert k in (1, 2)
data = (Path("quorum/examples") / folder / "fixtures" / name).read_bytes()
action = data[:32]
keys = [data[32 + i * key_size : 32 + (i + 1) * key_size] for i in range(members)]
tree = [bytes(32)] * 256
for i, key in enumerate(keys):
    tree[128 + i] = h(b"\x00" + key)
for i in range(127, 0, -1):
    tree[i] = h(tree[2 * i] + tree[2 * i + 1])
policy = ((0x01000710 << 224) | (k << 160) | (1 << 96)).to_bytes(32, "big")
digest = h(h(tag) + tree[1] + policy + action)
proof = action
for i in range(k):
    node, path = 128 + i, b""
    while node > 1:
        path += tree[node ^ 1]
        node >>= 1
    at = 32 + members * key_size + (k - 1 + i) * sig_size
    proof += bytes([i]) + keys[i] + path + data[at : at + sig_size]
for label, value in (("ROOT", tree[1]), ("DIGEST", digest), ("POLICY", policy), ("PROOF", proof)):
    print(f"{label}=0x{value.hex()}")
EOF
}

SIG="verifyQuorum(bytes32,bytes32,uint256,bytes)"
for spec in "slh $SLH_DIRECT" "lean $LEAN_DIRECT"; do
  for k in 1 2; do
    eval "$(direct_args "${spec% *}" "$k")"
    cast call "${spec#* }" "$SIG(bool)" "$ROOT" "$DIGEST" "$POLICY" "$PROOF" --rpc-url "$RPC"  # true
    echo "${spec% *} k=$k $(send "${spec#* }" "$SIG" "$ROOT" "$DIGEST" "$POLICY" "$PROOF")"
  done
done
```

The fixture rosters hold 4 SLH-DSA keys and 12 leanSPHINCS keys, so `k = 2` is 2-of-4 and
2-of-12. It measures two-signature verification, which is what `direct_2sig` records. To measure a
literal 2-of-3 roster, sign fresh approvals over your own root.

### STARK verifier (`Fp3`, SLH-DSA)

```sh
src=quorum/contracts/src
T=$(deploy $src/QuorumTranscriptAndFri.sol:QuorumTranscriptAndFri)
WB=$(deploy $src/QuorumWrapBinding.sol:QuorumWrapBinding)
WA=$(deploy $src/generated/QuorumWrapAirEval.sol:QuorumWrapAirEval)
REC=$(deploy $src/generated/QuorumRecAirEval.sol:QuorumRecAirEval)
FOLD=$(deploy $src/generated/QuorumFoldEval.sol:QuorumFoldEval)
HUB=$(deploy $src/QuorumRecursiveVerifier.sol:QuorumRecursiveVerifier \
  --constructor-args "$T" "$WB" "$WA" "$REC" "$FOLD")
VERIFY="verifyQuorumProof(bytes32,uint256,bytes)"
```

`verifyQuorumProof` does not read the chain ID, so one proof file can be sent to both testnets.

**N = 2** needs no proving. The committed controller proof carries two approvals at capacity 16
(the verifier enforces that they come from different keys):

```sh
PROOF=0x$(xxd -p quorum/vectors/quorum/controller-execute.bin | tr -d '\n')
PROGRAM_ID=$(cast call "$HUB" "PROGRAM_ID()(bytes32)" --rpc-url "$RPC")
STATEMENT=$(cast keccak "${PROGRAM_ID}${PROOF:2:224}")
POLICY=0x${PROOF:162:64}
cast call "$HUB" "$VERIFY(bool)" "$STATEMENT" "$POLICY" "$PROOF" --rpc-url "$RPC"   # true
send "$HUB" "$VERIFY" "$STATEMENT" "$POLICY" "$PROOF"
```

**N = 16, 64, 128** need a proof with N approvals from N different public test keys. Set the
capacity equal to N. Proving time grows with N and N = 128 can take hours. Rerunning the same
command resumes from its checkpoint directory.

```sh
N=16
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- prove \
  --preimage "$(cast keccak "glaux-v1-testnet-n$N")" \
  --signer "$(cast wallet address --account "$ACCOUNT")" \
  --chain-id 11155111 --valid-after 1 --valid-until 4102444800 \
  --capacity "$N" --threshold "$N" --epoch 1 --blinded --test-roster-size "$N" \
  --signers "$(python3 -c "print(','.join(map(str, range($N))))")" \
  --checkpoint-dir "quorum/target/v1/checkpoints-$N" \
  --out "quorum/target/v1/n$N.bin" > "quorum/target/v1/n$N.json"

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$@"; }
send "$HUB" "$VERIFY" "$(field quorum/target/v1/n$N.json statement_hash)" \
  "$(field quorum/target/v1/n$N.json policy_word)" \
  "0x$(xxd -p "quorum/target/v1/n$N.bin" | tr -d '\n')"
```

To measure the full controller path instead, prove with `--controller` and send
`ZeroDkgQuorumController.execute`.

## 4. Write the plan

List one transaction per slot in `quorum/target/v1/plan.json`:

```json
{
  "schema_version": 1,
  "rows": [
    {
      "scheme": "slh-dsa-sha2-128s",
      "regime": "direct_1sig",
      "chainId": 11155111,
      "txHash": "0x<64 hex digits>",
      "fixture_mode": "distinct_keys",
      "distinctKeys": true,
      "successCheck": "returns_true"
    }
  ]
}
```

| Field | Values |
| --- | --- |
| `regime` | `direct_1sig`, `direct_2sig`, `stark_n2`, `stark_n16`, `stark_n64`, `stark_n128`, `stark_merge_256plus` |
| `chainId` | `11155111` Sepolia, `421614` Arbitrum, `84532` Base, `11155420` OP |
| `successCheck` | `returns_true` for every view verifier (see below); `erc1271` for `isValidSignature`; `reverts_on_failure` only for the allowlisted reverting entry points (see below) |
| `signers` | Required for merge rows (at least 256). Otherwise implied by the regime |
| `proverCommand` | Optional record of how the proof was made |

A view verifier returns `false` without reverting, so `status == 1` alone does not show that
verification passed. `collect` replays those calls with `eth_call`, then sends a second `eth_call`
with a mutated input byte to reject always-true stub contracts, and checks `eth_getBlockByNumber`
against the receipt block hash to detect reorgs.

`successCheck` is fixed by the function selector. `collect`, `validate` and
`verify_v1_testnet_receipts.py` all reject any other combination, and the receipt verifier rejects
a record without the field.

| Selector | Required `successCheck` |
| --- | --- |
| `verifyQuorum(bytes32,bytes32,uint256,bytes)`, `verifyQuorumProof(bytes32,uint256,bytes)`, `verifyQuorumProof(bytes32,bytes32,uint256,bytes)`, `verifyProof(bytes32,bytes32,uint256,bytes)`, `verifyProof(bytes32,bytes)`, `verifyMergeProof(bytes32,bytes)`, `verifyPure(bytes,bytes,bytes,bytes)`, `verify(bytes,bytes32,bytes)`, `verify(bytes,bytes,bytes)` | `returns_true` |
| `isValidSignature(bytes32,bytes)` | `erc1271` |
| `ZeroDkgQuorumController.execute`, `cancelNonce` and `rotateRoster`; `StarkBatchAggregator.submitBatch` | `reverts_on_failure` |
| Any other selector | `returns_true` or `erc1271`. `reverts_on_failure` is rejected |

`reverts_on_failure` skips the `eth_call` replay, so it is not available for a selector the tool does
not know. To record a call through your own wrapper, give the wrapper a view function that returns
`true` and use `returns_true`.

The policy word in the calldata must commit to the signer count of the row's regime. It is decoded
by scheme and selector, and a word in no known format is rejected.

| Call | Policy word |
| --- | --- |
| `verifyQuorum` and the three-argument `verifyQuorumProof` | Version-1 word (`quorum/PROFILE.md`), count mode (`mode = 0`) only: `threshold == signers`, and a STARK row needs `capacity >= signers` (weighted policies are rejected because they do not commit to a signer count) |
| Calendar-SHRINCS `verifyProof`, or `verifyQuorum` through its adapter | The whole word is the signer count, 1 to 16 |
| leanSPHINCS-160 `verifyProof`, or `verifyQuorum` through its adapter | The low 192 bits are the signer count, 1 to 16 |
| ML-DSA-65 `verifyProof` and leanXMSS `verifyQuorumProof(bytes32,bytes32,uint256,bytes)` | Version-1 word with capacity 16, count mode (`mode = 0`) only (`threshold == signers`) |

The four-argument `verifyProof` and `verifyQuorumProof` selectors are accepted only with the scheme
whose L2 verifier defines them, and never in a direct regime. `verifyMergeProof` and the reverting
entry points carry no policy word at a fixed offset, so their signer count is not cross-checked.

**`distinctKeys` is your attestation.** A receipt cannot prove it. A proof made from one signature
repeated across slots, such as with `--repeat`, must use `"fixture_mode": "repeated_witness"` and
`"distinctKeys": false`. The report lists those separately and excludes them from break-even.

## 5. Collect, validate, render

```sh
M=quorum/scripts/v1_testnet_matrix.py
python3 -B $M collect --rpc "$SEPOLIA_RPC" --rpc "$L2_RPC" \
  --plan quorum/target/v1/plan.json --out quorum/target/v1/manifest.json
python3 -B $M validate quorum/target/v1/manifest.json
python3 -B $M render quorum/target/v1/manifest.json \
  --prover-json quorum/target/v1/prover.json --out quorum/target/v1/report.md
```

`validate` works offline. It checks that the manifest is consistent, not that it matches a chain.
`--prover-json` is optional.

### Prover metrics

Measure with `bench`, not `prove`, and without `--checkpoint-dir`: resumed work is not timed, and
the harness drops the affected figures.

```sh
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  bench --capacity 16 --distinct-keys 2 --json > quorum/target/v1/bench-n2.json
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- \
  security --all-capacities      # Johnson bits for each capacity
```

Put each `bench` object in `prover.json`, adding the Johnson bits printed by `security`:

```json
{
  "schema_version": 1,
  "runs": [
    {
      "scheme": "slh-dsa-sha2-128s",
      "fixture_mode": "distinct_keys",
      "johnson_bits": 101.578338,
      "bench": { "...": "the whole bench --json object" }
    }
  ]
}
```

Other provers have no JSON output. Enter their figures directly using `approvals`, `capacity`,
`distinct_keys`, `l0_prove_s`, `l1a_prove_s`, `l1b_prove_s`, `l2_prove_s`, `peak_rss_kib`,
`verify_ms`, `proof_bytes`, `johnson_bits`, `hardware` and `command`. Omit what you did not measure.

## 6. Check receipts independently

For any row in the report's provenance table:

```sh
TX=0x...  RPC=...
cast chain-id --rpc-url "$RPC"
cast rpc eth_getTransactionReceipt "$TX" --rpc-url "$RPC"   # status, gasUsed, blockNumber, l1Fee

# Signed bytes: their Keccak-256 must equal TX and their length must equal rlpBytes.
RAW=$(cast rpc eth_getRawTransactionByHash "$TX" --rpc-url "$RPC" | tr -d '"')
cast keccak "$RAW"
echo $(( (${#RAW} - 2) / 2 ))

# Calldata bytes, zero bytes and EIP-7623 tokens.
INPUT=$(cast tx "$TX" input --rpc-url "$RPC")
printf %s "$INPUT" | python3 -c 'import sys; d = bytes.fromhex(sys.stdin.read()[2:])
print(len(d), d.count(0), 4 * len(d) - 3 * d.count(0))'

# Target code hash and, for view calls, the return value at that block.
TO=$(cast tx "$TX" to --rpc-url "$RPC")
BLOCK=$(cast tx "$TX" blockNumber --rpc-url "$RPC")
cast keccak "$(cast code "$TO" --block "$BLOCK" --rpc-url "$RPC")"
cast call "$TO" "$INPUT" --from "$(cast tx "$TX" from --rpc-url "$RPC")" \
  --block "$BLOCK" --rpc-url "$RPC"
```

A direct `verifyQuorum` or `verifyQuorumProof` receipt measures verification only. It carries no
nonce, replay protection or target action, so it is not the cost of a wallet operation.

## 7. Build the dossier input

[`v1_schema_adapter.py`](../scripts/v1_schema_adapter.py) converts a `v1_testnet_matrix.py` manifest
and/or a `scripts/bench_offchain_distinct_keys.py` receipt into the exact `pq-selection-dossier/1`
JSON consumed by `scripts/render_pq_selection_dossier.py`. A manifest from `collect` is not enough
on its own. Copy it, then add these fields to every row you want in the dossier:

| Field | Meaning |
| --- | --- |
| `fork` | `prague` or `osaka` |
| `exec_gas` | Execution gas (`exec_gas + 21,000 <= gasUsed`), or explicit `null` if unmeasured |
| `source` | Single printable line (`<= 500` chars) saying where the figures came from |
| `capacity` | Required on `stark_n2` rows (`C16`..`C16384`); optional consistency check on fixed STARK/merge rows |
| `proof_bytes` | Bare proof payload, smaller than `rlpBytes`. Required on `stark_l2` rows (checked, not emitted in `testnet_receipts`) |
| `wire_bytes` | Optional cross-check. Must equal `rlpBytes` |
| `signing_path` | `calendar-shrincs` only: `fast`/`fallback` on direct rows, `fast`/`fallback`/`mixed` on `stark_l2` |
| `rpc_receipt` | Optional raw `eth_getTransactionReceipt` result. Its transaction hash, gas and status must agree with the manifest, as must its block number and recipient when present. When omitted, the adapter builds a minimal receipt from the manifest |

`collect`, `validate` and `render` reject these extra fields, so keep the original manifest.
The adapter rejects unknown manifest fields and requires public provenance text. Use
`lean-xmss-poseidon2` as the scheme ID.

```sh
python3 -B quorum/scripts/v1_schema_adapter.py \
  --evidence quorum/target/v1/manifest-annotated.json \
  --offchain target/offchain-bench/receipt.json \
  --release v1.0.0 --out quorum/target/v1/dossier_input.json
```

On-chain rows populate `schemes.<scheme>.testnet_receipts` only (never `direct_1sig`, `direct_2sig`
or `stark_l2`). Merge rows use the smallest capacity that holds `signers` unless the annotation
names a fitting merge capacity. Pass `--drop-repeated-witness` to omit repeated-witness rows
without annotating them. Their manifest fields and transaction identities are still checked.
The renderer accepts dossier files up to 4 MiB.

`--offchain` expects the exact `pq-stark-prover.offchain-bench.v1` receipt written by
`scripts/bench_offchain_distinct_keys.py` (`schema_version`, `recorded_utc`, `host`, `git_sha`,
`git_dirty`, `schemes`). `peak_rss_mb` is already decimal MB (10^6 bytes) and is preserved without
rescaling. Entries populate `schemes.<scheme>.offchain_prover_distinct_keys.C*` only when `status`
is `MEASURED`, `slot_count` matches a dossier capacity (`C16`..`C16384`), `distinct_keys_count`
equals `slot_count`, and `soundness_bits` is present. The adapter checks the summaries against
successful samples and reports skipped entries on stderr. For a measured `calendar-shrincs`
entry, pass `--calendar-signing-path`.

## 8. Test the harness

```sh
python3 -B -m unittest discover -s quorum/scripts -p 'test_*.py'
python3 -B -m unittest discover -s scripts -p 'test_deploy_v1_testnet_verifiers.py' -v
python3 -B -m unittest discover -s scripts -p 'test_verify_v1_publication_bundle.py' -v
```
