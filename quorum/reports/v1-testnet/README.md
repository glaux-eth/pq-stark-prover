# Live Testnet Verification Receipts

> **Historical record.** These v1.0.0 Sepolia deployments and receipts predate the retirement of Calendar-SHRINCS. The original bundle includes 48 direct transactions. The five active schemes account for 40 of them.

> **Unaudited research software. Testnets only. Never use these contracts, keys or proofs to protect real funds.**
>
> **`calendar-shrincs` is an experimental, non-NIST prototype.** Its fast path (`0x01`) is stateful and consumes one-time WOTS+C leaves; its fallback path (`0x02`) is stateless `leanSPHINCS-160`.
> **`lean-xmss-poseidon2` is stateful and has no stateless fallback.** Reusing an epoch breaks unforgeability, and stateless on-chain verification cannot detect off-chain state rollback.

This directory packages **55 deployed, codehash-verified contracts** and **50 confirmed verification transactions** collected on live Sepolia testnets:

- **48 direct verification contracts** (6 verifiers + 6 draft ERC-8569 `IQuorumVerifier` adapters per network) and **48 confirmed `direct_1sig` / `direct_2sig` transactions** across Ethereum Sepolia (`11155111`), Base Sepolia (`84532`), OP Sepolia (`11155420`), and Arbitrum Sepolia (`421614`). Every direct receipt uses real `distinct_keys` signatures.
- **7 `Fp4Compact128V2` STARK verifier contracts** (6 helper evaluators + 1 coordinator) and **2 confirmed verification transactions** (`C64` and `C128`, each under Geth's `128 KiB` public-mempool ceiling and Osaka's `16,777,216` gas limit) on Ethereum Sepolia (`11155111`). Both proofs are threshold-`1` test fixtures with repeated inactive groups, not `distinct_keys` evidence.

## Bundle Contents

| File | Description |
| --- | --- |
| [`manifests/manifest-11155111.json`](manifests/manifest-11155111.json) | Deployed direct contract addresses and code hashes on Ethereum Sepolia (`12` contracts) |
| [`manifests/manifest-84532.json`](manifests/manifest-84532.json) | Deployed direct contract addresses and code hashes on Base Sepolia (`12` contracts) |
| [`manifests/manifest-11155420.json`](manifests/manifest-11155420.json) | Deployed direct contract addresses and code hashes on OP Sepolia (`12` contracts) |
| [`manifests/manifest-421614.json`](manifests/manifest-421614.json) | Deployed direct contract addresses and code hashes on Arbitrum Sepolia (`12` contracts) |
| [`manifests/compact128-v2-manifest-11155111.json`](manifests/compact128-v2-manifest-11155111.json) | Deployed `Fp4Compact128V2` verifier and helper addresses on Ethereum Sepolia (`7` contracts) |
| [`receipts-direct-4chains.json`](receipts-direct-4chains.json) | Canonical 48-row `glaux-v1-testnet-receipts` bundle with raw calldata and transaction metadata |
| [`verified-receipts-direct-4chains.json`](verified-receipts-direct-4chains.json) | Strict offline verification summary produced by [`verify_v1_testnet_receipts.py`](../../scripts/verify_v1_testnet_receipts.py) |
| [`evidence-direct-4chains.json`](evidence-direct-4chains.json) | Normalized 48-row `glaux-v1-testnet-evidence` manifest validated by [`v1_testnet_matrix.py`](../../scripts/v1_testnet_matrix.py) |
| [`v1-testnet-matrix-direct.md`](v1-testnet-matrix-direct.md) | Rendered per-transaction direct receipt table and explorer provenance links |
| [`compact128-v2-11155111.json`](compact128-v2-11155111.json) | Ethereum Sepolia `Fp4Compact128V2` deployment metadata and `C64`/`C128` verification receipts |

## Direct 4-Chain Results and Ethereum Sepolia Calldata Repricing

All 48 direct transactions call `verifyQuorum(bytes32,bytes32,uint256,bytes)` (`0xcf61b5e4`) with `distinct_keys` fixtures, return `true`, and fit well under `128 KiB`.

Comparing identical calldata across the four live networks shows a post-Osaka calldata repricing shift on Ethereum Sepolia. The current `64 gas/B` floor gives `15,000 + 64 * bytes` for both direct leanSPHINCS-160 receipts below.

- **`leansphincs-160`** (calldata-floor-bound): Ethereum Sepolia charged **`478,104`** gas for `1-sig` (**`+56.46%`** vs Base/OP `305,580`; **`+98.64%`** vs Arbitrum `240,693`) and **`928,664`** gas for `2-sig` (**`+58.78%`** vs Base/OP `584,870`; **`+104.79%`** vs Arbitrum `453,479`).
- **`calendar-shrincs`** (experimental, stateful fast path `0x01`): Ethereum Sepolia charged **`191,384`** gas for `1-sig` (**`+11.22%`** vs Base/OP/Arbitrum `172,076`) and **`353,176`** gas for `2-sig` (**`+11.91%`** vs Base/OP/Arbitrum `315,580`).
- **Execution-bound direct schemes** (`slh-dsa-sha2-128s`, `falcon-512`, `ml-dsa-65`, `lean-xmss-poseidon2`): Ethereum Sepolia charged exactly **`-5,600`** gas relative to Base Sepolia, OP Sepolia, and Arbitrum Sepolia on every `1-sig` and `2-sig` transaction.
- **Resulting L1 ratio (`SLH-DSA / leanSPHINCS-160`)**: narrowed to **`2.11x`** (`1-sig`: `1,007,425 / 478,104`) and **`2.07x`** (`2-sig`: `1,920,770 / 928,664`) on Ethereum Sepolia, down from **`3.32x`** / **`3.29x`** on Base and OP Sepolia (and `4.21x` / `4.25x` on Arbitrum Sepolia).

| Scheme | Regime | Calldata (B) | Ethereum Sepolia (`gasUsed`) | Base Sepolia (`gasUsed`) | OP Sepolia (`gasUsed`) | Arbitrum Sepolia (`gasUsed`) | ETH vs Base/OP |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `slh-dsa-sha2-128s` | `direct_1sig` | 8,324 | 1,007,425 | 1,013,025 | 1,013,025 | 1,013,025 | `-5,600` (`-0.55%`) |
| `slh-dsa-sha2-128s` | `direct_2sig` | 16,452 | 1,920,770 | 1,926,370 | 1,926,370 | 1,926,370 | `-5,600` (`-0.29%`) |
| `leansphincs-160` | `direct_1sig` | 7,236 | 478,104 | 305,580 | 305,580 | 240,693 | `+172,524` (`+56.46%`) |
| `leansphincs-160` | `direct_2sig` | 14,276 | 928,664 | 584,870 | 584,870 | 453,479 | `+343,794` (`+58.78%`) |
| `falcon-512` | `direct_1sig` | 1,988 | 937,396 | 942,996 | 942,996 | 942,996 | `-5,600` (`-0.59%`) |
| `falcon-512` | `direct_2sig` | 3,780 | 1,757,754 | 1,763,354 | 1,763,354 | 1,763,354 | `-5,600` (`-0.32%`) |
| `ml-dsa-65` | `direct_1sig` | 5,700 | 6,175,749 | 6,181,349 | 6,181,349 | 6,181,349 | `-5,600` (`-0.09%`) |
| `ml-dsa-65` | `direct_2sig` | 11,172 | 12,272,343 | 12,277,943 | 12,277,943 | 12,277,943 | `-5,600` (`-0.05%`) |
| `calendar-shrincs` *(experimental, stateful fast)* | `direct_1sig` | 2,756 | 191,384 | 172,076 | 172,076 | 172,076 | `+19,308` (`+11.22%`) |
| `calendar-shrincs` *(experimental, stateful fast)* | `direct_2sig` | 5,284 | 353,176 | 315,580 | 315,580 | 315,580 | `+37,596` (`+11.91%`) |
| `lean-xmss-poseidon2` *(stateful)* | `direct_1sig` | 3,012 | 7,547,467 | 7,553,067 | 7,553,067 | 7,553,067 | `-5,600` (`-0.07%`) |
| `lean-xmss-poseidon2` *(stateful)* | `direct_2sig` | 5,828 | 15,072,405 | 15,078,005 | 15,078,005 | 15,078,005 | `-5,600` (`-0.04%`) |

Full transaction hashes, L2 `l1Fee` / `l1GasUsed` fields, and explorer links are listed in [`v1-testnet-matrix-direct.md`](v1-testnet-matrix-direct.md).

## Live Ethereum Sepolia `Fp4Compact128V2` (Under `128 KiB`)

The seven `Fp4Compact128V2` contracts are deployed on Ethereum Sepolia with coordinator [`0x0D47334133DE60F0a2357d284E968c446b07e3C1`](https://sepolia.etherscan.io/address/0x0D47334133DE60F0a2357d284E968c446b07e3C1) (`6,606 B` runtime, codehash `0xa8645f28632e76d57720ecde14fb89b0cd8655cf314a16e0cc8b72a902905385`). Both `C64` and `C128` proofs were accepted through standard public RPC mempools under `128 KiB` (`131,072 B`) and verified on-chain via `verifyQuorumProof(bytes32,uint256,bytes)` (`0x2722faee`) below Osaka's `16,777,216` gas limit.

These receipts were captured on `v1.0.0` with the deployed `23,305 B` `QuorumFp4WindowEval` (code hash `0xa732fb37…`). The `v1.2.0` evaluator is `22,464 B` (code hash `0x8f5a11fb…`) and gives local direct EIP-7623 totals of `15,837,613` gas for `C64` and `15,986,137` for `C128`. It still awaits redeployment to Sepolia. [Deployed manifest](manifests/compact128-v2-manifest-11155111.json) · [Local `v1.2.0` benchmarks](../../docs/fp4-v120-gas-cut.md)

| Capacity | Block | Signed RLP (B) | Proof Wire (B) | Live `gasUsed` | Headroom under `16,777,216` | `gasUsed` / Capacity (modeled) | Delta vs Local `v1.0.0` Osaka Model | Transaction |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `C64` | `12408113` | `121,113` (`< 128 KiB`) | `120,833` | **`16,232,380`** | `544,836` | `~253,631` | `-3,600` (`16,235,980` local) | [`0x795f58eb…`](https://sepolia.etherscan.io/tx/0x795f58ebe71a4f187be738521f5609add7bd7f5c13e5d2f7fb92c5427b95112b) |
| `C128` | `12408114` | `120,729` (`< 128 KiB`) | `120,473` | **`16,381,483`** | `395,733` | `~127,980` | `-3,600` (`16,385,083` local) | [`0x256c30b5…`](https://sepolia.etherscan.io/tx/0x256c30b5cab952704080aa3a5f58f2c9821e928c2f0df987d5769f61ffa09182) |

> **Witness-fixture boundary:** Both `C64` and `C128` proofs are the committed test fixtures: production keys and geometry, a threshold-`1` policy word, and repeated inactive groups (as documented in [`QuorumCompact128V2Verifier.t.sol`](../../contracts/test/QuorumCompact128V2Verifier.t.sol)), whereas all 48 direct receipts use real `distinct_keys` signatures. These two receipts measure verifier gas and signed size at each capacity. They do not show 64 or 128 distinct signers.
>
> **`gasUsed` / capacity is a model.** The column divides the live `gasUsed` by the capacity. At `C128` the result is `7.87x` below the live Ethereum Sepolia direct SLH-DSA `1-sig` receipt (`1,007,425 / ~127,980`). It is not a `distinct_keys` per-signer measurement.
>
> Both proofs also returned `true` in pre-broadcast and post-transaction `eth_call` replays, and `false` when a single proof byte was flipped.

## Offline Verification

Run from the root of a `v1.2.0` checkout with Python 3 (zero third-party packages). Later tools accept only the five active schemes and reject this bundle's `calendar-shrincs` rows.

```sh
receipt_check_dir=$(mktemp -d "${TMPDIR:-/tmp}/v1-testnet-receipts.XXXXXX") || exit 1
receipt_check_dir=$(cd "$receipt_check_dir" && pwd -P) || exit 1

python3 -B quorum/scripts/run_v1_testnet_campaign.py check-receipts \
  --input quorum/reports/v1-testnet/receipts-direct-4chains.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-11155111.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-84532.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-11155420.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-421614.json \
  --scope direct-only \
  --out "$receipt_check_dir/check-receipts-out.json"

python3 -B quorum/scripts/verify_v1_testnet_receipts.py \
  --input quorum/reports/v1-testnet/receipts-direct-4chains.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-11155111.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-84532.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-11155420.json \
  --manifest quorum/reports/v1-testnet/manifests/manifest-421614.json \
  --scope direct-only --strict \
  --out "$receipt_check_dir/verify-receipts-out.json"
diff -u quorum/reports/v1-testnet/verified-receipts-direct-4chains.json \
  "$receipt_check_dir/verify-receipts-out.json"

python3 -B quorum/scripts/v1_testnet_matrix.py validate \
  quorum/reports/v1-testnet/evidence-direct-4chains.json
```

## On-Chain Spot Check

Check receipts, deployed code size, and `eth_call` return values directly against public Sepolia RPCs (no API keys required). `cast receipt` takes one field per call. The `cast call` replay passes the `120,612 B` `C128` calldata as one argument of about 241,000 hex characters: macOS accepts it, while Linux limits a single argument to 131,072 bytes and rejects the command (see the runbook's [shell limits](../../docs/v1-testnet-runbook.md#2-before-you-send-anything)).

```sh
ETH_RPC=https://ethereum-sepolia-rpc.publicnode.com
BASE_RPC=https://sepolia.base.org
OP_RPC=https://sepolia.optimism.io
ARB_RPC=https://sepolia-rollup.arbitrum.io/rpc

# Fp4Compact128V2 coordinator and C64/C128 live receipts on Ethereum Sepolia
COMPACT_V2=0x0D47334133DE60F0a2357d284E968c446b07e3C1
TX_C64=0x795f58ebe71a4f187be738521f5609add7bd7f5c13e5d2f7fb92c5427b95112b
TX_C128=0x256c30b5cab952704080aa3a5f58f2c9821e928c2f0df987d5769f61ffa09182

cast codesize "$COMPACT_V2" --rpc-url "$ETH_RPC"             # 6606
cast receipt "$TX_C64" status --rpc-url "$ETH_RPC"           # true
cast receipt "$TX_C64" blockNumber --rpc-url "$ETH_RPC"      # 12408113
cast receipt "$TX_C64" gasUsed --rpc-url "$ETH_RPC"          # 16232380
cast receipt "$TX_C128" status --rpc-url "$ETH_RPC"          # true
cast receipt "$TX_C128" blockNumber --rpc-url "$ETH_RPC"     # 12408114
cast receipt "$TX_C128" gasUsed --rpc-url "$ETH_RPC"         # 16381483
cast call "$COMPACT_V2" "$(cast tx "$TX_C128" input --rpc-url "$ETH_RPC")" --rpc-url "$ETH_RPC"  # 0x...01 (true)

# Direct leanSPHINCS-160 1-sig across all 4 chains (shows Ethereum Sepolia repricing)
cast receipt 0xb7956c859329bbdcb797f98db2136666a961bbd9b5afa8831c6f9da0c9236083 gasUsed --rpc-url "$ETH_RPC"   # 478104
cast receipt 0x08a9a47ead4946f90865a534f99f4e736150e31e69e5e093593ac3aa3412f555 gasUsed --rpc-url "$BASE_RPC"  # 305580
cast receipt 0x2322e5f6a3ef1cc37f6eee6019792b0a4d1cdfabf8743054a83b1fc89955383f gasUsed --rpc-url "$OP_RPC"    # 305580
cast receipt 0xd8f94ce41d4709c0db4276c02697e7838f7385c45628dd3edc0854654f94beee gasUsed --rpc-url "$ARB_RPC"   # 240693
```
