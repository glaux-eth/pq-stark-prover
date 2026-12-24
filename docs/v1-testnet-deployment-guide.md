# Testnet Verifier Deployment Guide

> **Status.** Unaudited research software for testnets only. Do not use these verifiers, plans, or manifests to protect real funds.

`scripts/deploy_v1_testnet_verifiers.py` plans ordered contract deployments across the six post-quantum signature schemes tracked in this repository, estimates static deployment gas from compiled Foundry artifacts, and verifies deployment manifests offline or against a read-only JSON-RPC endpoint.

The script never reads private keys, never invokes `forge`, and never broadcasts transactions. Operators review the generated plan and execute `forge create` manually using a Foundry keystore account (`--account`).

## Safety Boundaries

- **Zero secret handling.** The script takes no private-key arguments and reads no environment secrets. Generated `forge create` templates use `--account @deployer_account` and never emit `--private-key`.
- **Mainnet refusal by default.** Ethereum Mainnet (`chain_id = 1`) is rejected by `plan`, `estimate-budget`, and `verify-manifest` unless `--allow-mainnet-dry-run` is explicitly passed. Even with `--allow-mainnet-dry-run`, `plan` marks `"read_only": true` and emits `"forge_create": null` for every contract so no broadcast command is ever produced for Mainnet.
- **EIP-170 and EIP-7702 guards.** Every compiled artifact and every on-chain `eth_getCode` response must be nonempty, at most `24,576` bytes, and free of EIP-7702 delegation designators (`0xef01`).
- **Strict read-only RPC.** `verify-manifest --rpc-url` sends only `eth_chainId` and `eth_getCode`, refuses URLs containing embedded user credentials (`user@` or `:pass@`), disables HTTP redirects, caps response sizes, and suppresses raw endpoint error bodies from CLI output.

## Supported Networks

| Network | Chain ID | `plan` / `estimate-budget` | `verify-manifest` |
| --- | ---: | --- | --- |
| Ethereum Sepolia | `11155111` | Allowed | Allowed |
| Arbitrum Sepolia | `421614` | Allowed | Allowed |
| Base Sepolia | `84532` | Allowed | Allowed |
| OP Sepolia | `11155420` | Allowed | Allowed |
| Ethereum Mainnet | `1` | Refused by default; read-only dry run (`forge_create: null`) with `--allow-mainnet-dry-run` | Refused by default; read-only check with `--allow-mainnet-dry-run` |

## Covered Schemes and Deployment DAG

When `--schemes all` is selected, the planner emits `32` canonically ordered slots: five roles for each of the six schemes plus two shared Merge Tree L2 roles. Dependencies always appear before dependents in the plan and must appear in the same order in any manifest.

1. `slh-dsa-sha2-128s`
2. `leansphincs-160`
3. `falcon-512`
4. `ml-dsa-65`
5. `calendar-shrincs`
6. `lean-xmss-poseidon2`

Per-scheme dependency graph:

```text
<scheme>.direct-verifier -> <scheme>.direct-erc8569-adapter
<scheme>.stark-l2-air-eval -> <scheme>.stark-l2-verifier -> <scheme>.stark-l2-erc8569-adapter
```

Shared Merge Tree L2 graph:

```text
merge-tree-l2.air-eval -> merge-tree-l2.verifier
```

### Concrete Contract Availability in This Tree

All 32 slots have concrete implementations: 23 v0.9.0 roles and nine baseline roles. The planner emits a `forge create` template when a role's Solidity source is available. The two baseline companion verifiers expect local checkouts under `deploy-companions/`.

| Role | Contract | Source Path | Dependencies | Constructor Arguments |
| --- | --- | --- | --- | --- |
| `slh-dsa-sha2-128s.direct-verifier` | `GlauxSlhVerifier` | `deploy-companions/slh-dsa-verifier/src/GlauxSlhVerifier.sol` | None | None |
| `slh-dsa-sha2-128s.direct-erc8569-adapter` | `DirectSlhQuorumErc8569Verifier` | `quorum/examples/DirectSlhQuorumErc8569Verifier.sol` | `slh-dsa-sha2-128s.direct-verifier` | `address verifier` |
| `slh-dsa-sha2-128s.stark-l2-air-eval` | `QuorumSingleL2AirEval` | `quorum/contracts/src/generated/QuorumSingleL2AirEval.sol` | None | None |
| `slh-dsa-sha2-128s.stark-l2-verifier` | `QuorumSingleL2RecursiveVerifier` | `quorum/contracts/src/QuorumSingleL2RecursiveVerifier.sol` | `slh-dsa-sha2-128s.stark-l2-air-eval` | `address evaluator` |
| `slh-dsa-sha2-128s.stark-l2-erc8569-adapter` | `SingleL2Erc8569Adapter` | `quorum/examples/single-l2-erc8569/SingleL2Erc8569Adapter.sol` | `slh-dsa-sha2-128s.stark-l2-verifier` | `address verifier` |
| `leansphincs-160.direct-verifier` | `LeanSphincs160Verifier` | `deploy-companions/leansphincs-verifier/src/LeanSphincs160Verifier.sol` | None | None |
| `leansphincs-160.direct-erc8569-adapter` | `DirectLeanSphincsQuorumErc8569Verifier` | `quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol` | `leansphincs-160.direct-verifier` | `address verifier` |
| `leansphincs-160.stark-l2-air-eval` | `LeanSphincsL2AirEval` | `quorum/examples/leansphincs-stark-l2/LeanSphincsL2AirEval.sol` | None | None |
| `leansphincs-160.stark-l2-verifier` | `LeanSphincsL2Verifier` | `quorum/examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol` | `leansphincs-160.stark-l2-air-eval` | `address evaluator` |
| `leansphincs-160.stark-l2-erc8569-adapter` | `LeanSphincsStarkErc8569Adapter` | `quorum/examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol` | `leansphincs-160.stark-l2-verifier` | `address target` |
| `falcon-512.direct-verifier` | `DirectFalcon512Verifier` | `quorum/examples/direct-falcon512/DirectFalcon512Verifier.sol` | None | None |
| `falcon-512.direct-erc8569-adapter` | `DirectFalcon512QuorumErc8569Verifier` | `quorum/examples/direct-falcon512/DirectFalcon512QuorumErc8569Verifier.sol` | `falcon-512.direct-verifier` | `address verifier_` |
| `falcon-512.stark-l2-air-eval` | `Falcon512L2AirEval` | `quorum/examples/falcon512-stark-l2/Falcon512L2AirEval.sol` | None | None |
| `falcon-512.stark-l2-verifier` | `Falcon512L2Verifier` | `quorum/examples/falcon512-stark-l2/Falcon512L2Verifier.sol` | `falcon-512.stark-l2-air-eval` | `address evaluator` |
| `falcon-512.stark-l2-erc8569-adapter` | `Falcon512StarkErc8569Adapter` | `quorum/examples/falcon512-stark-l2/Falcon512StarkErc8569Adapter.sol` | `falcon-512.stark-l2-verifier` | `address verifier` |
| `ml-dsa-65.direct-verifier` | `DirectMlDsa65Verifier` | `quorum/examples/direct-mldsa65/DirectMlDsa65Verifier.sol` | None | None |
| `ml-dsa-65.direct-erc8569-adapter` | `DirectMlDsa65QuorumErc8569Verifier` | `quorum/examples/direct-mldsa65/DirectMlDsa65QuorumErc8569Verifier.sol` | `ml-dsa-65.direct-verifier` | `IMlDsa65Verifier verifier_` |
| `ml-dsa-65.stark-l2-air-eval` | `MlDsa65L2AirEval` | `quorum/examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol` | None | None |
| `ml-dsa-65.stark-l2-verifier` | `MlDsa65L2Verifier` | `quorum/examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol` | `ml-dsa-65.stark-l2-air-eval` | `address evaluator` |
| `ml-dsa-65.stark-l2-erc8569-adapter` | `MlDsa65StarkErc8569Adapter` | `quorum/examples/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol` | `ml-dsa-65.stark-l2-verifier` | `address target` |
| `calendar-shrincs.direct-verifier` | `DirectCalendarShrincsVerifier` | `quorum/examples/DirectCalendarShrincsVerifier.sol` | None | None |
| `calendar-shrincs.direct-erc8569-adapter` | `DirectCalendarShrincsQuorumErc8569Verifier` | `quorum/examples/DirectCalendarShrincsQuorumErc8569Verifier.sol` | `calendar-shrincs.direct-verifier` | `address verifier` |
| `calendar-shrincs.stark-l2-air-eval` | `CalendarShrincsL2AirEval` | `quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsL2AirEval.sol` | None | None |
| `calendar-shrincs.stark-l2-verifier` | `CalendarShrincsL2Verifier` | `quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsL2Verifier.sol` | `calendar-shrincs.stark-l2-air-eval` | `address evaluator`, `bytes32 domain` (operator-supplied), `bytes trustedKey` (`quorum/vectors/quorum/calendar-shrincs-l2-c16.vk`, `192` bytes) |
| `calendar-shrincs.stark-l2-erc8569-adapter` | `CalendarShrincsStarkErc8569Adapter` | `quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsStarkErc8569Adapter.sol` | `calendar-shrincs.stark-l2-verifier` | `address target` |
| `lean-xmss-poseidon2.direct-verifier` | `DirectLeanXmssVerifier` | `quorum/examples/direct-lean-xmss/DirectLeanXmssVerifier.sol` | None | None |
| `lean-xmss-poseidon2.direct-erc8569-adapter` | `DirectLeanXmssQuorumErc8569Verifier` | `quorum/examples/direct-lean-xmss/DirectLeanXmssQuorumErc8569Verifier.sol` | `lean-xmss-poseidon2.direct-verifier` | `IDirectLeanXmssVerifier verifier_` |
| `lean-xmss-poseidon2.stark-l2-air-eval` | `LeanXmssL2AirEval` | `quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol` | None | None |
| `lean-xmss-poseidon2.stark-l2-verifier` | `LeanXmssL2Verifier` | `quorum/examples/lean-xmss-stark-l2/LeanXmssL2Verifier.sol` | `lean-xmss-poseidon2.stark-l2-air-eval` | `address airEval_` |
| `lean-xmss-poseidon2.stark-l2-erc8569-adapter` | `LeanXmssStarkErc8569Adapter` | `quorum/examples/lean-xmss-stark-l2/LeanXmssStarkErc8569Adapter.sol` | `lean-xmss-poseidon2.stark-l2-verifier` | `address verifier_` |
| `merge-tree-l2.air-eval` | `MergeTreeL2AirEval` | `quorum/examples/merge-tree-l2/MergeTreeL2AirEval.sol` | None | None |
| `merge-tree-l2.verifier` | `MergeTreeL2Verifier` | `quorum/examples/merge-tree-l2/MergeTreeL2Verifier.sol` | `merge-tree-l2.air-eval` | `address evaluator`, `bytes key` (`quorum/vectors/quorum/merge-compact-c16-k320.vk`, `187` bytes) |

The two `calendar-shrincs.direct-*` roles build from their own Foundry project, `quorum/examples/direct-calendar-shrincs`, so their `forge_create` entries set `FOUNDRY_CONFIG=quorum/examples/direct-calendar-shrincs/foundry.toml` and a matching `--root`. Run every generated command from the repository root.

`calendar-shrincs.stark-l2-verifier` fixes its domain hash at deployment. The plan emits the placeholder `@calendar_shrincs_domain_hash`. Replace it with a `bytes32` that commits to the chain and host account. Derive the trusted key independently before enrolling signers, as described in the [Calendar-SHRINCS L2 README](../quorum/examples/calendar-shrincs-stark-l2/README.md#deployment).

All `32` DAG roles have concrete implementations. This repository contains `30` of the contracts, and the optional checkouts under `deploy-companions/` supply the other `2` direct verifiers. The plan has `0` `implementation_unavailable` roles.

## Prerequisites

- Python `3.10+` (standard library only; no external Python dependencies).
- Foundry `1.7.1` (`forge` and `cast`) for building artifacts and broadcasting transactions.
- Optional companion checkouts under `deploy-companions/slh-dsa-verifier` and `deploy-companions/leansphincs-verifier` if deploying the base direct verifiers from scratch instead of pointing adapters at existing testnet deployments.

Follow the [offline preparation](../quorum/README.md#offline-reproduction) to stage the shared Solidity imports, then build the in-repo Foundry artifacts from the repository root before generating a broadcast-ready plan or estimating gas.

```sh
FOUNDRY_CONFIG=quorum/foundry.toml forge build --offline --force
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-slh \
  forge build --offline --out quorum/target/direct-slh-out --cache-path quorum/target/direct-slh-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-leansphincs \
  forge build --offline --out quorum/target/direct-leansphincs-out --cache-path quorum/target/direct-leansphincs-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/merge-tree-l2 \
  forge build --offline --out quorum/target/merge-tree-l2-out --cache-path quorum/target/merge-tree-l2-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/direct-mldsa65 \
  forge build --offline --out quorum/target/direct-mldsa65-out --cache-path quorum/target/direct-mldsa65-cache
FOUNDRY_CONFIG=quorum/foundry.direct-falcon512.toml FOUNDRY_TEST=quorum/examples/direct-falcon512 \
  forge build --offline --out quorum/target/direct-falcon512-out --cache-path quorum/target/direct-falcon512-cache
FOUNDRY_CONFIG=quorum/foundry.direct-lean-xmss.toml FOUNDRY_TEST=quorum/examples/direct-lean-xmss \
  forge build --offline --out quorum/target/direct-lean-xmss-out --cache-path quorum/target/direct-lean-xmss-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_SRC=quorum/examples/falcon512-stark-l2 FOUNDRY_TEST=quorum/examples/falcon512-stark-l2 \
  forge build --offline --out quorum/target/falcon512-stark-l2-out --cache-path quorum/target/falcon512-stark-l2-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/calendar-shrincs-stark-l2 \
  forge build --offline --out quorum/target/calendar-shrincs-stark-l2-out --cache-path quorum/target/calendar-shrincs-stark-l2-cache
FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST=quorum/examples/lean-xmss-stark-l2 \
  forge build --offline --out quorum/target/lean-xmss-stark-l2-out --cache-path quorum/target/lean-xmss-stark-l2-cache
FOUNDRY_CONFIG=quorum/examples/direct-calendar-shrincs/foundry.toml \
  forge build --offline --root quorum/examples/direct-calendar-shrincs
```

The first command also builds the `leansphincs-160` and `ml-dsa-65` L2 contracts into `quorum/out`.

## 1. Generate a Deployment Plan (`plan`)

Write an ordered deployment plan for a supported Sepolia network. The output file is replaced atomically so a failed run never corrupts an existing plan.

```sh
# All six schemes plus shared Merge Tree L2 on Ethereum Sepolia (11155111)
python3 scripts/deploy_v1_testnet_verifiers.py plan \
  --chain-id 11155111 \
  --schemes all \
  --out deployment-plan-sepolia.json

# Subset of schemes on Base Sepolia (84532)
python3 scripts/deploy_v1_testnet_verifiers.py plan \
  --chain-id 84532 \
  --schemes slh-dsa-sha2-128s,leansphincs-160 \
  --out deployment-plan-base-sepolia.json

# Read-only Mainnet inspection (never emits forge create commands)
python3 scripts/deploy_v1_testnet_verifiers.py plan \
  --chain-id 1 \
  --schemes slh-dsa-sha2-128s \
  --out deployment-plan-mainnet-readonly.json \
  --allow-mainnet-dry-run
```

Each entry in `contracts[]` reports one of four statuses:

- `compiled`: source and compiled artifact are present and pass the EIP-170 runtime size check (`<= 24,576` bytes). `forge_create.argv` includes `--broadcast`.
- `artifact_missing`: source is present, but the compiled JSON artifact has not been built yet. `forge_create.argv` omits `--broadcast` so only dry-run simulation is shown.
- `source_missing`: companion repository source is not staged under `deploy-companions/`. `forge_create` is `null`.
- `implementation_unavailable`: no EVM verifier exists in this tree for this role yet. `forge_create` is `null`.

### Executing a Plan Manually

1. Verify the target RPC chain ID first using the command in `cast_chain_id_argv`:

   ```sh
   cast chain-id --rpc-url "$RPC_URL"
   ```

2. Import a testnet deployer key into a password-protected Foundry keystore instead of passing raw private keys:

   ```sh
   cast wallet import testnet-deployer --interactive
   ```

3. Walk `contracts[]` strictly in plan order. For each contract with a non-null `forge_create`, apply its `forge_create.env` variables to that command. Every command sets `FOUNDRY_PROFILE=default`, and some also set `FOUNDRY_CONFIG`. Replace `@rpc_url` with your RPC URL, `@deployer_account` with your Foundry keystore name, `@calendar_shrincs_domain_hash` with your deployment's domain hash, and each `@address:<role>` placeholder with the EIP-55 checksummed address deployed in the earlier step.
4. Record the deployed address, runtime `codehash` (`cast keccak "$(cast code <addr> --rpc-url "$RPC_URL")"`), and pinned block number into a deployment manifest JSON file.

## 2. Estimate Deployment Budget (`estimate-budget`)

Compute a static gas and ETH estimate from the compiled artifacts referenced by a plan:

```sh
python3 scripts/deploy_v1_testnet_verifiers.py estimate-budget \
  --plan deployment-plan-sepolia.json \
  --gas-price-gwei 2.5
```

Example JSON output with the contract list abbreviated:

```json
{
  "chain_id": 11155111,
  "complete": true,
  "estimated_gas": 9650000,
  "estimated_eth": "0.024125000000000000",
  "gas_price_wei": 2500000000,
  "contracts": [
    {
      "role": "slh-dsa-sha2-128s.stark-l2-air-eval",
      "gas": 32620
    }
  ],
  "missing_artifacts": [],
  "unavailable_roles": []
}
```

`estimate-budget` validates that `plan` preserves the canonical scheme order, DAG order, and artifact paths before reading any artifact. It never invents costs for missing or unavailable contracts; when any role is uncompiled or unavailable, `"complete"` is `false`, and if zero artifacts are compiled, `"estimated_gas"` and `"estimated_eth"` are `null`.

**Gas model scope.** Per compiled contract, the estimator computes a static lower bound:

```text
32,000 (CREATE base) + 200 * len(runtime) + calldata_gas(creation_bytecode + abi_encoded_constructor_args)
```

Pending constructor `address` arguments are priced conservatively at `12 * 4 + 20 * 16 = 368` gas each, and the operator-supplied `bytes32` domain hash at `32 * 16 = 512` gas; dynamic `bytes` arguments (such as the `187`-byte Merge Tree and `192`-byte Calendar-SHRINCS verification keys) include ABI head offset, length word, payload, and right zero-padding. This static figure omits the `21,000` transaction intrinsic base fee per deployment, EIP-3860 initcode word metering (`2` gas per 32-byte word), constructor execution gas (such as `EXTCODEHASH` pins and verification-key unpacking), and L2 data-availability fees on Arbitrum, Base, and OP Sepolia. Fund the testnet deployer with comfortable headroom above `estimated_eth`.

### Check Testnet Funding

- Run `python3 scripts/check_v1_testnet_funding.py --address "$PUBLIC_ADDRESS" --chain 11155111 --rpc-env 11155111=SEPOLIA_RPC_URL` for a live check.
- For offline planning, replace the RPC mapping with `--offline-gas-gwei 11155111=2.5 --offline-balance-eth 11155111=0.5`. Repeat the chain and matching inputs for each Sepolia network.
- `deploy-only` covers the deployment DAG, `direct-only` (default) covers direct deployments and the one- and two-signer fixtures, and `full` adds the C16 STARK and Merge Tree checks to the DAG and direct checks.
- `--plan plan.json` uses that chain's selected schemes and requires its scoped artifacts. Deployment gas uses a static artifact estimate or measured runtime sizes with an initcode size allowance. Verification gas includes modeled costs where only rounded fixture measurements are published.
- `--safety-multiplier` defaults to `2.0`. Base, OP and Arbitrum treat its extra wei as shared L1 data-fee and fee-variation headroom. Constructor execution and L1 data fees have no separate quote.
- `--allow-keyed-rpc` opts into credentials, keyed hosts, queries and non-root paths. Keyed URLs require HTTPS unless the host is `localhost` or a loopback IP address. `--format json` selects JSON. Exit codes are `0` for ready, `3` for a deficit and `2` for an invalid input or failed check.

## 3. Verify a Deployment Manifest (`verify-manifest`)

A deployment manifest pins deployed addresses and expected runtime code hashes in canonical DAG order:

```json
{
  "schema_version": 1,
  "chain_id": 11155111,
  "block_number": 7500000,
  "contracts": [
    {
      "role": "slh-dsa-sha2-128s.stark-l2-air-eval",
      "address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
      "codehash": "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
      "depends_on": [],
      "runtime_size_bytes": 12345
    },
    {
      "role": "slh-dsa-sha2-128s.stark-l2-verifier",
      "address": "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
      "codehash": "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
      "depends_on": [
        "slh-dsa-sha2-128s.stark-l2-air-eval"
      ],
      "runtime_size_bytes": 18000
    }
  ]
}
```

Fields:

- `schema_version`: must be integer `1`.
- `chain_id`: must be one of the supported Sepolia chain IDs (or `1` only with `--allow-mainnet-dry-run`).
- `block_number` (optional): nonnegative integer block tag queried during online checks. If omitted, online checks query `"latest"`.
- `contracts[]`: nonempty array in valid topological order. Each entry requires:
  - `role`: canonical role name from the `32`-slot DAG (no duplicates).
  - `depends_on`: must exactly match the canonical DAG dependencies for `role`, and every listed dependency must appear earlier in `contracts[]`.
  - `address`: nonzero 20-byte address formatted with a valid EIP-55 mixed-case checksum.
  - `codehash`: 32-byte `0x`-prefixed Keccak-256 hash of deployed runtime bytecode (all-zero and empty-bytecode hashes are rejected).
  - `runtime_size_bytes` (optional): integer in `1..24576`.

### Offline Schema Check

```sh
python3 scripts/deploy_v1_testnet_verifiers.py verify-manifest \
  --manifest manifest-sepolia.json
```

Offline mode checks strict JSON syntax (no duplicate keys, no `NaN`/`Infinity`), schema version, allowlisted chain ID, DAG dependency ordering, EIP-55 checksums, codehash format, and EIP-170 runtime size bounds without making network calls.

### Online Read-Only Verification

```sh
python3 scripts/deploy_v1_testnet_verifiers.py verify-manifest \
  --manifest manifest-sepolia.json \
  --rpc-url "$SEPOLIA_RPC_URL"
```

Online mode first calls `eth_chainId` and aborts immediately if the RPC chain does not match `chain_id`. It then calls `eth_getCode(address, block_tag)` for every entry and verifies that the live bytecode is nonempty, `<= 24,576` bytes, not an EIP-7702 delegation designator (`0xef01`), matches `keccak256(code) == codehash`, and matches `runtime_size_bytes` when pinned.

For read-only Mainnet manifest verification, add `--allow-mainnet-dry-run`:

```sh
python3 scripts/deploy_v1_testnet_verifiers.py verify-manifest \
  --manifest manifest-mainnet.json \
  --rpc-url "$MAINNET_RPC_URL" \
  --allow-mainnet-dry-run
```

## 4. Generate Local Build Pins (`--local-build-manifest`)

Immutables depend on CREATE addresses: pass the live deployer's public address and first nonce (consecutive deployments, no key needed), plus `--calendar-domain-hash` for Calendar-SHRINCS plans.

```sh
python3 scripts/generate_v1_local_pins.py plan-replay --plan deployment-plan-sepolia.json --sender "$DEPLOYER_ADDRESS" --start-nonce "$FIRST_NONCE" --calendar-domain-hash "$DOMAIN_HASH" --format sh --out replay.sh
anvil --chain-id 11155111  # second terminal; then, from the repository root:
sh replay.sh
python3 scripts/generate_v1_local_pins.py collect-local --plan deployment-plan-sepolia.json --sender "$DEPLOYER_ADDRESS" --start-nonce "$FIRST_NONCE" --check-against-live manifest-sepolia.json --out runtime-pins.json
```

## Running the Test Suite

```sh
python3 -B -m unittest discover -s scripts -p 'test_deploy_v1_testnet_verifiers.py' -v
python3 -B -m unittest discover -s scripts -p 'test_check_v1_testnet_funding.py' -v
```
