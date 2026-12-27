# Fp4 WindowEval v1.2.0 gas cut

## Release measurements

The v1.2.0 benchmark used solc 0.8.30 with `via_ir = false` and
`optimizer_runs = 10000`. Prague and Osaka gave the same results. The
baseline is v1.1.0 with the same compiler settings.

| Metric | v1.1.0 | v1.2.0 | Change |
| --- | ---: | ---: | ---: |
| `QuorumFp4WindowEval` deployed runtime | 24,267 B | 22,464 B | −1,803 B |
| C16 `verifyQuorumProof` gas | 13,884,845 | 13,561,234 | −323,611 |
| C64 `verifyQuorumProof` gas | 14,247,220 | 13,891,273 | −355,947 |
| C128 `verifyQuorumProof` gas | 14,402,935 | 14,046,409 | −356,526 |

The runtime has 2,112 B of headroom under the 24,576 B EIP-170 limit.
The Safe 1.5.0 `execTransaction` benchmark combines measured execution gas
with an EIP-7623 model that prices every calldata byte as nonzero. These
totals are gas used, not the gas limit the transaction needs.

| Capacity | Safe worst-case gas used | Cap minus gas used |
| --- | ---: | ---: |
| C64 | 16,523,056 | 254,160 |
| C128 | 16,670,286 | 106,930 |

**Safe 1.5.0 `execTransaction` still does not fit on Osaka at C64 or C128.**
EIP-7825 caps the gas limit at 16,777,216, and EIP-150 withholds 1/64 of the
remaining gas at each of the four calls from the Safe proxy to the verifier.
With the fixture calldata, the cap leaves 14,829,304 execution gas at C64 and
14,835,800 at C128. Forwarding the verifier's own gas through four calls needs
at least 14,794,479 at C64 and 14,959,702 at C128, before any Safe, signer or
adapter overhead. C128 is already over. C64 has 34,825 gas left, less than the
roughly 50k that one proof copy costs. `Fp4Compact128V2Safe.t.sol` checks that
both transactions fail at the capped limit.

The benchmark run reported 183/183 quorum tests on each fork, 23/23
`fp4-erc8569` tests, Prague/Osaka runtime parity counts of 131 and 51,
and a passing `verify_window_eval_v120.py --smt` check.

## Cost model

With `via_ir = false`, inline assembly that references Solidity variables
bypasses the Yul optimizer. Stack layout therefore follows the source, and
only the opcode-level CSE pass can improve it. That pass stops at every
instruction with more than two arguments, including `MULMOD`, `ADDMOD` and
`MCOPY`. It cannot propagate a pointer's value across a `MULMOD`.

| Operation | Gas |
| --- | ---: |
| `mload(literal)` | 6 |
| `mload(add(ptr, literal))` | 12 |
| Assign to an existing variable (`SWAP`, `POP`) | 5 |
| Failed or taken `if gt(n, k)` | 25 |
| `mulmod` against `mul`, plus pushing P | +6 |
| `mcopy` per word | 3 |

The model gives 152.3 gas per `interpolate` row, against 151.7 measured
(1,605,730 / 49 / 216).

## Changes

The kernel savings below are static opcode estimates for C16 and C128.
The C16 baselines come from the [`v0.6.0` Pass 3 trace](fp4-wire.md#isolated-gas),
so the modeled C16 total compares with the measured 366,031 gas cut from
Pass 3. The cut from v1.1.0 is 323,611 gas.

| Kernel | Before | After | C16 Pass 3 baseline | C16 model | C128 model |
| --- | --- | --- | ---: | ---: | ---: |
| `interpolate` | 8 rows per loop, four stack copies per loop, 4-word rows: 152.3 gas/row | 16 rows per loop with an odd block peeled, prefix kept on top of the stack, 3-word rows: about 140.7 gas/row | 1,605,730 | −123k | −146k |
| `combine` | Two Yul calls and two comparisons per slot | Both pairs inlined, one loop per payload run | 991,900 | −83k | −83k |
| `path` | 9 sequential depth tests, 4-word row copy | Nested tests, 3-word row copy | 1,382,731 | −48k | −50k |
| `collect` | `add(ptr, literal)` for 5 accesses per row | Two bulk copies and literal addresses | 567,959 | −34k | −34k |
| `expand`, `put`, `vector` | Head moments written back through a pointer | Head moments at fixed scratch 8384 | 419,979 (`expand`) | −34k | −38k |
| `fold` | 27 `mload(add(src, literal))` split by `MULMOD` | `mload(literal)` | 503,622 | −24k | −32k |
| Window memory, `sendWindow` | 5,234 words, 80+ row loop | 4,466 words, one copy per tree | — | −27k | −27k |
| **Total** | | | **13,927,265** | **−0.37M** | **−0.41M** |

`P` is held in a stack slot in the unrolled kernels. `DUP` costs the same
3 gas as `PUSH8` but takes one byte instead of nine. This pays for inlining
`combine` and the larger `interpolate` loop.

## Rejected

* **Relative `path` constants.** Replacing each row's `x` with immediates
  `w^j` and scaling once per path would save roughly 80k more at C16. The
  sums stay congruent, but their unreduced bytes change. It would need new
  C64 and C128 window hashes.
* **`WrapBinding.finalSum`.** Its Horner step costs 17 gas per coefficient:
  literal `MLOAD`, `ADD`, `DUP`, `MUL`. Paterson-Stockmeyer needs the same
  load, multiplication and addition for each coefficient, so it can only save
  part of the 43 reductions per lane and must also load or keep the powers.
* **SWAR field addition.** `ADDMOD` costs 8 gas. There is no expensive
  division to avoid, while masks and carry correction add opcodes.

## Validation

Build the verifier and run the WindowEval checks from the repository root.

```sh
python3 quorum/scripts/verify_window_eval_v120.py --smt   # needs z3-solver
cargo run --release --offline --manifest-path quorum/Cargo.toml -p quorum-prover -- codegen --fp4
export FOUNDRY_CONFIG=quorum/foundry.toml
forge build --offline --force --build-info --ast
forge test --offline --isolate --match-path '*QuorumFp4Verifier.t.sol' -vv
forge test --offline --isolate --match-contract QuorumFp4VerifierTest \
  --match-test testVerifyQuorumProofGas --decode-internal -vvvv
```

`codegen --fp4` refreshes `WINDOW_EVAL_HASH` before the build. `testBindingC64`
and `testBindingC128` pin the raw WindowEval return bytes. The Python check
reads the Solidity source for schedule and layout checks. Its SMT goals
cover interpolation loop parity and the nested `path` and `collect` branch
conditions. `path`, `collect`, `expand` and `interpolate` share a 3-word
row stride.

The [Safe gas benchmark commands](../examples/fp4-erc8569/README.md)
report the modeled gas used for `execTransaction` and check that it fails
at the Osaka gas limit.
