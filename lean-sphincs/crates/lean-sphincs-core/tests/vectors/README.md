# Upstream EVM fixtures

SPDX-License-Identifier: MIT OR Apache-2.0

Extracted from [ethereum/lean-sphincs, LeanSphincs.t.sol](https://github.com/ethereum/lean-sphincs/blob/d06a1ad1/evm/test/LeanSphincs.t.sol)
at d06a1ad1e1173ff2a8fcdcfd7233e633ab85423f. The original license texts are included here.

Each record concatenates the decoded hex literals for the 40-byte public key, 40-byte
message and 6,772-byte signature, without ABI framing. File stems omit the
`test_python_` prefix. The first case comes from `pythonKey0_0()`.
`root_bits.bin` concatenates all 21 `root_bit*` records in Solidity source order.
The Python reference accepted the ten positive cases and rejected all six
out-of-range digit sums and all 21 root mismatches.

For the trace checksum in `reference.rs`, wrap `sphincs.keccak_f` during
`verify` of `key0_0`. Append the input lanes followed by the returned lanes,
each encoded as eight little-endian bytes. Restore the original function and
apply `sphincs.keccak256` to the resulting 368,000 bytes.
