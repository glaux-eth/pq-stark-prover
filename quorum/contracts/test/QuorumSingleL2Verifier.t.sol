// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {QuorumSingleL2RecursiveVerifier as Verifier} from "../src/QuorumSingleL2RecursiveVerifier.sol";
import {QuorumSingleL2Wire as Wire} from "../src/QuorumSingleL2Wire.sol";
// Include the standalone Safe integration in the default Foundry build and runtime checks.
import {SafeSingleL2Test} from "../../examples/single-l2-erc8569/SafeSingleL2.t.sol";

contract QuorumSingleL2VerifierTest is QuorumTestBase {
    string private constant FILE = "quorum/vectors/quorum/fp4-single-l2-c16-test.bin";
    string private constant FILE64 = "quorum/vectors/quorum/fp4-single-l2-c64-test.bin";
    string private constant FILE128 = "quorum/vectors/quorum/fp4-single-l2-c128-test.bin";
    uint256 private constant OUTER = 561;
    Verifier private verifier;
    event log_named_uint(string key, uint256 value);

    function setUp() public {
        address evaluator = _deploy("QuorumSingleL2AirEval");
        verifier = Verifier(_deploy("QuorumSingleL2RecursiveVerifier", abi.encode(evaluator)));
    }

    function _hash(bytes memory proof) private pure returns (bytes32) {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        return keccak256(abi.encodePacked(Wire.PROGRAM_ID, root, lo, digest, policy));
    }

    function testVerifyQuorumProofGas() public {
        bytes memory proof = vm.readFileBinary(FILE);
        require(proof.length == 171705, "wire");
        require(keccak256(proof) == 0x75770edb895ef85291cab9570b7b89e15004ca585d4aee441d23f601397ca417, "fixture");
        _measure(proof, 16);
    }

    function testVerifyQuorumProofGasC64() public {
        bytes memory proof = vm.readFileBinary(FILE64);
        require(proof.length == 171545, "wire");
        require(keccak256(proof) == 0x2a864bd6fca884f18f416e6b994ebf97dbe64dc03ef74f5d54f0fdd795a97663, "fixture");
        _measure(proof, 64);
    }

    function testVerifyQuorumProofGasC128() public {
        bytes memory proof = vm.readFileBinary(FILE128);
        require(proof.length == 172105, "wire");
        require(keccak256(proof) == 0x200c8e8053638fd63516c45ef8ce4c12691ea120bad77b83df94dad6fa3ea2d4, "fixture");
        _measure(proof, 128);
    }

    function _measure(bytes memory proof, uint256 capacity) private {
        bytes32 sh = _hash(proof);
        (,,, uint256 policy) = _statement(proof);
        require(policy == (POLICY ^ ((16 ^ capacity) << 224)), "capacity");
        require(verifier.verifyQuorumProof(sh, policy, proof), "single L2");
        (, uint64 used,,,) = vm.lastCallGas();
        bytes memory input = abi.encodeCall(verifier.verifyQuorumProof, (sh, policy, proof));
        // Count one token per zero byte and four per nonzero byte in the direct call.
        uint256 units = input.length;
        assembly ("memory-safe") {
            let end := add(add(input, 32), mload(input))
            for { let ptr := add(input, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { units := add(units, 3) }
            }
        }
        uint256 regular = used + 4 * units;
        uint256 floor = 10 * units;
        uint256 total = 21000 + (regular > floor ? regular : floor);
        emit log_named_uint("wire", proof.length);
        emit log_named_uint("verifyQuorumProof", used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", units);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 16777216, "Osaka cap");
        emit log_named_uint("Osaka headroom", 16777216 - total);
        emit log_named_uint("gas per capacity slot (floor)", total / capacity);
    }

    function testCapacitySwaps() public view {
        string[3] memory files = [FILE, FILE64, FILE128];
        for (uint256 i; i < files.length; ++i) {
            bytes memory source = vm.readFileBinary(files[i]);
            for (uint256 j; j < files.length; ++j) {
                if (i == j) continue;
                // Replace the entire prefix so the preimage, digest and policy agree.
                bytes memory dest = vm.readFileBinary(files[j]);
                (,,, uint256 policy) = _statement(dest);
                assembly ("memory-safe") {
                    mcopy(add(source, 32), add(dest, 32), OUTER)
                }
                require(!verifier.verifyQuorumProof(_hash(dest), policy, source), "capacity swap");
            }
        }
    }

    function testSingleRejections() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        require(!verifier.verifyQuorumProof(bytes32(uint256(sh) ^ 1), POLICY, proof));
        uint256[9] memory offsets = [
            uint256(48),
            OUTER + 40,
            OUTER + Wire.L2_OOD_START + 31,
            OUTER + Wire.L2_OOD_END,
            OUTER + 10055,
            OUTER + Wire.L2_HEADER_BYTES - 1,
            OUTER + Wire.L2_HEADER_BYTES,
            OUTER + Wire.L2_HEADER_BYTES + 21 * 1544 + 39,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyQuorumProof(sh, POLICY, proof));
            proof[offsets[i]] ^= 0x01;
        }
        require(!verifier.verifyQuorumProof(sh, POLICY, bytes.concat(proof, hex"00")));
        proof[112] = 0x90;
        require(!verifier.verifyQuorumProof(sh, POLICY, proof));
        proof[112] = 0xa0;
        for (uint256 i; i < 8; ++i) {
            proof[OUTER + Wire.L2_OOD_START + 24 + i] = 0xff;
        }
        require(!verifier.verifyQuorumProof(sh, POLICY, proof));
        proof = vm.readFileBinary("quorum/vectors/quorum/fp4-compact128-c16-test.bin");
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, proof));
    }

    function testDifferentActionWithValidPreimage() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        // Change target, then rebind both the digest and statement hash.
        proof[113 + 9 * 32 - 1] ^= 0x01;
        assembly ("memory-safe") {
            let start := add(proof, 32)
            mstore(add(start, 48), keccak256(add(start, 113), 448))
        }
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, proof));
    }
}
