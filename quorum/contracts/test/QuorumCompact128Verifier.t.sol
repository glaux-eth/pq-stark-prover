// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {QuorumCompact128RecursiveVerifier as Verifier} from "../src/QuorumCompact128RecursiveVerifier.sol";
import {QuorumCompact128Wire as Wire} from "../src/QuorumCompact128Wire.sol";

contract QuorumCompact128VerifierTest is QuorumTestBase {
    string private constant FILE = "quorum/vectors/quorum/fp4-compact128-c16-test.bin";
    uint256 private constant OUTER = 561 + Wire.CONTEXT_BYTES;
    Verifier private verifier;
    event log_named_uint(string key, uint256 value);

    function setUp() public {
        address t = _deploy("QuorumCompact128TranscriptAndFri");
        address binder = _deploy("QuorumFp4WrapBinding");
        address wrap = _deploy("QuorumFp4WrapAirEval");
        address rec = _deploy("QuorumFp4RecAirEval");
        address fold = _deploy("QuorumFp4FoldEval");
        address windows = _deploy("QuorumFp4WindowEval");
        verifier =
            Verifier(_deploy("QuorumCompact128RecursiveVerifier", abi.encode(t, binder, wrap, rec, fold, windows)));
    }

    function _hash(bytes memory proof) private pure returns (bytes32) {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        return keccak256(abi.encodePacked(Wire.PROGRAM_ID, root, lo, digest, policy));
    }

    function testVerifyQuorumProofGas() public {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        require(keccak256(proof) == 0xfd59c17dfcfcef222dd67ddd172a87f8f994762fe777d290ed13cf56d17862a1, "vector");
        require(proof.length <= 128225 && proof.length < 131072, "wire");
        uint256 safe = 536 + ((proof.length + 113 + 31) & ~uint256(31));
        require(safe < 131072, "Safe envelope");
        require(verifier.verifyQuorumProof(sh, POLICY, proof), "compact C16");
        (, uint64 used,,,) = vm.lastCallGas();
        bytes memory input = abi.encodeCall(verifier.verifyQuorumProof, (sh, POLICY, proof));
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
        emit log_named_uint("Safe bytes", safe);
        emit log_named_uint("verifyQuorumProof", used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", units);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 16777216, "Osaka cap");
    }

    function testCompactRejections() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        uint256[5] memory offsets = [
            uint256(112),
            OUTER + Wire.L2_HEADER_BYTES - 1,
            OUTER + Wire.L2_HEADER_BYTES + 22 * 680 + 39,
            OUTER + Wire.L2_HEADER_BYTES,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyQuorumProof(sh, POLICY, proof));
            proof[offsets[i]] ^= 0x01;
        }
        require(!verifier.verifyQuorumProof(sh, POLICY, bytes.concat(proof, hex"00")));
        proof[112] = 0x80;
        require(!verifier.verifyQuorumProof(sh, POLICY, proof), "legacy profile tag");
        proof[112] = 0x90;
        for (uint256 j; j < 8; ++j) {
            proof[OUTER + 80 + 24 + j] = 0xff;
        }
        require(!verifier.verifyQuorumProof(sh, POLICY, proof));
        proof = vm.readFileBinary("quorum/vectors/quorum/fp4-c16-test.bin");
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, proof));
    }
}
