// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumTranscript} from "../src/IQuorumEvaluator.sol";
import {QuorumPrecomputed as C} from "../src/generated/QuorumPrecomputed.sol";
import {QuorumRecursiveVerifier} from "../src/QuorumRecursiveVerifier.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumTranscriptAndFri} from "../src/QuorumTranscriptAndFri.sol";
import {QuorumSaltedFri as Fri} from "../src/QuorumSaltedFri.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";

/// Recover the actual first quotient leaf even when siblings are shared.
contract ZkTranscriptHarness is QuorumTranscriptAndFri {
    function maskOffset(bytes calldata wire, bytes32 sh) external pure returns (uint256) {
        assembly ("memory-safe") { mstore(0x40, 11968) }
        uint256 start = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
        uint256 outer = start + Wire.CONTEXT_BYTES;
        K384.State memory state = K384.prefix(C.QUORUM_L1B_VK_DIGEST_4);
        QuorumTranscript memory result;
        require(_l1Transcript(wire[start:outer], 4, _statementWords(wire[:112]), state, result));
        Fri.Challenges memory challenges;
        bytes calldata p = wire[outer:];
        require(_l2Transcript(p, sh, state, challenges));
        Merkle.Level[5] memory levels;
        require(Fri.authenticate(p, challenges.draws, levels));
        challenges.eta = 0;
        require(!Fri.verify(p, challenges), "zero eta");
        return outer + levels[1].start + 32 + 8 * 24;
    }
}

contract QuorumZkE2ETest is QuorumTestBase {
    uint256 constant INNER = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
    uint256 constant OUTER = INNER + Wire.CONTEXT_BYTES;

    function testBlindedWire() public {
        bytes memory proof = vm.readFileBinary("quorum/vectors/quorum/controller-execute.bin");
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        bytes32 sh = _statementHash(root, lo, digest, policy);
        bytes memory args = abi.encode(
            _deploy("QuorumTranscriptAndFri"),
            _deploy("QuorumWrapBinding"),
            _deploy("QuorumWrapAirEval"),
            _deploy("QuorumRecAirEval"),
            _deploy("QuorumFoldEval")
        );
        QuorumRecursiveVerifier verifier = QuorumRecursiveVerifier(_deploy("QuorumRecursiveVerifier", args));
        require(verifier.verifyQuorumProof(sh, policy, proof), "blinded proof");
        ZkTranscriptHarness harness = ZkTranscriptHarness(_deployArtifact("QuorumZkE2E.t.sol:ZkTranscriptHarness", ""));
        uint256[6] memory offsets = [
            INNER + Wire.L1_OOD_START + 258 * 24,
            INNER + Wire.L1_FINAL_START + 64 * 24,
            OUTER + Wire.L2_OOD_START + 77 * 24,
            OUTER + 3192 + 64 * 24,
            OUTER + Wire.L2_HEADER_BYTES,
            harness.maskOffset(proof, sh)
        ];
        for (uint256 i; i < offsets.length; ++i) {
            uint256 at = offsets[i] + 7;
            proof[at] ^= 0x01;
            require(!verifier.verifyQuorumProof(sh, policy, proof), "accepted modified opening");
            proof[at] ^= 0x01;
        }
    }

    function evaluate(bytes calldata coeffs) external pure returns (uint256) {
        return Fri.finalValue(coeffs, 0, 2);
    }

    function testHighestCoefficient() public view {
        bytes memory coeffs = new bytes(65 * 24);
        coeffs[64 * 24 + 7] = 0x01;
        // 2^64 mod Goldilocks is 2^32 - 1.
        require(this.evaluate(coeffs) == uint256(0xffffffff) << 128, "c64 omitted");
    }

    function testExecuteBound() public pure {
        uint256 leafBytes = 5 * 32 + 8 * (70 + 27 + 3 * 24);
        uint256 siblingBytes = 48 * (24 + 24 + 21 + 18 + 15);
        uint256 bound = OUTER + Wire.L2_HEADER_BYTES + 17 * (leafBytes + siblingBytes);
        // ABI selector, nine head words, two lengths, one target data word.
        require(bound == 123289 && 4 + 12 * 32 + ((bound + 31) / 32) * 32 < 128 * 1024);
    }
}
