// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";
import {QuorumDeepV050 as V050} from "./QuorumDeepV050.sol";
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
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;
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

    function evaluate(bytes calldata coeffs, uint256 offset, uint256 x) external pure returns (uint256 value) {
        value = Fri.finalValue(coeffs, offset, x);
        require(value == finalValue(coeffs, offset, x), "finalValue mismatch");
    }

    function testHighestCoefficient() public view {
        bytes memory coeffs = new bytes(65 * 24);
        coeffs[64 * 24 + 7] = 0x01;
        // 2^64 mod Goldilocks is 2^32 - 1.
        require(this.evaluate(coeffs, 0, 2) == uint256(0xffffffff) << 128, "c64 omitted");
    }

    // 49 words hold 65 triples of uint64 limbs and eight bytes of trailing data.
    function testFuzzFinalValue(bytes32[49] calldata words, uint64 x) public view {
        this.evaluate(abi.encodePacked("prefix00", words), 8, x);
    }

    function testFinalValueBoundaries() public view {
        // The wire rejects limbs >= P. Also stress the evaluator with full-width raw limbs.
        uint256[5] memory edges = [uint256(0), 1, P - 1, P, MASK];
        bytes32[49] memory words;
        for (uint256 i; i < edges.length; ++i) {
            uint256 limb = edges[i];
            bytes32 word = bytes32((limb << 192) | (limb << 128) | (limb << 64) | limb);
            for (uint256 j; j < words.length; ++j) {
                words[j] = word;
            }
            bytes memory data = abi.encodePacked("prefix00", words);
            for (uint256 j; j < edges.length; ++j) {
                this.evaluate(data, 8, edges[j]);
            }
        }
    }

    // Frozen v0.5.0 reference (a14bcaa), including reduction after every step.
    function finalValue(bytes calldata p, uint256 offset, uint256 x) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            let start := add(p.offset, offset)
            let a := 0
            let b := 0
            let c := 0
            for { let i := add(start, 1560) } gt(i, start) {} {
                i := sub(i, 24)
                let v := calldataload(i)
                a := mod(add(mul(a, x), shr(192, v)), P)
                b := mod(add(mul(b, x), and(shr(128, v), MASK)), P)
                c := mod(add(mul(c, x), and(shr(64, v), MASK)), P)
            }
            value := or(shl(128, a), or(shl(64, b), c))
        }
    }

    // Independent 64-bit weights exercise each table entry, including values
    // above P that cannot occur in a real table of rho powers.
    function testFuzzBatchBaseAndDeep(bytes32[117] calldata words, uint192[5] calldata terms, uint24 draw) public view {
        this.evaluate(abi.encodePacked(words), terms, draw);
    }

    function testBatchBaseAndDeepBoundaries() public view {
        uint256[4] memory edges = [uint256(0), 1, P - 1, MASK];
        bytes32[117] memory words;
        uint192[5] memory terms;
        for (uint256 i; i < edges.length; ++i) {
            uint256 limb = edges[i];
            bytes32 word = bytes32((limb << 192) | (limb << 128) | (limb << 64) | limb);
            for (uint256 j; j < words.length; ++j) {
                words[j] = word;
            }
            terms = [uint192(1), type(uint192).max, uint192(0), uint192(1 << 128), uint192(1)];
            this.evaluate(abi.encodePacked(words), terms, 0);
            uint192 high = uint192(((P - 1) << 128) | ((P - 1) << 64) | (P - 1));
            terms = [high, high, high, high, high];
            this.evaluate(abi.encodePacked(words), terms, type(uint24).max);
            terms[2] = 1 << 128; // Multiplicative identity, last query slot.
            this.evaluate(abi.encodePacked(words), terms, type(uint24).max - 1);
        }
    }

    function _canonical(uint256 v) private pure returns (uint256) {
        return F.pack((v >> 128) % P, ((v >> 64) & MASK) % P, (v & MASK) % P);
    }

    function evaluate(bytes calldata p, uint192[5] calldata terms, uint24 draw) external pure {
        // Match QuorumTranscriptAndFri.run's scratch reservation before allocating structs.
        assembly ("memory-safe") {
            mstore(0x40, 11968)
            for { let i := 0 } lt(i, 11808) { i := add(i, 32) } {
                mstore(add(160, i), shr(192, calldataload(add(p.offset, shr(2, i)))))
            }
        }
        Fri.Deep memory d;
        d.w = 160;
        // 369 weights, eight padding bytes, 70 columns, eight padding bytes,
        // eight quotient triples and the mask triple.
        uint256 at = 369 * 8 + 8;
        uint256 q = at + 70 * 8 + 8;
        {
            (uint256 a, uint256 b) = Fri.batchBase(p, at, d, q);
            (uint256 main, uint256 shifted) = V050.batchBase(p, at, d, q);
            require(a == main && b == shifted, "batchBase mismatch");
        }

        Fri.Challenges memory c;
        c.z = _canonical(terms[0]);
        if ((c.z & MASK) == 0) c.z |= 1;
        c.linear = _canonical(terms[1]);
        c.eta = _canonical(terms[2]);
        c.draws = new uint256[](17);
        uint256 index = draw % 17;
        c.draws[index] = draw;
        d.az = _canonical(terms[3]);
        d.ah = _canonical(terms[4]);
        d.hz = F.mulBase(c.z, 0xf6b2cffe2306baac);
        Fri.denominators(d, c);
        uint256 actual = Fri.deep(p, c, d, at, q, index);

        // Reconstruct the unscaled v0.5.0 factor independently using field operations.
        uint256 x = F.fromBase(d.points[index]);
        uint256 divisor = F.mul(F.sub(x, c.z), F.sub(x, d.hz));
        uint256 factor = F.mul(F.add(x, c.linear), F.inv(divisor));
        require(d.factor[index] == F.mul(c.eta, factor), "scaled factor mismatch");
        d.factor[index] = factor;
        require(actual == V050.deep(p, c, d, at, q, index), "deep mismatch");
    }

    function testExecuteBound() public pure {
        uint256 leafBytes = 5 * 32 + 8 * (70 + 27 + 3 * 24);
        uint256 siblingBytes = 48 * (24 + 24 + 21 + 18 + 15);
        uint256 bound = OUTER + Wire.L2_HEADER_BYTES + 17 * (leafBytes + siblingBytes);
        // ABI selector, nine head words, two lengths, one target data word.
        require(bound == 123289 && 4 + 12 * 32 + ((bound + 31) / 32) * 32 < 128 * 1024);
    }
}

/// Synthetic L2 openings: K384 salts are raw bytes, payload limbs are canonical field words.
contract QuorumSaltedFriTest {
    uint64 constant GOLDILOCKS = 0xffffffff00000001;

    function saltedAuthenticate(bytes calldata p) external pure returns (bool) {
        // Seventeen equal draws collapse to one opening at position zero in every tree.
        uint256[] memory draws = new uint256[](17);
        Merkle.Level[5] memory levels;
        return Fri.authenticate(p, draws, levels);
    }

    function testRawSaltIsOpaqueAndPayloadIsCanonical() public view {
        // Every 64-bit limb of this salt is at least P. Only payload limbs are field words.
        bytes32 salt = bytes32(type(uint256).max);
        require(this.saltedAuthenticate(_saltedOpenings(salt, GOLDILOCKS - 1)), "all-ones salt rejected");
        require(!this.saltedAuthenticate(_saltedOpenings(salt, GOLDILOCKS)), "payload limb P accepted");
        require(!this.saltedAuthenticate(_saltedOpenings(salt, type(uint64).max)), "payload limb 2^64-1 accepted");
    }

    /// Build the five salted openings with matching roots, so only the payload limb can fail.
    function _saltedOpenings(bytes32 salt, uint64 limb) private pure returns (bytes memory p) {
        p = new bytes(11168);
        uint256 at = Wire.L2_HEADER_BYTES;
        for (uint256 j; j < 5; ++j) {
            _write(p, at, abi.encodePacked(salt));
            // The first payload limb follows the 32-byte raw salt.
            if (j == 0) {
                _write(p, at + 32, abi.encodePacked(limb));
            }
            at = _open(p, at, j);
        }
        require(at == p.length, "opening layout");
    }

    /// Commit opening j at position zero, a left child at every level, with zero siblings.
    function _open(bytes memory p, uint256 at, uint256 j) private pure returns (uint256) {
        uint256 width;
        bytes32 hi;
        bytes16 lo;
        {
            uint256 words = j == 0 ? 70 : j == 1 ? 27 : 24;
            uint256 tag = j == 0 ? 0x51060100 : j == 1 ? 0x51060300 : 0x51060400 + j - 2;
            width = 32 + 8 * words;
            // Leaf prefix: 0x8001, tree tag, projected index zero and payload word count.
            bytes memory header = abi.encodePacked((0x8001 << 240) | (tag << 208) | (words << 112));
            (hi, lo) = _k384(bytes.concat(_slice(header, 0, 18), _slice(p, at, width)));
        }
        uint256 depth = j < 2 ? 24 : 27 - 3 * j;
        for (uint256 k; k < depth; ++k) {
            (hi, lo) = _k384(abi.encodePacked(bytes2(0x8002), hi, lo, bytes32(0), bytes16(0)));
        }
        _write(p, j < 2 ? 48 * j : 3048 + 48 * (j - 2), abi.encodePacked(hi, lo));
        return at + width + 48 * depth;
    }

    function _k384(bytes memory preimage) private pure returns (bytes32 hi, bytes16 lo) {
        hi = keccak256(preimage);
        preimage[0] = 0x81;
        lo = bytes16(keccak256(preimage));
    }

    function _slice(bytes memory data, uint256 start, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[start + i];
        }
    }

    function _write(bytes memory data, uint256 start, bytes memory value) private pure {
        for (uint256 i; i < value.length; ++i) {
            data[start + i] = value[i];
        }
    }
}
