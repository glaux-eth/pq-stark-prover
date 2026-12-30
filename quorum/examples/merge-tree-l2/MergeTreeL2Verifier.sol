// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4K384 as Transcript} from "../../contracts/src/QuorumFp4TranscriptAndFri.sol";
import {MergeTreeL2Fri as Fri} from "./MergeTreeL2Fri.sol";
import {MergeTreeL2AirEval} from "./MergeTreeL2AirEval.sol";

/// The caller independently authenticates the records and expected public inputs.
abstract contract MergeTreeL2VerifierCore {
    error InvalidHelper();
    error InvalidKey();

    bytes32 public constant PROGRAM_ID = keccak256("glaux.quorum.merge.l2.v1");
    bytes32 private constant AIR_HASH = 0xd267275f7fa95793e208bec29daf1869db35aaa9e0c6894eae7a2980ec5335a7;
    uint64 private constant P = 0xFFFFFFFF00000001;
    address public immutable AIR;
    uint8 public immutable DEPTH;
    uint8 public immutable BITS;
    uint8 public immutable DIGEST;
    bytes32 private immutable PREFIX_HI;
    uint128 private immutable PREFIX_LO;
    bytes32 private immutable FIXED_HASH;
    bytes32 private immutable CHILD0;
    bytes32 private immutable CHILD1;
    bytes32 private immutable CHILD2;

    // The pinned hash excludes empty code. Inspect only the first byte for the reserved prefix.
    function pinned(address target) private view returns (bool ok) {
        bytes32 expected = AIR_HASH;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            ok := and(iszero(eq(byte(0, mload(0)), 0xef)), eq(extcodehash(target), expected))
        }
    }

    /// key := depth || log2(domain) || digestBytes || prefix || fixedRoot || childVk || childRoot.
    /// The deployer must use the Rust-derived key for the intended profile and depth.
    constructor(address evaluator, bytes memory key) {
        if (!pinned(evaluator)) revert InvalidHelper();
        if (key.length < 3) revert InvalidKey();
        AIR = evaluator;
        DEPTH = uint8(key[0]);
        BITS = uint8(key[1]);
        DIGEST = uint8(key[2]);
        if (
            DEPTH < 2 || DEPTH > 7 || (BITS != 16 && BITS != 24 && BITS != 26) || (DIGEST != 40 && DIGEST != 48)
                || key.length != 147 + uint256(DIGEST)
        ) revert InvalidKey();
        bytes32 hi;
        uint128 lo;
        bytes32 fixedHash;
        bool emptyFixedRoot;
        uint256 width = DIGEST;
        assembly ("memory-safe") {
            hi := mload(add(key, 35))
            lo := shr(128, mload(add(key, 67)))
            let fixedRoot := add(key, 83)
            fixedHash := keccak256(fixedRoot, width)
            emptyFixedRoot := iszero(or(mload(fixedRoot), shr(mul(sub(64, width), 8), mload(add(fixedRoot, 32)))))
        }
        if ((hi == 0 && lo == 0) || emptyFixedRoot) revert InvalidKey();
        PREFIX_HI = hi;
        PREFIX_LO = lo;
        FIXED_HASH = fixedHash;
        (CHILD0, CHILD1, CHILD2) = decodeChild(key, width);
    }

    // Both child digests are six big-endian Goldilocks limbs. The outer prefix
    // and fixed root are opaque Keccak bytes.
    function decodeChild(bytes memory key, uint256 width) private pure returns (bytes32 a, bytes32 b, bytes32 c) {
        assembly ("memory-safe") {
            let child := add(add(key, 83), width)
            a := mload(child)
            b := mload(add(child, 32))
            c := mload(add(child, 64))
        }
        if ((a == 0 && bytes16(b) == 0) || (uint128(uint256(b)) == 0 && c == 0)) revert InvalidKey();
        if (!canonical(a) || !canonical(b) || !canonical(c)) revert InvalidKey();
    }

    function canonical(bytes32 word) private pure returns (bool) {
        for (uint256 shift; shift < 256; shift += 64) {
            if (uint64(uint256(word) >> shift) >= P) return false;
        }
        return true;
    }

    /// The hash must be supplied by the relying application from its expected
    /// node and trusted level. Never authorize a statement read from the proof alone.
    function verifyMergeProof(bytes32 publicInputsHash, bytes calldata proof) external view returns (bool) {
        Fri.Replay memory r;
        r.c.bits = BITS;
        r.digest = DIGEST;
        r.finalAt = 13184 + 7 * r.digest;
        r.nonceAt = r.finalAt + (BITS == 16 ? 256 : 2048);
        if (proof.length < 273 + r.nonceAt + 8 || !pinned(AIR)) return false;
        bytes calldata s = proof[:273];
        bytes calldata p = proof[273:];
        if (keccak256(p[:r.digest]) != FIXED_HASH || !validStatement(s)) return false;
        bytes memory child = abi.encodePacked(CHILD0, CHILD1, CHILD2);
        if (keccak256(abi.encodePacked(PROGRAM_ID, s, child)) != publicInputsHash) return false;
        bytes memory words = statementWords(s);
        if (!replay(p, r, publicInputsHash, words) || !Fri.verify(p, r)) return false;
        return evaluate(p, r, bytes.concat(words, child));
    }

    function evaluate(bytes calldata p, Fri.Replay memory r, bytes memory words) private view returns (bool) {
        uint256 start = 4 * r.digest;
        return MergeTreeL2AirEval(AIR)
            .evaluate(p[start:start + 13184], words, [r.c.z, r.gamma, r.beta, r.c.alpha], BITS == 16);
    }

    function validStatement(bytes calldata s) private view returns (bool) {
        uint256 count = uint32(bytes4(s[116:120]));
        uint256 weight = uint64(bytes8(s[120:128]));
        return uint8(s[128]) == DEPTH && bytes4(s[112:116]) != 0 && count == (uint256(1) << (2 * DEPTH))
            && weight >= count && weight <= count * type(uint32).max && Merkle.canonical(s[:48])
            && Merkle.canonical(s[225:]);
    }

    // MergeNode::public uses two w32 blocks and twelve interleaved pairs
    // of least-significant-first u32 limbs. Padding words stay zero.
    function statementWords(bytes calldata s) private pure returns (bytes memory words) {
        words = new bytes(816);
        assembly ("memory-safe") {
            let base := add(words, 32)
            calldatacopy(base, s.offset, 48)
            let dst := add(base, 48)
            for { let i := 48 } lt(i, 112) { i := add(i, 32) } {
                let v := calldataload(add(s.offset, i))
                for { let j := 0 } lt(j, 5) { j := add(j, 1) } {
                    mstore(dst, shl(192, shr(208, v)))
                    v := shl(48, v)
                    dst := add(dst, 8)
                }
                mstore(dst, shl(192, shr(240, v)))
                dst := add(dst, 8)
            }
            mstore(add(base, 144), shl(192, shr(224, calldataload(add(s.offset, 112)))))
            mstore(add(base, 152), shl(192, shr(224, calldataload(add(s.offset, 116)))))
            mstore(add(base, 160), shl(192, shr(192, calldataload(add(s.offset, 120)))))
            mstore(add(base, 168), shl(192, byte(0, calldataload(add(s.offset, 128)))))
            dst := add(base, 192)
            for { let i := 173 } gt(i, 128) { i := sub(i, 4) } {
                let a := shr(224, calldataload(add(s.offset, i)))
                let b := shr(224, calldataload(add(add(s.offset, i), 48)))
                mstore(dst, or(shl(192, a), shl(128, b)))
                dst := add(dst, 48)
            }
            calldatacopy(add(base, 768), add(s.offset, 225), 48)
        }
    }

    function replay(bytes calldata p, Fri.Replay memory r, bytes32 h, bytes memory words) private view returns (bool) {
        uint256 d = r.digest;
        uint256 end = 4 * d + 13184;
        if (!Merkle.canonical(p[4 * d:end]) || !Merkle.canonical(p[r.finalAt:r.nonceAt])) return false;
        K384.State memory state = K384.State(PREFIX_HI, PREFIX_LO);
        K384.absorb(state, abi.encodePacked(h));
        K384.absorbFpSlice(state, words);
        K384.absorbCalldata(state, K384.ABSORB, p[d:2 * d]);
        r.gamma = Transcript.squeeze(state);
        r.beta = Transcript.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, p[2 * d:3 * d]);
        r.c.alpha = Transcript.squeeze(state);
        K384.absorbCalldata(state, K384.ABSORB, p[3 * d:4 * d]);
        do {
            r.c.z = Transcript.squeeze(state);
        } while (uint64(r.c.z) == 0);
        Transcript.absorbSlice(state, p[4 * d:end]);
        r.c.rho = Transcript.squeeze(state);
        r.c.linear = Transcript.squeeze(state);
        for (uint256 j; j < 3; ++j) {
            K384.absorbCalldata(state, K384.ABSORB, p[end:end + d]);
            end += d;
            r.c.beta[j] = Transcript.squeeze(state);
        }
        Transcript.absorbSlice(state, p[r.finalAt:r.nonceAt]);
        bytes calldata nonce = p[r.nonceAt:r.nonceAt + 8];
        if (!K384.validNonce(state, uint64(bytes8(nonce)), BITS == 16 ? 8 : BITS == 24 ? 29 : 32)) return false;
        K384.absorbCalldata(state, K384.ABSORB, nonce);
        r.c.draws = draw(state, BITS);
        return true;
    }

    function draw(K384.State memory state, uint8 bits) private pure returns (uint256[] memory ids) {
        ids = new uint256[](bits == 16 ? 8 : bits == 24 ? 24 : 26);
        for (uint256 i; i < ids.length;) {
            uint256 id = K384.query(state, bits);
            assembly ("memory-safe") {
                let ptr := add(ids, 32)
                let end := add(ptr, shl(5, i))
                mstore(end, id)
                for {} iszero(eq(mload(ptr), id)) { ptr := add(ptr, 32) } {}
                i := add(i, eq(ptr, end))
            }
        }
    }
}

/// One immutable deployment per trusted level and parameter set.
contract MergeTreeL2Verifier is MergeTreeL2VerifierCore {
    error InsufficientSecurityBits();

    constructor(address evaluator, bytes memory key) MergeTreeL2VerifierCore(evaluator, key) {
        // The supported profiles meeting the 128-bit parameter floor are
        // Compact (log2(domain) = 24) and Research (log2(domain) = 26).
        if (BITS != 24 && BITS != 26) revert InsufficientSecurityBits();
    }
}
