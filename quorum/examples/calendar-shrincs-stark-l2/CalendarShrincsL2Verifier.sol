// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {CalendarShrincsL2AirEval} from "./CalendarShrincsL2AirEval.sol";
import {CalendarShrincsL2Fri as Fri} from "./CalendarShrincsL2Fri.sol";

/// @notice EXPERIMENTAL / PROTOTYPE / NON-NIST transparent Calendar-SHRINCS C16 quorum.
/// @dev Deploy with the independently derived 192-byte key. Each roster member signs once.
///      The account must enforce fast-path replay protection and epoch tracking.
contract CalendarShrincsL2Verifier {
    error InvalidHelper();
    error InvalidKey();

    uint8 public constant SCHEME_ID = 0x05;
    bytes32 public constant PROGRAM_ID = keccak256("glaux.quorum.calendar-shrincs.l2.v1");
    uint256 private constant KEYS = 161;
    address private immutable SELF = address(this);
    CalendarShrincsL2AirEval public immutable AIR;
    bytes32 public immutable AIR_CODE_HASH;
    bytes32 public immutable domainHash;
    bytes32 public immutable keyHash;
    bytes32 private immutable PREFIX_HI;
    bytes16 private immutable PREFIX_LO;
    bytes32 private immutable FIXED_HASH;
    bytes32 private immutable CHILD_A;
    bytes32 private immutable CHILD_B;
    bytes32 private immutable CHILD_C;

    constructor(address evaluator, bytes32 domain, bytes memory trustedKey) {
        bytes32 runtimeHash = keccak256(type(CalendarShrincsL2AirEval).runtimeCode);
        if (evaluator.codehash != runtimeHash) revert InvalidHelper();
        if (trustedKey.length != 192) revert InvalidKey();
        bytes32[6] memory k = abi.decode(trustedKey, (bytes32[6]));
        for (uint256 i = 3; i < 6; ++i) {
            uint256 word = uint256(k[i]);
            for (uint256 j; j < 4; ++j) {
                if ((word & 0xffffffffffffffff) >= 0xffffffff00000001) revert InvalidKey();
                word >>= 64;
            }
        }
        AIR = CalendarShrincsL2AirEval(evaluator);
        AIR_CODE_HASH = runtimeHash;
        domainHash = domain;
        keyHash = keccak256(trustedKey);
        PREFIX_HI = k[0];
        PREFIX_LO = bytes16(k[1]);
        FIXED_HASH = keccak256(abi.encodePacked(bytes16(uint128(uint256(k[1]))), k[2]));
        CHILD_A = k[3];
        CHILD_B = k[4];
        CHILD_C = k[5];
    }

    function verifyProof(bytes32 rosterRoot, bytes32 actionDigest, uint256 policyWord, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (address(this) != SELF || address(AIR).codehash != AIR_CODE_HASH) return false;
        if (policyWord == 0 || policyWord > 16) return false;
        uint256 end = KEYS + policyWord * 41;
        if (
            proof.length < end + 32 + Fri.HEADER || uint8(proof[0]) != SCHEME_ID || bytes32(proof[1:33]) != PROGRAM_ID
                || bytes32(proof[33:65]) != domainHash || bytes32(proof[65:97]) != rosterRoot
                || bytes32(proof[97:129]) != actionDigest || uint256(bytes32(proof[129:161])) != policyWord
        ) return false;
        bytes32 publicInputsHash = keccak256(proof[:end]);
        if (bytes32(proof[end:end + 32]) != publicInputsHash) return false;
        bytes memory words = _statement(proof, policyWord, rosterRoot);
        if (words.length == 0) return false;
        return _verify(proof[end + 32:], publicInputsHash, words);
    }

    function _verify(bytes calldata p, bytes32 publicInputsHash, bytes memory words) private view returns (bool) {
        if (keccak256(p[:48]) != FIXED_HASH) return false;
        Fri.Replay memory r;
        if (!Fri.verify(p, abi.encodePacked(PREFIX_HI, PREFIX_LO), publicInputsHash, words, r)) return false;
        bytes memory childKey = abi.encodePacked(CHILD_A, CHILD_B, CHILD_C);
        return AIR.evaluate(p[Fri.OOD:Fri.FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha, childKey);
    }

    function _statement(bytes calldata proof, uint256 count, bytes32 rosterRoot)
        private
        pure
        returns (bytes memory words)
    {
        bytes32 message = keccak256(abi.encodePacked("glaux.calendar-shrincs.approval.v1", proof[:KEYS]));
        if (!_roster(proof, count, rosterRoot) || !_distinctMasters(proof, count)) return new bytes(0);
        words = new bytes(16 * 160);
        for (uint256 i; i < count; ++i) {
            uint256 at = KEYS + 40 * i;
            uint8 mode = uint8(proof[KEYS + count * 40 + i]);
            if (mode != 1 && mode != 2) return new bytes(0);
            _pack(words, i * 160, abi.encodePacked(proof[at:at + 40], message), mode);
        }
        assembly ("memory-safe") {
            let dst := add(add(words, 32), mul(count, 160))
            let src := sub(dst, 160)
            for {} lt(dst, add(words, 2592)) { dst := add(dst, 160) } { mcopy(dst, src, 160) }
        }
    }

    function _roster(bytes calldata proof, uint256 count, bytes32 expected) private pure returns (bool) {
        bytes memory roster = abi.encodePacked("glaux.calendar-shrincs.roster.v1", SCHEME_ID, uint8(count));
        bytes32 prev;
        uint64 tail;
        for (uint256 i; i < count; ++i) {
            uint256 at = KEYS + 40 * i;
            bytes calldata key = proof[at:at + 40];
            if (bytes20(key[:20]) == 0 || bytes20(key[20:]) == 0) return false;
            bytes32 hi = bytes32(key[:32]);
            uint64 lo = uint64(bytes8(key[32:]));
            if (i != 0 && (prev > hi || (prev == hi && tail >= lo))) return false;
            prev = hi;
            tail = lo;
            bytes32 commitment = keccak256(abi.encodePacked("glaux.calendar-shrincs.key.v1", key));
            roster = abi.encodePacked(roster, commitment);
        }
        return keccak256(roster) == expected;
    }

    /// @dev A fallback envelope verifies against the master root alone, so a root shared by
    ///      two roster keys would let one fallback signature fill both slots.
    function _distinctMasters(bytes calldata proof, uint256 count) internal pure returns (bool) {
        for (uint256 i = 1; i < count; ++i) {
            uint256 at = KEYS + 20 + 40 * i;
            bytes20 master = bytes20(proof[at:at + 20]);
            for (uint256 j; j < i; ++j) {
                uint256 other = KEYS + 20 + 40 * j;
                if (bytes20(proof[other:other + 20]) == master) return false;
            }
        }
        return true;
    }

    // Eighteen little-endian uint32 words, mode and scheme, each encoded as a big-endian uint64.
    function _pack(bytes memory words, uint256 offset, bytes memory data, uint8 mode) private pure {
        assembly ("memory-safe") {
            let dst := add(add(words, 8), offset)
            for { let i := 0 } lt(i, 72) { i := add(i, 4) } {
                let x := shl(224, mload(add(add(data, 4), i)))
                let lo := or(byte(0, x), shl(8, byte(1, x)))
                let hi := or(shl(16, byte(2, x)), shl(24, byte(3, x)))
                mstore(dst, or(mload(dst), or(lo, hi)))
                dst := add(dst, 8)
            }
            mstore(dst, or(mload(dst), and(mode, 255)))
            dst := add(dst, 8)
            mstore(dst, or(mload(dst), SCHEME_ID))
        }
    }
}
