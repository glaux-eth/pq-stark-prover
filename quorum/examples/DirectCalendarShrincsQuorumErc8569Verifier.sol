// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {DirectCalendarShrincsVerifier} from "./DirectCalendarShrincsVerifier.sol";
import {IERC165, IQuorumVerifier} from "./IQuorumVerifier.sol";

/// @notice ERC-8569 count-mode quorum verification. EXPERIMENTAL / PROTOTYPE / NON-NIST.
/// @dev A proof is domainHash || actionHash || exactly threshold records in increasing roster-index order.
///      Each record is uint8 index || 40-byte public key || bytes32[7] siblings || Calendar-SHRINCS envelope.
///      The host must derive the expected action digest itself, enforce action replay protection, and atomically
///      maintain monotonic fast-path epoch and one-time leaf state per signer and replica outside this verifier.
///      The fallback path requires no leaf state. Signers must durably reserve fast leaves before signing.
contract DirectCalendarShrincsQuorumErc8569Verifier is IQuorumVerifier {
    error InvalidVerifier();

    bytes32 public constant ACTION_TAG = keccak256("Calendar-SHRINCS:QUORUM:ACTION:v1");
    bytes32 public constant MEMBER_TAG = keccak256("Calendar-SHRINCS:QUORUM:MEMBER:v1");
    uint256 public constant MAX_THRESHOLD = 4;
    uint256 public constant ROSTER_SIZE = 128;
    uint256 private constant HEADER_BYTES = 64;
    uint256 private constant SIGNATURE_OFFSET = 1 + 40 + 7 * 32;
    uint256 private constant FAST_ENVELOPE_BYTES = 2261;
    uint256 private constant FALLBACK_ENVELOPE_BYTES = 6834;

    address public immutable SELF;
    DirectCalendarShrincsVerifier public immutable CALENDAR_VERIFIER;
    bytes32 public immutable EXPECTED_VERIFIER_CODEHASH;

    constructor(DirectCalendarShrincsVerifier verifier) {
        address target = address(verifier);
        if (target.code.length == 0) revert InvalidVerifier();
        bytes2 prefix;
        assembly ("memory-safe") {
            mstore(0, 0)
            extcodecopy(target, 0, 0, 2)
            prefix := shl(240, shr(240, mload(0)))
        }
        // Reject EIP-7702 delegation indicators before pinning the runtime.
        if (prefix == hex"ef01") revert InvalidVerifier();
        SELF = address(this);
        CALENDAR_VERIFIER = verifier;
        EXPECTED_VERIFIER_CODEHASH = target.codehash;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    function actionDigestFor(bytes32 domainHash, bytes32 rosterRoot, uint256 policy, bytes32 actionHash)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(ACTION_TAG, domainHash, rosterRoot, policy, actionHash));
    }

    /// @notice Binds the member's signature to its indexed roster entry.
    function memberDigestFor(bytes32 actionDigest, uint8 index, bytes calldata publicKey)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(MEMBER_TAG, actionDigest, index, keccak256(publicKey)));
    }

    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (address(this) != SELF || rosterRoot == 0) return false;
        if (address(CALENDAR_VERIFIER).codehash != EXPECTED_VERIFIER_CODEHASH) return false;
        uint256 threshold = _threshold(policy);
        if (threshold == 0 || proof.length < HEADER_BYTES) return false;
        bytes32 digest = actionDigestFor(bytes32(proof[:32]), rosterRoot, policy, bytes32(proof[32:64]));
        if (digest != actionDigest) return false;

        bytes calldata records = proof[HEADER_BYTES:];
        (bool valid, uint256[MAX_THRESHOLD + 1] memory offsets) = _checkRoster(rosterRoot, threshold, records);
        if (!valid) return false;
        for (uint256 i; i < threshold; ++i) {
            if (!_checkSignature(actionDigest, records[offsets[i]:offsets[i + 1]])) return false;
        }
        return true;
    }

    /// @dev The version-one count-mode policy from PROFILE.md, with this example's threshold cap.
    function _threshold(uint256 policy) private pure returns (uint256 threshold) {
        if (policy >> 232 != 0x010007 || uint32(policy >> 192) != 0 || uint96(policy) != 0) return 0;
        uint8 capacity = uint8(policy >> 224);
        if ((capacity != 16 && capacity != 64 && capacity != 128) || uint64(policy >> 96) == 0) return 0;
        threshold = uint32(policy >> 160);
        if (threshold > MAX_THRESHOLD) return 0;
    }

    function _checkRoster(bytes32 root, uint256 threshold, bytes calldata records)
        private
        pure
        returns (bool, uint256[MAX_THRESHOLD + 1] memory offsets)
    {
        bytes20[MAX_THRESHOLD] memory masters;
        uint256 nextIndex;
        for (uint256 i; i < threshold; ++i) {
            uint256 offset = offsets[i];
            offsets[i + 1] = _recordEnd(records, offset);
            if (offsets[i + 1] == 0) return (false, offsets);

            uint256 index = uint8(records[offset]);
            if (index < nextIndex || index >= ROSTER_SIZE) return (false, offsets);
            nextIndex = index + 1;
            bytes calldata member = records[offset + 1:offset + SIGNATURE_OFFSET];
            if (_rosterRoot(index, member) != root) return (false, offsets);
            bytes20 master = bytes20(member[20:40]);
            if (bytes20(member[:20]) == 0 || master == 0) return (false, offsets);
            for (uint256 previous; previous < i; ++previous) {
                if (masters[previous] == master) return (false, offsets);
            }
            masters[i] = master;
        }
        return (offsets[threshold] == records.length, offsets);
    }

    function _recordEnd(bytes calldata records, uint256 offset) private pure returns (uint256) {
        uint256 signatureOffset = offset + SIGNATURE_OFFSET;
        if (signatureOffset >= records.length) return 0;
        uint256 end;
        bytes1 mode = records[signatureOffset];
        if (mode == 0x01) end = signatureOffset + FAST_ENVELOPE_BYTES;
        else if (mode == 0x02) end = signatureOffset + FALLBACK_ENVELOPE_BYTES;
        if (end > records.length) return 0;
        return end;
    }

    function _checkSignature(bytes32 actionDigest, bytes calldata record) private view returns (bool valid) {
        bytes calldata key = record[1:41];
        bytes32 digest = memberDigestFor(actionDigest, uint8(record[0]), key);
        bytes memory input =
            abi.encodeCall(DirectCalendarShrincsVerifier.verify, (key, digest, record[SIGNATURE_OFFSET:]));
        address target = address(CALENDAR_VERIFIER);
        assembly ("memory-safe") {
            let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
            valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
        }
    }

    /// @dev The member slice is the 40-byte key followed by exactly seven leaf-to-root siblings.
    function _rosterRoot(uint256 index, bytes calldata member) private pure returns (bytes32 node) {
        node = keccak256(abi.encodePacked(bytes1(0), member[:40]));
        for (uint256 at = 40; at < member.length; at += 32) {
            assembly ("memory-safe") {
                let sibling := calldataload(add(member.offset, at))
                switch and(index, 1)
                case 0 {
                    mstore(0, node)
                    mstore(32, sibling)
                }
                default {
                    mstore(0, sibling)
                    mstore(32, node)
                }
                node := keccak256(0, 64)
            }
            index >>= 1;
        }
    }
}
