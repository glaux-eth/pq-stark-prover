// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumRuntime as Runtime} from "./generated/QuorumRuntime.sol";

library QuorumWire {
    bytes32 internal constant ACTION_TAG = keccak256("glaux.quorum.action.v1");
    bytes32 internal constant CANCEL_TAG = keccak256("glaux.quorum.cancel.v1");
    bytes32 internal constant ROTATE_TAG = keccak256("glaux.quorum.rotate.v1");

    uint256 internal constant STATEMENT_BYTES = 96;
    uint256 internal constant PREFIX_BYTES = 97;
    uint256 internal constant EXECUTE_BYTES = 416;
    uint256 internal constant CANCEL_BYTES = 256;
    uint256 internal constant ROTATE_BYTES = 352;
    uint8 internal constant TAG_EXECUTE = 0;
    uint8 internal constant TAG_CANCEL = 1;
    uint8 internal constant TAG_ROTATE = 2;
    uint256 internal constant CONTEXT = 1110;
    uint256 internal constant CONTEXT_BYTES = (CONTEXT + 1) * 8;
    uint256 internal constant L1_OOD_START = 336;
    uint256 internal constant L1_FINAL_START = 7344;
    uint256 internal constant L2_HEADER_BYTES = 4664;
    uint256 internal constant L2_OOD_START = 96;
    uint256 internal constant L2_OOD_END = 2976;

    function parse(bytes32 statementHash, uint256 policy, bytes calldata proof)
        internal
        pure
        returns (uint256 m, uint256 preimageEnd)
    {
        if (proof.length < PREFIX_BYTES) return (0, 0);
        uint8 tag = uint8(proof[STATEMENT_BYTES]);
        if (tag > TAG_ROTATE) return (0, 0);
        preimageEnd =
            PREFIX_BYTES + (tag == TAG_EXECUTE ? EXECUTE_BYTES : tag == TAG_CANCEL ? CANCEL_BYTES : ROTATE_BYTES);
        if (proof.length < preimageEnd + CONTEXT_BYTES + L2_HEADER_BYTES) return (0, 0);
        if (keccak256(abi.encodePacked(Runtime.PROGRAM_ID, proof[:STATEMENT_BYTES])) != statementHash) return (0, 0);
        if (uint256(bytes32(proof[64:96])) != policy) return (0, 0);
        uint256 c = capacity(policy);
        if (c == 0) return (0, 0);
        if (!_checkPreimage(tag, proof[:STATEMENT_BYTES], proof[PREFIX_BYTES:preimageEnd])) return (0, 0);
        return (c / 4, preimageEnd);
    }

    function _checkPreimage(uint8 tag, bytes calldata statement, bytes calldata preimage) private pure returns (bool) {
        bytes32 typeTag = bytes32(preimage[:32]);
        bytes32 expected = tag == TAG_EXECUTE ? ACTION_TAG : tag == TAG_CANCEL ? CANCEL_TAG : ROTATE_TAG;
        if (
            typeTag != expected || _word(preimage, 2) >> 160 != 0 || _word(preimage, 6) >> 64 != 0
                || _word(preimage, preimage.length / 32 - 1) >> 64 != 0
                || bytes32(_word(preimage, 3)) != Runtime.PROGRAM_ID
                || bytes32(_word(preimage, 4)) != bytes32(statement[:32])
                || bytes32(_word(preimage, 5)) != bytes32(statement[64:96])
        ) return false;
        if (tag == TAG_EXECUTE) {
            uint256 target = _word(preimage, 7);
            if (target >> 160 != 0 || _word(preimage, 9) >> 64 != 0 || _word(preimage, 11) >> 64 != 0) return false;
            if (target == 5) return false;
        } else if (tag == TAG_ROTATE) {
            if (!isCanonicalDigest32(bytes32(_word(preimage, 7)))) return false;
            uint256 newPolicy = _word(preimage, 8);
            if (capacity(newPolicy) == 0 || epoch(newPolicy) <= epoch(_word(statement, 2))) return false;
            uint256 validAfter = _word(preimage, 9);
            if (validAfter >> 64 != 0 || validAfter > _word(preimage, 10)) return false;
        }
        return keccak256(preimage) == bytes32(statement[32:64]);
    }

    function isCanonicalDigest32(bytes32 root) internal pure returns (bool) {
        if (root == bytes32(0)) return false;
        for (uint256 i; i < 4; ++i) {
            if (uint64(bytes8(root)) >= 0xffffffff00000001) return false;
            root <<= 64;
        }
        return true;
    }

    function _word(bytes calldata data, uint256 index) private pure returns (uint256 word) {
        assembly ("memory-safe") {
            word := calldataload(add(data.offset, shl(5, index)))
        }
    }

    function capacity(uint256 policy) internal pure returns (uint256) {
        uint256 mode = (policy >> 240) & type(uint8).max;
        if (policy >> 248 != 1 || mode > 1 || ((policy >> 232) & type(uint8).max) != 7) return 0;
        uint256 c = (policy >> 224) & type(uint8).max;
        if (c != 16 && c != 64 && c != 128) return 0;
        if (((policy >> 192) & type(uint32).max) != 0) return 0;
        uint256 threshold = (policy >> 160) & type(uint32).max;
        if (threshold == 0 || (mode == 0 && threshold > c)) return 0;
        if (epoch(policy) == 0 || (policy & type(uint96).max) != 0) return 0;
        return c;
    }

    function epoch(uint256 policy) internal pure returns (uint256) {
        return (policy >> 96) & type(uint64).max;
    }
}
