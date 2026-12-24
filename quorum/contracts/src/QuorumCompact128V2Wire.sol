// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Wire as Base} from "./QuorumFp4Wire.sol";
import {QuorumCompact128V2Precomputed as V} from "./generated/QuorumCompact128V2Precomputed.sol";

library QuorumCompact128V2Wire {
    bytes32 internal constant PROGRAM_ID = V.PROGRAM_ID;
    bytes32 internal constant ACTION_TAG = Base.ACTION_TAG;
    bytes32 internal constant CANCEL_TAG = Base.CANCEL_TAG;
    bytes32 internal constant ROTATE_TAG = Base.ROTATE_TAG;

    uint256 internal constant STATEMENT_BYTES = Base.STATEMENT_BYTES;
    uint256 internal constant PREFIX_BYTES = Base.PREFIX_BYTES;
    uint256 internal constant EXECUTE_BYTES = Base.EXECUTE_BYTES;
    uint256 internal constant CANCEL_BYTES = Base.CANCEL_BYTES;
    uint256 internal constant ROTATE_BYTES = Base.ROTATE_BYTES;
    uint8 internal constant TAG_EXECUTE = V.PROFILE;
    uint8 internal constant TAG_CANCEL = V.PROFILE | 1;
    uint8 internal constant TAG_ROTATE = V.PROFILE | 2;
    uint256 internal constant CONTEXT = Base.CONTEXT;
    uint256 internal constant CONTEXT_BYTES = Base.CONTEXT_BYTES;
    uint256 internal constant L2_HEADER_BYTES = V.HEADER_BYTES;
    uint256 internal constant L2_OOD_START = V.OOD_START;
    uint256 internal constant L2_OOD_END = V.FRI_START;

    function parse(bytes32 statementHash, uint256 policy, bytes calldata proof)
        internal
        pure
        returns (uint256 m, uint256 preimageEnd)
    {
        if (proof.length < PREFIX_BYTES) return (0, 0);
        uint8 tag = uint8(proof[STATEMENT_BYTES]);
        if (tag < TAG_EXECUTE || tag > TAG_ROTATE) return (0, 0);
        preimageEnd =
            PREFIX_BYTES + (tag == TAG_EXECUTE ? EXECUTE_BYTES : tag == TAG_CANCEL ? CANCEL_BYTES : ROTATE_BYTES);
        if (proof.length < preimageEnd + CONTEXT_BYTES + L2_HEADER_BYTES) return (0, 0);
        if (keccak256(abi.encodePacked(PROGRAM_ID, proof[:STATEMENT_BYTES])) != statementHash) return (0, 0);
        if (uint256(bytes32(proof[80:112])) != policy) return (0, 0);
        uint256 c = _capacity(policy);
        if (c == 0) return (0, 0);
        if (!_checkPreimage(tag, proof[:STATEMENT_BYTES], proof[PREFIX_BYTES:preimageEnd])) return (0, 0);
        return (c / 4, preimageEnd);
    }

    function _checkPreimage(uint8 tag, bytes calldata statement, bytes calldata preimage) private pure returns (bool) {
        bytes32 typeTag = bytes32(preimage[:32]);
        bytes32 expected = tag == TAG_EXECUTE ? ACTION_TAG : tag == TAG_CANCEL ? CANCEL_TAG : ROTATE_TAG;
        if (
            typeTag != expected || _word(preimage, 2) >> 160 != 0 || _word(preimage, 7) >> 64 != 0
                || _word(preimage, preimage.length / 32 - 1) >> 64 != 0 || bytes32(_word(preimage, 3)) != PROGRAM_ID
                || bytes32(_word(preimage, 4)) != bytes32(statement[:32])
                || bytes32(_word(preimage, 5)) != bytes32(bytes16(statement[32:48]))
                || bytes32(_word(preimage, 6)) != bytes32(statement[80:112])
                || !Base.isCanonicalDigest48(bytes32(statement[:32]), bytes16(statement[32:48]))
        ) return false;
        if (tag == TAG_EXECUTE) {
            uint256 target = _word(preimage, 8);
            if (target >> 160 != 0 || _word(preimage, 10) >> 64 != 0 || _word(preimage, 12) >> 64 != 0) return false;
            if (target == 5) return false;
        } else if (tag == TAG_ROTATE) {
            bytes32 lo = bytes32(_word(preimage, 9));
            if (uint128(uint256(lo)) != 0 || !Base.isCanonicalDigest48(bytes32(_word(preimage, 8)), bytes16(lo))) {
                return false;
            }
            uint256 newPolicy = _word(preimage, 10);
            if (_capacity(newPolicy) == 0 || Base.epoch(newPolicy) <= Base.epoch(_word(preimage, 6))) return false;
            uint256 validAfter = _word(preimage, 11);
            if (validAfter >> 64 != 0 || validAfter > _word(preimage, 12)) return false;
        }
        return keccak256(preimage) == bytes32(statement[48:80]);
    }

    function _capacity(uint256 policy) private pure returns (uint256) {
        uint256 c = Base.capacity(policy);
        return c == 64 || c == 128 ? c : 0;
    }

    function _word(bytes calldata data, uint256 index) private pure returns (uint256 word) {
        assembly ("memory-safe") {
            word := calldataload(add(data.offset, shl(5, index)))
        }
    }
}
