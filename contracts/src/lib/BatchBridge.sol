// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {KeccakMultiproof as Merkle} from "./KeccakMultiproof.sol";

library BatchBridge {
    bytes32 private constant OP_TAG = keccak256("glaux.stark.op.v1");
    bytes32 private constant SIG_TAG = keccak256("glaux.stark.sig.v1");

    struct Statement {
        uint256 end;
        uint256 slots;
        bytes32 digest;
        uint64[12][4] words;
    }

    function _word(bytes calldata data, uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") { v := calldataload(add(data.offset, at)) }
    }

    function parse(bytes calldata p, bytes32 program, bytes32 publicHash, uint8 scheme, Statement memory s)
        internal
        pure
        returns (bool)
    {
        if (
            p.length < 352 || _word(p, 0) != 1 || _word(p, 32) >> 64 != 0 || _word(p, 64) >> 160 != 0
                || _word(p, 96) >> 160 != 0
        ) {
            return false;
        }
        uint256 count = _word(p, 192);
        if (
            count == 0 || count > 4 || _word(p, 128) == 0 || _word(p, 128) >> 64 != 0 || _word(p, 224) == 0
                || _word(p, 256) == 0 || _word(p, 256) >> 48 != 0 || bytes32(_word(p, 288)) != program
        ) return false;
        if (keccak256(abi.encode(program, keccak256(p[:352]))) != publicHash) return false;
        bytes32[4] memory nodes;
        s.end = 352;
        for (uint256 i; i < count; ++i) {
            if (!_record(p, scheme, s, nodes, i)) return false;
        }
        for (uint256 width = count > 2 ? 4 : count; width > 1; width >>= 1) {
            for (uint256 i; i < width; i += 2) {
                nodes[i / 2] = keccak256(abi.encodePacked(bytes1(0x01), nodes[i], nodes[i + 1]));
            }
        }
        if (nodes[0] != bytes32(_word(p, 224))) return false;
        if (s.slots == 3) {
            s.words[3] = s.words[2];
            s.slots = 4;
        }
        s.digest = keccak256(p[:s.end]);
        return true;
    }

    function _record(bytes calldata p, uint8 scheme, Statement memory s, bytes32[4] memory nodes, uint256 index)
        private
        pure
        returns (bool)
    {
        uint256 at = s.end;
        if (at + 85 > p.length) return false;
        uint256 count = uint8(p[at + 84]);
        s.end = at + 85 + 33 * count;
        if (count == 0 || count > 2 || s.slots + count > 4 || s.end > p.length) return false;
        bytes32[] memory ids = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            uint256 pk = at + 85 + 33 * i;
            if (p[pk] != 0xa2 || !Merkle.canonical(p[pk + 1:pk + 33])) return false;
            ids[i] = keccak256(p[pk:pk + 33]);
            if (ids[i] == 0 || (i != 0 && ids[i] <= ids[i - 1])) return false;
            for (uint256 j; j < 4; ++j) {
                s.words[s.slots + i][j] = uint64(_word(p, pk + 1 + 8 * j) >> 192);
            }
        }
        bytes32 keySet = keccak256(abi.encode(ids));
        nodes[index] = _node(p, at, scheme, count, keySet);
        bytes32 op = bytes32(_word(p, at));
        uint256 digest = uint256(keccak256(abi.encode(SIG_TAG, op, keySet)));
        for (uint256 i; i < count; ++i) {
            for (uint256 j; j < 8; ++j) {
                // Extract one big-endian message word.
                // forge-lint: disable-next-line(unsafe-typecast)
                s.words[s.slots][4 + j] = uint32(digest >> (224 - 32 * j));
            }
            ++s.slots;
        }
        return true;
    }

    function _node(bytes calldata p, uint256 at, uint8 scheme, uint256 count, bytes32 keySet)
        private
        pure
        returns (bytes32)
    {
        bytes32 op = bytes32(_word(p, at));
        bytes32 leaf =
            keccak256(abi.encode(OP_TAG, op, _word(p, at + 32) >> 96, _word(p, at + 52), scheme, count, keySet));
        return keccak256(abi.encodePacked(bytes1(0), leaf));
    }
}
