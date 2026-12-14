// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GoldilocksExt2 as F} from "./GoldilocksExt2.sol";

library KeccakMultiproof {
    struct Active {
        uint256[] indices;
        bytes32[] nodes;
        uint256 count;
        uint256 cursor;
        uint256 end;
        uint256 layer;
    }

    /// Check every big-endian limb in an already bounded slice of whole words.
    function canonical(bytes calldata data) internal pure returns (bool ok) {
        uint256 prime = F.P;
        assembly ("memory-safe") {
            ok := 1
            for { let i := data.offset } lt(i, add(data.offset, data.length)) { i := add(i, 8) } {
                if iszero(lt(shr(192, calldataload(i)), prime)) {
                    ok := 0
                    break
                }
            }
        }
    }

    /// Return the next offset, or zero. Caller retains the original sorted indices.
    function read(
        bytes calldata proof,
        uint256 at,
        bytes32 root,
        uint256 layer,
        uint256 size,
        uint256 width,
        uint256[] memory ids
    ) internal pure returns (uint256) {
        if (at + 4 > proof.length || ids.length == 0) return 0;
        uint256 len = uint32(bytes4(proof[at:at + 4]));
        at += 4;
        uint256 payload = width * ids.length;
        if (len < payload || at + len > proof.length || !canonical(proof[at:at + payload])) return 0;
        Active memory a =
            Active(new uint256[](ids.length), new bytes32[](ids.length), ids.length, at + payload, at + len, layer);
        for (uint256 i; i < ids.length; ++i) {
            if (ids[i] >= size || (i != 0 && ids[i] <= ids[i - 1])) return 0;
            a.indices[i] = ids[i];
            a.nodes[i] = _leaf(proof, at, width, layer);
            at += width;
        }
        while (size > 1) {
            if (!_parents(proof, a)) return 0;
            size >>= 1;
        }
        if (a.cursor != a.end || a.nodes[0] != root) return 0;
        return a.end;
    }

    function _leaf(bytes calldata proof, uint256 at, uint256 width, uint256 layer) private pure returns (bytes32 hash) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, shl(240, layer))
            calldatacopy(add(p, 2), add(proof.offset, at), width)
            hash := keccak256(p, add(2, width))
        }
    }

    function _parent(uint256 layer, bytes32 l, bytes32 r) private pure returns (bytes32 hash) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, shl(240, or(256, layer)))
            mstore(add(p, 2), l)
            mstore(add(p, 34), r)
            hash := keccak256(p, 66)
        }
    }

    // Write only over children already consumed.
    function _parents(bytes calldata proof, Active memory a) private pure returns (bool) {
        uint256 j;
        unchecked {
            for (uint256 i; i < a.count;) {
                uint256 id = a.indices[i];
                bytes32 x = a.nodes[i++];
                bytes32 y;
                if (i < a.count && a.indices[i] == (id ^ 1)) {
                    y = a.nodes[i++];
                } else {
                    if (a.cursor + 32 > a.end) return false;
                    y = bytes32(proof[a.cursor:a.cursor + 32]);
                    a.cursor += 32;
                }
                a.indices[j] = id >> 1;
                a.nodes[j++] = id & 1 == 0 ? _parent(a.layer, x, y) : _parent(a.layer, y, x);
            }
        }
        a.count = j;
        return true;
    }
}
