// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title Direct Calendar-SHRINCS verifier
/// @notice Verifies raw Calendar-SHRINCS envelopes. EXPERIMENTAL / PROTOTYPE / NON-NIST.
/// @dev The caller must enforce fast-path epoch and one-time leaf state.
contract DirectCalendarShrincsVerifier {
    uint256 public constant PUBLIC_KEY_BYTES = 40;
    uint256 public constant FAST_ENVELOPE_BYTES = 2261;
    uint256 public constant FALLBACK_ENVELOPE_BYTES = 6834;
    uint256 private constant WOTS_BYTES = 804;
    uint64 private constant CALENDAR_TREE_FLAG = 1 << 63;
    bytes20 private constant DISABLED_CALENDAR_ROOT = hex"8412e06e519805584a16f22a9746cccfa27e5ff4";
    bytes20 private constant FALLBACK_FRAME = hex"00126c65616e535048494e43533a3136302d7631";

    /// @param publicKey The 20-byte calendar seed followed by the 20-byte master commitment.
    /// @param digest The exact 32-byte message digest supplied to the signer.
    /// @param envelope The mode byte followed by the corresponding inner signature.
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata envelope) external pure returns (bool) {
        if (publicKey.length != PUBLIC_KEY_BYTES || envelope.length == 0) return false;
        bytes20 p = bytes20(publicKey[:20]);
        bytes20 master = bytes20(publicKey[20:40]);
        if (p == 0 || master == 0) return false;
        if (envelope[0] == 0x01) return _verifyFast(p, master, digest, envelope);
        if (envelope[0] == 0x02) return _verifyFallback(master, digest, envelope);
        return false;
    }

    function _verifyFast(bytes20 p, bytes20 master, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (sig.length != FAST_ENVELOPE_BYTES || sig[1] != 0x00 || bytes6(sig[7:13]) != 0) return false;
        uint16 epoch = uint16(bytes2(sig[2:4]));
        uint8 replica = uint8(sig[4]);
        uint32 leaf = uint16(bytes2(sig[5:7]));
        if (epoch >= 8192 || replica >= 8 || leaf >= 32768) return false;

        uint32 slot = (uint32(epoch) << 3) | replica;
        (bool valid, bytes20 root) = _fastRoot(p, slot, leaf, digest, sig);
        return valid && root != 0 && root != DISABLED_CALENDAR_ROOT && _master(root, bytes20(sig[2241:])) == master;
    }

    function _fastRoot(bytes20 p, uint32 slot, uint32 leaf, bytes32 digest, bytes calldata sig)
        private
        pure
        returns (bool, bytes20)
    {
        uint32 top = leaf >> 10;
        uint64 treeIndex = CALENDAR_TREE_FLAG | (uint64(slot) << 32);
        (bool valid, bytes20 node) = _xmss(_tree(p, 0, treeIndex | top), leaf & 1023, digest, 32, sig[13:1017]);
        if (!valid) return (false, 0);
        (valid, node) = _xmss(_tree(p, 1, treeIndex), top, bytes32(node), 20, sig[1017:1921]);
        if (!valid) return (false, 0);
        return (true, _climb(_tree(p, 2, CALENDAR_TREE_FLAG), 2, 0, slot, node, sig[1921:2241]));
    }

    function _verifyFallback(bytes20 master, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (sig.length != FALLBACK_ENVELOPE_BYTES || sig[1] != 0x01) return false;
        bytes20 p = bytes20(sig[2:22]);
        bytes20 expectedRoot = bytes20(sig[22:42]);
        bytes20 calendarRoot = bytes20(sig[42:62]);
        if (p == 0 || expectedRoot == 0 || calendarRoot == 0) return false;
        if (_master(calendarRoot, bytes20(keccak256(sig[2:42]))) != master) return false;

        bytes32 hash = keccak256(abi.encodePacked(sig[62:82], sig[2:42], FALLBACK_FRAME, bytes8("CALSHR01"), digest));
        (bool valid, bytes20 root) = _fallbackRoot(p, hash, sig[82:]);
        return valid && root == expectedRoot;
    }

    function _fallbackRoot(bytes20 p, bytes32 hash, bytes calldata proof) private pure returns (bool, bytes20) {
        uint32 index = ((uint32(bytes4(hash << 176)) & 0x1ffffff) << 5) | (uint8(hash[26]) & 31);
        if (index >= 1 << 20) return (false, 0);

        bytes20 forsRoot = _fors(_tree(p, 0, index >> 5), index & 31, hash, proof[:3740]);
        return _hypertree(p, index, forsRoot, proof[3740:]);
    }

    function _hypertree(bytes20 p, uint32 index, bytes20 node, bytes calldata proof)
        private
        pure
        returns (bool, bytes20)
    {
        for (uint8 layer; layer < 3; ++layer) {
            uint256 height = layer == 2 ? 20 : 5;
            uint32 leaf = index & uint32((1 << height) - 1);
            index >>= height;
            uint256 layerBytes = WOTS_BYTES + 20 * height;
            bool valid;
            (valid, node) = _xmss(_tree(p, layer, index), leaf, bytes32(node), 20, proof[:layerBytes]);
            if (!valid) return (false, 0);
            proof = proof[layerBytes:];
        }
        return (true, node);
    }

    function _master(bytes20 calendarRoot, bytes20 fallbackKeyHash) private pure returns (bytes20) {
        return bytes20(keccak256(abi.encodePacked("CALSHRINCS:MASTER:v1", calendarRoot, fallbackKeyHash)));
    }

    /// @dev The first 29 bytes of every address are public seed, layer and big-endian tree index.
    function _tree(bytes20 p, uint8 layer, uint64 index) private pure returns (bytes32) {
        return bytes32(p) | bytes32((uint256(layer) << 88) | (uint256(index) << 24));
    }

    function _xmss(bytes32 tree, uint32 leaf, bytes32 message, uint256 messageLength, bytes calldata proof)
        private
        pure
        returns (bool, bytes20)
    {
        bytes32 digits = _wotsDigits(tree, leaf, message, messageLength, proof);
        uint256 sum;
        for (uint256 i; i < 20; ++i) {
            uint8 pair = uint8(digits[i]);
            sum += uint256(pair >> 4) + (pair & 15);
        }
        if (sum != 375) return (false, 0);
        bytes20 node = _wotsLeaf(tree, leaf, digits, proof);
        return (true, _climb(tree, 2, 0, leaf, node, proof[WOTS_BYTES:]));
    }

    function _wotsDigits(bytes32 tree, uint32 leaf, bytes32 message, uint256 messageLength, bytes calldata proof)
        private
        pure
        returns (bytes32 digits)
    {
        // Hash P || ADRSc(type 7, leaf, 0, 0) || message || counter.
        assembly ("memory-safe") {
            let buffer := mload(0x40)
            mstore(buffer, or(tree, 0x70000))
            mstore(add(buffer, 30), shl(224, leaf))
            mstore(add(buffer, 42), message)
            mstore(add(add(buffer, 42), messageLength), calldataload(proof.offset))
            digits := keccak256(buffer, add(46, messageLength))
        }
    }

    function _wotsLeaf(bytes32 tree, uint32 leaf, bytes32 digits, bytes calldata proof)
        private
        pure
        returns (bytes20 node)
    {
        // Reuse a 62-byte chain input for all 225 steps. Compress the 40 tips with address type 1.
        assembly ("memory-safe") {
            let tips := mload(0x40)
            let chain := add(tips, 864)
            mstore(tips, or(tree, 0x10000))
            mstore(add(tips, 30), shl(224, leaf))
            mstore(chain, tree)
            mstore(add(chain, 30), shl(224, leaf))
            let values := add(proof.offset, 4)
            for { let i := 0 } lt(i, 40) { i := add(i, 1) } {
                let position := mul(i, 20)
                let value := calldataload(add(values, position))
                let digit := and(shr(mul(4, iszero(and(i, 1))), byte(shr(1, i), digits)), 15)
                mstore(add(chain, 34), shl(224, i))
                for { let step := digit } lt(step, 15) { step := add(step, 1) } {
                    mstore8(add(chain, 41), step)
                    mstore(add(chain, 42), value)
                    value := keccak256(chain, 62)
                }
                mstore(add(add(tips, 42), position), value)
            }
            node := shl(96, shr(96, keccak256(tips, 842)))
        }
    }

    /// @dev FORS passes the absolute node index (including the FORS tree number).
    function _climb(bytes32 tree, uint256 kind, uint32 leaf, uint256 index, bytes20 node, bytes calldata path)
        private
        pure
        returns (bytes20)
    {
        assembly ("memory-safe") {
            let buffer := mload(0x40)
            mstore(buffer, or(tree, shl(16, kind)))
            mstore(add(buffer, 30), shl(224, leaf))
            for { let offset := 0 } lt(offset, path.length) { offset := add(offset, 20) } {
                let direction := and(index, 1)
                index := shr(1, index)
                mstore(add(buffer, 34), or(shl(224, add(1, div(offset, 20))), shl(192, index)))
                let sibling := calldataload(add(path.offset, offset))
                switch direction
                case 0 {
                    mstore(add(buffer, 42), node)
                    mstore(add(buffer, 62), sibling)
                }
                default {
                    mstore(add(buffer, 42), sibling)
                    mstore(add(buffer, 62), node)
                }
                node := keccak256(buffer, 82)
            }
            node := shl(96, shr(96, node))
        }
        return node;
    }

    function _fors(bytes32 tree, uint32 leaf, bytes32 hash, bytes calldata openings)
        private
        pure
        returns (bytes20 root)
    {
        // The extra 12 bytes accommodate a full word store at the last 20-byte root.
        bytes memory roots = new bytes(394);
        assembly ("memory-safe") {
            mstore(add(roots, 32), or(tree, 0x40000))
            mstore(add(roots, 62), shl(224, leaf))
        }
        for (uint256 i; i < 17; ++i) {
            uint32 selected = uint32(uint256(hash) >> (246 - 10 * i)) & 1023;
            bytes20 node = _forsOpening(tree, leaf, uint32(i << 10) | selected, openings[i * 220:(i + 1) * 220]);
            assembly ("memory-safe") {
                mstore(add(add(roots, 74), mul(i, 20)), node)
            }
        }
        assembly ("memory-safe") {
            root := shl(96, shr(96, keccak256(add(roots, 32), 382)))
        }
    }

    function _forsOpening(bytes32 tree, uint32 leaf, uint32 index, bytes calldata opening)
        private
        pure
        returns (bytes20 node)
    {
        assembly ("memory-safe") {
            let buffer := mload(0x40)
            mstore(buffer, or(tree, 0x30000))
            mstore(add(buffer, 30), shl(224, leaf))
            mstore(add(buffer, 34), shl(192, and(index, 0xffffffff)))
            mstore(add(buffer, 42), calldataload(opening.offset))
            node := shl(96, shr(96, keccak256(buffer, 62)))
        }
        return _climb(tree, 3, leaf, index, node, opening[20:]);
    }
}
