// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumSaltedFri as Fri} from "../src/QuorumSaltedFri.sol";
import {QuorumMerkleV050 as V050} from "./QuorumMerkleV050.sol";

contract QuorumSaltedMerkleTest {
    uint64 constant P = 0xffffffff00000001;

    // Separate calls give each reader the same calldata layout and independent memory.
    function parse(bytes calldata proof, Merkle.Level memory level, uint256 tree, bool frozen)
        external
        pure
        returns (uint256 result)
    {
        if (frozen) return V050.read(proof, level, tree, 0);
        uint256 beforeRead;
        assembly ("memory-safe") {
            beforeRead := mload(64)
        }
        result = Fri.read(proof, level, tree, 0);
        uint256 afterRead;
        uint256 zero;
        assembly ("memory-safe") {
            afterRead := mload(64)
            zero := mload(96)
        }
        require(beforeRead == afterRead && zero == 0, "scratch not restored");
    }

    function _check(bytes memory proof, Merkle.Level memory level, uint256 tree, uint256 expected) private view {
        require(this.parse(proof, level, tree, true) == expected, "v0.5.0 cursor");
        require(this.parse(proof, level, tree, false) == expected, "optimized cursor");
    }

    function testFuzzSortedOpenings(uint24[17] calldata draws, uint8 treeSeed, uint8 depth, bytes32 seed) public view {
        uint256 tree = treeSeed % 5;
        uint256 width = tree == 0 ? 592 : tree == 1 ? 248 : 224;
        uint256[] memory positions = new uint256[](17);
        for (uint256 i; i < 17; ++i) {
            positions[i] = draws[i];
        }
        Merkle.Level memory level = Merkle.positions(positions, uint256(1) << (depth % 25), width, 48);
        bytes memory proof = _opening(level, tree, seed, P - 1);
        _check(proof, level, tree, proof.length);
        // Corrupt a root, salt, payload or sibling while retaining the original length.
        proof[uint256(seed) % proof.length] ^= 0x01;
        _check(proof, level, tree, 0);
    }

    function testFuzzSingleLeaf(uint24 id, uint8 depthSeed, bytes32 seed) public view {
        uint256 size = uint256(1) << (depthSeed % 25);
        Merkle.Level memory level = Merkle.Level(new uint256[](1), 1, 48, size, 248);
        level.ids[0] = id % size;
        bytes memory proof = _opening(level, 1, seed, P - 1);
        _check(proof, level, 1, proof.length);
        _check(bytes.concat(proof, hex"abcd"), level, 1, proof.length);
        assembly ("memory-safe") {
            mstore(proof, sub(mload(proof), 1))
        }
        _check(proof, level, 1, 0);
    }

    function testAdjacentAndShortSpans() public view {
        // With salt-only leaves and 17 positions, stride is 816. For the first
        // chains upper can be smaller than 3 * stride, exercising subtraction wrap.
        Merkle.Level memory level = Merkle.Level(new uint256[](17), 17, 48, 1024, 32);
        for (uint256 bits; bits <= 5; ++bits) {
            for (uint256 i; i < level.count; ++i) {
                level.ids[i] = (i << bits) | ((1 << bits) - 1);
            }
            bytes memory proof = _opening(level, 2, bytes32(bits), 0);
            _check(proof, level, 2, proof.length);
        }
    }

    function testFuzzShortSaltReverts(uint8 widthSeed) public view {
        Merkle.Level memory level = Merkle.Level(new uint256[](1), 1, 48, 2, widthSeed % 32);
        bytes memory proof = new bytes(128);
        try this.parse(proof, level, 0, true) {
            revert("v0.5.0 accepted short salt");
        } catch {}
        try this.parse(proof, level, 0, false) {
            revert("optimized reader returned for short salt");
        } catch {}
    }

    function testFuzzNonCanonicalLastLimb(bytes32 seed, uint32 excess) public view {
        Merkle.Level memory level = Merkle.Level(new uint256[](3), 3, 48, 256, 248);
        level.ids[1] = 1;
        level.ids[2] = 253;
        // Recompute the root with the invalid limb so only canonicality can reject it.
        uint64 invalid = P + uint64(excess % type(uint32).max);
        _check(_opening(level, 1, seed, invalid), level, 1, 0);
    }

    function testInvalidLengths() public view {
        Merkle.Level memory level = Merkle.Level(new uint256[](1), 1, 48, 2, 33);
        _check(new bytes(129), level, 0, 0);
        level.width = 40;
        _check(new bytes(87), level, 0, 0);
        level.count = 0;
        _check(new bytes(128), level, 0, 0);
    }

    // Build the proof independently, one full level at a time. Never use chain
    // or the reference reader to choose sibling order or compute the expected root.
    function _opening(Merkle.Level memory level, uint256 tree, bytes32 seed, uint64 last)
        private
        pure
        returns (bytes memory proof)
    {
        uint256 n = level.count;
        proof = new bytes(level.start + n * (level.width + 24 * 48));
        uint256[] memory ids = new uint256[](n);
        bytes[] memory hashes = new bytes[](n);
        uint256 cursor = level.start;
        for (uint256 i; i < n; ++i) {
            ids[i] = level.ids[i];
            bytes memory leaf = new bytes(level.width);
            _write(leaf, 0, abi.encodePacked(keccak256(abi.encode(seed, i))));
            if (level.width > 32) {
                _write(leaf, 32, abi.encodePacked(bytes8(seed) & bytes8(uint64(0x7fffffffffffffff))));
                _write(leaf, level.width - 8, abi.encodePacked(i + 1 == n ? last : uint64(i)));
            }
            _write(proof, cursor, leaf);
            cursor += level.width;
            hashes[i] = _leafHash(tree, ids[i], leaf);
        }

        for (uint256 size = level.size; size > 1; size >>= 1) {
            uint256 out;
            for (uint256 i; i < n;) {
                uint256 id = ids[i];
                bytes memory node = hashes[i++];
                bytes memory sibling;
                if (id % 2 == 0 && i < n && ids[i] == id + 1) {
                    sibling = hashes[i++];
                } else {
                    sibling = abi.encodePacked(keccak256(abi.encode(seed, cursor)), bytes16(seed));
                    _write(proof, cursor, sibling);
                    cursor += 48;
                }
                (bytes memory left, bytes memory right) = id % 2 == 0 ? (node, sibling) : (sibling, node);
                hashes[out] = _k384(abi.encodePacked(bytes2(0x8002), left, right));
                ids[out++] = id >> 1;
            }
            n = out;
        }
        require(n == 1 && ids[0] == 0, "root position");
        _write(proof, 0, hashes[0]);
        assembly ("memory-safe") {
            mstore(proof, cursor)
        }
    }

    function _leafHash(uint256 tree, uint256 id, bytes memory leaf) private pure returns (bytes memory) {
        uint32[5] memory tags = [uint32(0x51060100), 0x51060300, 0x51060400, 0x51060401, 0x51060402];
        // Test trees have at most 2^24 leaves and at most 70 payload words.
        // forge-lint: disable-next-line(unsafe-typecast)
        return _k384(abi.encodePacked(bytes2(0x8001), tags[tree], uint32(id), uint64((leaf.length - 32) / 8), leaf));
    }

    function _k384(bytes memory input) private pure returns (bytes memory) {
        bytes32 hi = keccak256(input);
        input[0] = 0x81;
        return abi.encodePacked(hi, bytes16(keccak256(input)));
    }

    function _write(bytes memory dst, uint256 at, bytes memory src) private pure {
        require(at + src.length <= dst.length);
        assembly ("memory-safe") {
            mcopy(add(add(dst, 32), at), add(src, 32), mload(src))
        }
    }
}
