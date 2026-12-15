// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {K384 as K} from "../src/lib/K384.sol";
import {V2Vectors as V} from "./generated/V2Vectors.sol";

contract K384Vectors {
    event log_named_uint(string key, uint256 value);

    function check(uint8 tag, bytes memory data, bytes32 h, uint128 l) private pure {
        bytes32 original = keccak256(data);
        (bytes32 hi, uint128 lo) = K.hash(tag, data);
        require(hi == h && lo == l && original == keccak256(data));
    }

    function testHashes() public pure {
        check(K.LEAF, "", V.EMPTY_HI, V.EMPTY_LO);
        check(K.LEAF, "abc", V.SHORT_HI, V.SHORT_LO);
        bytes memory data = new bytes(192);
        for (uint8 i; i < 192; ++i) {
            data[i] = bytes1(i);
        }
        check(K.PUBLIC_INPUTS, data, V.MULTI_HI, V.MULTI_LO);
        bytes32[] memory words = new bytes32[](6);
        for (uint256 i; i < 6; ++i) {
            words[i] = bytes32(dataWord(data, i));
        }
        (bytes32 h, uint128 l) = K.hashWords(K.PUBLIC_INPUTS, words);
        require(words.length == 6 && h == V.MULTI_HI && l == V.MULTI_LO);
        check(
            K.LEAF,
            abi.encodePacked(uint64(1), uint64(2), uint64(3), uint64(4), uint64(5), uint64(6)),
            V.LEAF_HI,
            V.LEAF_LO
        );
        check(K.INNER, abi.encodePacked(V.LEAF_HI, V.LEAF_LO, V.SHORT_HI, V.SHORT_LO), V.PAIR_HI, V.PAIR_LO);
    }

    function dataWord(bytes memory data, uint256 i) private pure returns (bytes32 word) {
        assembly ("memory-safe") { word := mload(add(add(data, 32), mul(i, 32))) }
    }

    function testTranscript() public pure {
        K.State memory s = K.init("test");
        require(s.hi == V.INIT_HI && s.lo == V.INIT_LO);
        K.absorb(s, "abc");
        require(s.hi == V.ABSORB_HI && s.lo == V.ABSORB_LO);
        K.absorbFp(s, 0xffffffff00000000);
        require(s.hi == V.ABSORB_FP_HI && s.lo == V.ABSORB_FP_LO);
        K.absorbFp3(s, 0xffffffff00000000_0000000000000007_0000000012345678);
        require(s.hi == V.ABSORB_FP3_HI && s.lo == V.ABSORB_FP3_LO);
        bytes memory row = abi.encodePacked(uint64(1), uint64(2), uint64(3), uint64(4), uint64(5), uint64(6));
        K.absorbFpSlice(s, row);
        require(s.hi == V.ABSORB_FP_SLICE_HI && s.lo == V.ABSORB_FP_SLICE_LO);
        K.absorbFp3Slice(s, row);
        require(s.hi == V.ABSORB_FP3_SLICE_HI && s.lo == V.ABSORB_FP3_SLICE_LO);
        uint256 x = K.squeezeFp3(s);
        require(x == V.CHALLENGE && s.hi == V.SQUEEZED_HI && s.lo == V.SQUEEZED_LO);
        K.absorb(s, abi.encodePacked(V.LEAF_HI, V.LEAF_LO));
        uint256 draw = K.query(s, 19);
        require(draw == V.DRAW && s.hi == V.QUERY_HI && s.lo == V.QUERY_LO);
        require(K.validNonce(s, V.NONCE, 8));
        if (V.NONCE > 0) require(!K.validNonce(s, V.NONCE - 1, 8));
    }

    function testGasAdjacentPair() public {
        bytes memory data = abi.encodePacked(V.LEAF_HI, V.LEAF_LO, V.SHORT_HI, V.SHORT_LO);
        bytes32[4] memory nodes;
        assembly ("memory-safe") { mcopy(add(nodes, 32), add(data, 32), 96) }
        uint256 before = gasleft();
        (bytes32 hi, uint128 lo) = K.hashPair(K.INNER, nodes);
        uint256 used = before - gasleft();
        require(hi == V.PAIR_HI && lo == V.PAIR_LO);
        emit log_named_uint("hashPair adjacent bytes", used);
    }

    function testGasPair() public {
        uint256 before = gasleft();
        (bytes32 hi, uint128 lo) = K.hashPair(K.INNER, V.LEAF_HI, bytes16(V.LEAF_LO), V.SHORT_HI, bytes16(V.SHORT_LO));
        uint256 used = before - gasleft();
        require(hi == V.PAIR_HI && lo == V.PAIR_LO);
        emit log_named_uint("hashPair", used);
    }
}
