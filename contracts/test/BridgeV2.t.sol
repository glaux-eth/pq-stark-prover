// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {BatchBridgeV2 as Bridge} from "../src/lib/BatchBridgeV2.sol";
import {StarkBatchAggregatorV2 as Aggregator} from "./StarkBatchAggregatorV2.sol";

contract BridgeV2Test {
    function parse(bytes calldata p, bytes32 program) external pure returns (bytes memory) {
        Bridge.Statement memory st;
        require(Bridge.parse(p, program, keccak256(abi.encode(program, keccak256(p[:352]))), st));
        require(st.slots == 16 && st.end == 451);
        return st.data;
    }

    function _bridge(bytes memory a, bytes memory b) private pure returns (bytes memory, bytes32) {
        bytes32[] memory ids = new bytes32[](2);
        ids[0] = keccak256(a);
        ids[1] = keccak256(b);
        bytes32 set = keccak256(abi.encode(ids));
        bytes32 op = keccak256("operation");
        bytes32 msgDigest = keccak256(abi.encode(keccak256("glaux.stark.sig.v1"), op, set));
        bytes32 leaf = keccak256(abi.encode(keccak256("glaux.stark.op.v2"), msgDigest, uint8(3), uint8(2), set));
        Aggregator.BatchHeader memory h;
        h.version = 2;
        h.batchSeq = 1;
        h.opCount = 1;
        h.validUntil = 123;
        h.programId = keccak256("test");
        h.merkleBatchRoot = keccak256(abi.encodePacked(hex"00", leaf));
        return (abi.encodePacked(abi.encode(h), op, hex"02", a, b), msgDigest);
    }

    function testTwoKeysAndRepeatPadding() public view {
        bytes memory a = abi.encodePacked(hex"a2", keccak256("one"));
        bytes memory b = abi.encodePacked(hex"a2", keccak256("two"));
        if (keccak256(a) > keccak256(b)) (a, b) = (b, a);
        (bytes memory p, bytes32 digest) = _bridge(a, b);
        bytes memory data = this.parse(p, keccak256("test"));
        require(data.length == 96 * 16);
        for (uint256 i; i < 16; ++i) {
            bytes32 pk;
            assembly ("memory-safe") { pk := mload(add(add(data, 32), mul(96, i))) }
            bytes memory key = i == 0 ? a : b;
            require(keccak256(abi.encodePacked(hex"a2", pk)) == keccak256(key));
            for (uint256 j; j < 8; ++j) {
                uint256 word;
                assembly ("memory-safe") { word := shr(192, mload(add(add(data, 64), add(mul(96, i), mul(8, j))))) }
                require(word == ((uint256(digest) >> (224 - 32 * j)) & 0xffffffff));
            }
        }
    }

    function testReversedBoundKeySet() public view {
        bytes memory a = abi.encodePacked(hex"a2", keccak256("one"));
        bytes memory b = abi.encodePacked(hex"a2", keccak256("two"));
        if (keccak256(a) < keccak256(b)) (a, b) = (b, a);
        (bytes memory p,) = _bridge(a, b);
        try this.parse(p, keccak256("test")) returns (bytes memory) {
            revert("accepted reversed keys");
        } catch {}
    }
}
