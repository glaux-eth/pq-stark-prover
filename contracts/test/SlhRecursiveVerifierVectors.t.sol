// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Vm} from "./TestBase.sol";
import {SlhRecursiveBatchVerifier as Verifier} from "../src/SlhRecursiveBatchVerifier.sol";
import {BatchBridgeSlh as Bridge} from "../src/lib/BatchBridgeSlh.sol";
import {StarkBatchAggregatorSlh as Aggregator} from "./StarkBatchAggregatorSlh.sol";

abstract contract SlhRecursiveBase {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    event log_named_uint(string key, uint256 value);
    Verifier internal recursive;

    function deploy(string memory name, bytes memory args) internal returns (address addr) {
        bytes memory init = bytes.concat(vm.getCode(name), args);
        assembly ("memory-safe") { addr := create(0, add(init, 32), mload(init)) }
        require(addr != address(0));
    }

    function setUp() public virtual {
        address wrap = deploy("SlhWrapBindingAndAir.sol:SlhWrapBindingAndAir", "");
        address rec = deploy("SlhRecAirEval.sol:SlhRecAirEval", "");
        recursive = Verifier(deploy("SlhRecursiveBatchVerifier.sol:SlhRecursiveBatchVerifier", abi.encode(wrap, rec)));
    }

    function vector(uint256 n) internal view returns (bytes memory) {
        return vm.readFileBinary(
            string.concat("../vectors/slh/n", n == 5 ? "5" : n == 16 ? "16" : n == 64 ? "64" : "128", ".bin")
        );
    }

    function publicHash(bytes memory p) internal pure returns (bytes32) {
        bytes32 h;
        assembly ("memory-safe") { h := keccak256(add(p, 32), 352) }
        return h;
    }

    function parse(bytes calldata p) external pure returns (bool ok, bytes memory data) {
        Bridge.Statement memory st;
        ok = Bridge.parse(p, Bridge.SLH_PROGRAM_ID, keccak256(p[:352]), st);
        return (ok, st.data);
    }

    function node(bytes32 op, bytes32 pk) internal pure returns (bytes32) {
        bytes32[] memory ids = new bytes32[](1);
        ids[0] = keccak256(abi.encode(pk));
        return node(op, ids);
    }

    function node(bytes32 op, bytes32[] memory ids) internal pure returns (bytes32) {
        bytes32 set = keccak256(abi.encode(ids));
        bytes32 digest = keccak256(abi.encode(keccak256("glaux.stark.sig.v1"), op, set));
        bytes32 leaf = keccak256(abi.encode(keccak256("glaux.stark.op.v2"), digest, uint8(1), ids.length, set));
        return keccak256(abi.encodePacked(hex"00", leaf));
    }

    // Rebuild the Merkle root even for invalid statements. Duplicate tests
    // must reach the uniqueness check with otherwise valid bridge bytes.
    function twoOps(bool sameKey, bool duplicate) internal view returns (bytes memory p) {
        p = vector(16);
        bytes32 first = keccak256("first");
        bytes32 second = sameKey ? first : keccak256("second");
        bytes32 op = duplicate ? bytes32(0) : bytes32(uint256(1));
        bytes32 root = keccak256(abi.encodePacked(hex"01", node(0, first), node(op, second)));
        assembly ("memory-safe") {
            mstore(add(p, 224), 2)
            mstore(add(p, 256), root)
            mstore(add(p, 417), first)
            mstore(add(p, 449), op)
            mstore8(add(p, 481), 1)
            mstore(add(p, 482), second)
        }
    }

    function callGas() internal view returns (uint256) {
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        return gasUsed;
    }
}

contract SlhRecursiveVerifierVectors is SlhRecursiveBase {
    function check(bytes memory p) private {
        require(recursive.verifyProof(publicHash(p), p), "roundtrip");
        uint256 gasUsed = callGas();
        emit log_named_uint("verifyProof", gasUsed);
        require(gasUsed <= 3500000);
    }

    function testPaddedTwoKeys() public {
        check(vector(5));
    }

    function test16() public {
        check(vector(16));
    }

    function test16Distinct() public {
        check(vm.readFileBinary("../vectors/slh/n16-distinct.bin"));
    }

    function testEntryPoint() public {
        check(vm.readFileBinary("../vectors/slh/entrypoint.bin"));
    }

    function test64() public {
        check(vector(64));
    }

    function test128() public {
        check(vector(128));
    }

    function checkLimbs(bytes memory data, uint256 at, bytes32 raw) private pure {
        for (uint256 i; i < 6; ++i) {
            uint256 actual;
            assembly ("memory-safe") {
                actual := shr(192, mload(add(add(data, 32), add(at, mul(8, i)))))
            }
            uint256 expected = i == 5 ? uint256(raw) & 0xffff : (uint256(raw) >> (208 - 48 * i)) & 0xffffffffffff;
            require(actual == expected);
        }
    }

    function testRepeatedKeyLimbsAndPadding() public view {
        (bool ok, bytes memory data) = this.parse(twoOps(true, false));
        require(ok && data.length == 96 * 16);
        bytes32 pk = keccak256("first");
        bytes32[] memory ids = new bytes32[](1);
        ids[0] = keccak256(abi.encode(pk));
        bytes32 set = keccak256(abi.encode(ids));
        for (uint256 i; i < 16; ++i) {
            checkLimbs(data, 96 * i, pk);
            bytes32 digest = keccak256(abi.encode(keccak256("glaux.stark.sig.v1"), i == 0 ? uint256(0) : 1, set));
            checkLimbs(data, 96 * i + 48, digest);
        }
    }

    function test128BucketCollisions() public {
        bytes memory p = new bytes(352 + 65 * 128);
        bytes32[128] memory nodes;
        bytes32 pk = keccak256("same key");
        uint256 candidate;
        for (uint256 i; i < 128; ++i) {
            // All 128 distinct inputs map to the same initial Keccak bucket.
            assembly ("memory-safe") {
                for {} 1 {} {
                    candidate := add(candidate, 1)
                    mstore(0, candidate)
                    if iszero(byte(0, keccak256(0, 32))) { break }
                }
                let op := add(add(p, 384), mul(i, 65))
                mstore(op, candidate)
                mstore8(add(op, 32), 1)
                mstore(add(op, 33), pk)
            }
            nodes[i] = node(bytes32(candidate), pk);
        }
        for (uint256 width = 128; width > 1; width >>= 1) {
            for (uint256 i; i < width; i += 2) {
                nodes[i / 2] = keccak256(abi.encodePacked(hex"01", nodes[i], nodes[i + 1]));
            }
        }
        Aggregator.BatchHeader memory h;
        h.version = 2;
        h.programId = Bridge.SLH_PROGRAM_ID;
        h.batchSeq = 1;
        h.opCount = 128;
        h.validUntil = 1;
        h.merkleBatchRoot = nodes[0];
        bytes memory header = abi.encode(h);
        assembly ("memory-safe") { mcopy(add(p, 32), add(header, 32), 352) }
        (bool ok, bytes memory data) = this.parse(p);
        uint256 used = callGas();
        require(ok && data.length == 96 * 128);
        emit log_named_uint("128 colliding bridge", used);
        require(used < 250000);
    }
}
