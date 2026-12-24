// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {MlDsa65L2Verifier as Verifier} from "../../examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol";

/// Exposes the statement parser. An empty result is a statement rejection, so these
/// negatives cannot pass merely because a later STARK check rejects the payload.
contract MlDsa65L2StatementHarness is Verifier {
    constructor(address evaluator) Verifier(evaluator) {}

    function statementWords(bytes32 rosterRoot, uint256 policy, bytes calldata proof)
        external
        pure
        returns (bytes memory)
    {
        uint256 count = uint8(proof[34]);
        return _statement(proof, rosterRoot, policy, count, 163 + count * 277);
    }
}

contract MlDsa65L2StatementTest is QuorumTestBase {
    bytes32 private constant DOMAIN_HASH = keccak256("glaux.mldsa65.quorum.domain.v1");
    bytes32 private constant ACTION_HASH = keccak256("glaux.mldsa65.quorum.c16.distinct.action.v1");
    uint256 private constant GOLDILOCKS = 0xffffffff00000001;
    uint256 private constant TWO_OF_N = (uint256(0x01000710) << 224) | (uint256(2) << 160) | (uint256(1) << 96);
    uint256 private constant WEIGHT_FOUR = (uint256(0x01010710) << 224) | (uint256(4) << 160) | (uint256(1) << 96);

    struct Signer {
        uint8 index;
        uint32 weight;
        bytes32 hi;
        bytes16 lo;
    }

    MlDsa65L2StatementHarness private harness;

    function setUp() public {
        address evaluator = _deploy("MlDsa65L2AirEval");
        harness = MlDsa65L2StatementHarness(
            _deployArtifact("MlDsa65L2Statement.t.sol:MlDsa65L2StatementHarness", abi.encode(evaluator))
        );
    }

    function _pair() private pure returns (Signer memory a, Signer memory b) {
        a = Signer(0, 1, bytes32(uint256(0x11)), bytes16(uint128(0x22)));
        b = Signer(1, 1, bytes32(uint256(0x33)), bytes16(uint128(0x44)));
    }

    function _leaf(Signer memory s) private pure returns (bytes32) {
        return keccak256(abi.encodePacked("glaux.mldsa65.roster.leaf.v1", uint8(4), s.hi, s.lo, s.weight));
    }

    // Extend a two-leaf subtree to depth 7 with empty subtrees on the right.
    function _climb(bytes32 node) private pure returns (bytes32 root, bytes memory upper) {
        root = node;
        bytes32 empty = keccak256(abi.encodePacked("glaux.mldsa65.roster.empty.v1", uint8(4)));
        for (uint256 d = 1; d < 7; ++d) {
            empty = keccak256(abi.encodePacked(uint8(1), empty, empty));
            root = keccak256(abi.encodePacked(uint8(1), root, empty));
            upper = bytes.concat(upper, empty);
        }
    }

    function _record(Signer memory s, bytes32 sibling, bytes memory upper) private pure returns (bytes memory) {
        return abi.encodePacked(s.index, s.weight, s.hi, s.lo, sibling, upper);
    }

    function _records(Signer memory a, Signer memory b) private pure returns (bytes32 root, bytes memory records) {
        bytes32 leafA = _leaf(a);
        bytes32 leafB = _leaf(b);
        // The low index bit places each leaf, so both paths authenticate even for swapped or aliased indices.
        bytes32 node = (a.index & 1) == 0
            ? keccak256(abi.encodePacked(uint8(1), leafA, leafB))
            : keccak256(abi.encodePacked(uint8(1), leafB, leafA));
        bytes memory upper;
        (root, upper) = _climb(node);
        records = bytes.concat(_record(a, leafB, upper), _record(b, leafA, upper));
    }

    function _wire(Signer memory a, Signer memory b, uint256 policy)
        private
        pure
        returns (bytes32 root, bytes memory wire)
    {
        bytes memory records;
        (root, records) = _records(a, b);
        bytes memory batch = abi.encodePacked("glaux.mldsa65.scheme4.batch.v1", hex"0400", uint64(2));
        batch = bytes.concat(batch, DOMAIN_HASH, ACTION_HASH);
        batch = bytes.concat(batch, a.hi, a.lo, b.hi, b.lo);
        wire = abi.encodePacked(bytes2(0x0400), keccak256("glaux.mldsa65.stark.l2.v1"), uint8(2), root);
        wire = bytes.concat(wire, DOMAIN_HASH, ACTION_HASH, bytes32(policy));
        wire = bytes.concat(wire, records, keccak256(batch));
    }

    function _accepted(Signer memory a, Signer memory b, uint256 policy) private view returns (bool) {
        (bytes32 root, bytes memory wire) = _wire(a, b, policy);
        return harness.statementWords(root, policy, wire).length == 2560;
    }

    function testPolicyGuards() public view {
        (Signer memory a, Signer memory b) = _pair();
        require(_accepted(a, b, TWO_OF_N), "control");
        uint256[10] memory policies = [
            (uint256(0x02000710) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01020710) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000610) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000740) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000780) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(3) << 160) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(2) << 160),
            TWO_OF_N | 1,
            TWO_OF_N | (uint256(1) << 192)
        ];
        for (uint256 i; i < policies.length; ++i) {
            require(!_accepted(a, b, policies[i]), "policy");
        }
    }

    function testWeightGuards() public view {
        (Signer memory a, Signer memory b) = _pair();
        a.weight = 2;
        require(!_accepted(a, b, TWO_OF_N), "unweighted weight");
        require(!_accepted(a, b, WEIGHT_FOUR), "weighted threshold");
        a.weight = 3;
        require(_accepted(a, b, WEIGHT_FOUR), "weighted control");
        a.weight = 4;
        b.weight = 0;
        require(!_accepted(a, b, WEIGHT_FOUR), "zero weight");
    }

    function testIndexGuards() public view {
        (Signer memory a, Signer memory b) = _pair();
        // The low seven bits of 129 equal index 1, so its Merkle path is valid.
        b.index = 129;
        require(!_accepted(a, b, TWO_OF_N), "aliased index");
        (a.index, b.index) = (1, 0);
        require(!_accepted(a, b, TWO_OF_N), "descending index");
    }

    function testKeyIdGuards() public view {
        (Signer memory a, Signer memory b) = _pair();
        (b.hi, b.lo) = (a.hi, a.lo);
        require(!_accepted(a, b, TWO_OF_N), "duplicate");
        b.lo = bytes16(uint128(0x21));
        require(!_accepted(a, b, TWO_OF_N), "descending low half");
        b.lo = bytes16(uint128(0x23));
        require(_accepted(a, b, TWO_OF_N), "ascending low half control");

        (a, b) = _pair();
        (a.hi, b.hi) = (b.hi, a.hi);
        require(!_accepted(a, b, TWO_OF_N), "descending high half");

        for (uint256 i; i < 4; ++i) {
            (a, b) = _pair();
            b.hi = bytes32(GOLDILOCKS << (64 * i));
            require(!_accepted(a, b, TWO_OF_N), "noncanonical high limb");
        }
        for (uint256 i; i < 2; ++i) {
            (a, b) = _pair();
            b.lo = bytes16(uint128(GOLDILOCKS << (64 * i)));
            require(!_accepted(a, b, TWO_OF_N), "noncanonical low limb");
        }

        (a, b) = _pair();
        (a.hi, a.lo) = (bytes32(0), bytes16(0));
        require(!_accepted(a, b, TWO_OF_N), "zero keyId");
    }

    function testRosterAndBatchBinding() public view {
        (Signer memory a, Signer memory b) = _pair();
        (bytes32 root, bytes memory wire) = _wire(a, b, TWO_OF_N);
        require(harness.statementWords(root, TWO_OF_N, wire).length == 2560, "control");
        require(harness.statementWords(root ^ bytes32(uint256(1)), TWO_OF_N, wire).length == 0, "roster root");
        // Byte 67 is domainHash, and the last byte belongs to the batch commitment.
        wire[67] ^= 0x01;
        require(harness.statementWords(root, TWO_OF_N, wire).length == 0, "batch domain");
        wire[67] ^= 0x01;
        wire[wire.length - 1] ^= 0x01;
        require(harness.statementWords(root, TWO_OF_N, wire).length == 0, "batch hash");
    }

    function _slot(bytes memory words, uint256 i) private pure returns (bytes32 h) {
        assembly ("memory-safe") { h := keccak256(add(add(words, 32), mul(i, 160)), 160) }
    }

    /// Inactive slots repeat the last authenticated signer and introduce no other keyId.
    function testFixturePaddingRepeatsLastSigner() public view {
        bytes memory proof = vm.readFileBinary("quorum/vectors/quorum/mldsa65-l2-c16.bin");
        bytes32 root;
        uint256 policy;
        assembly ("memory-safe") {
            root := mload(add(proof, 67))
            policy := mload(add(proof, 163))
        }
        bytes memory words = harness.statementWords(root, policy, proof);
        require(words.length == 2560, "fixture statement");
        for (uint256 i = 1; i < 4; ++i) {
            require(_slot(words, i) != _slot(words, i - 1), "active slots are distinct");
        }
        for (uint256 i = 4; i < 16; ++i) {
            require(_slot(words, i) == _slot(words, 3), "padding slot");
        }
    }
}
