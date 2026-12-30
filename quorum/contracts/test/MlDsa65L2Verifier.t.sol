// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../../examples/CodePrefixFixtures.sol";
import {VerifierCall} from "../../examples/ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {MlDsa65L2Key as Key} from "../../examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol";
import {MlDsa65L2Verifier as Verifier} from "../../examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol";
import {MlDsa65StarkErc8569Adapter as Adapter} from "../../examples/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol";

contract MlDsa65L2VerifierTest is QuorumTestBase {
    string private constant FILE = "quorum/vectors/quorum/mldsa65-l2-c16.bin";
    bytes32 private constant DOMAIN_HASH = keccak256("glaux.mldsa65.quorum.domain.v1");
    bytes32 private constant ACTION_HASH = keccak256("glaux.mldsa65.quorum.c16.distinct.action.v1");
    uint256 private constant C16_POLICY = (uint256(0x01000710) << 224) | (uint256(4) << 160) | (uint256(1) << 96);
    uint256 private constant RECORD_BYTES = 277;
    uint256 private constant ACTIVE_COUNT = 4;
    uint256 private constant START = 163 + ACTIVE_COUNT * RECORD_BYTES + 32;

    address private evaluator;
    Verifier private verifier;
    Adapter private adapter;

    struct SynthSpec {
        bytes2 magic;
        uint256 policyWord;
        uint8 idx0;
        uint32 w0;
        bytes32 hi0;
        bytes16 lo0;
        uint8 idx1;
        uint32 w1;
        bytes32 hi1;
        bytes16 lo1;
    }

    event log_named_uint(string key, uint256 value);

    function setUp() public {
        evaluator = _deploy("MlDsa65L2AirEval");
        verifier = Verifier(_deploy("MlDsa65L2Verifier", abi.encode(evaluator)));
        adapter = Adapter(_deploy("MlDsa65StarkErc8569Adapter", abi.encode(verifier)));
    }

    function testInterfaces() public view {
        require(adapter.supportsInterface(0xcf61b5e4) && adapter.supportsInterface(0x01ffc9a7));
        require(!adapter.supportsInterface(0xffffffff) && !adapter.supportsInterface(0x00000000));
        require(verifier.PROGRAM_ID() == keccak256("glaux.mldsa65.stark.l2.v1"));
        require(adapter.PROGRAM_ID() == verifier.PROGRAM_ID());
        require(verifier.AIR() == evaluator && verifier.airCodeHash() == evaluator.codehash);
        require(address(adapter.verifier()) == address(verifier));
        require(adapter.verifierCodeHash() == address(verifier).codehash);
    }

    function _rejected(string memory name, address dependency) private {
        bytes memory init = bytes.concat(vm.getCode(string.concat(name, ".sol:", name)), abi.encode(dependency));
        address deployed;
        assembly ("memory-safe") { deployed := create(0, add(init, 32), mload(init)) }
        require(deployed == address(0));
    }

    function _rejectAdapter(address target, bytes4 errorSelector) private {
        bytes memory init =
            bytes.concat(vm.getCode("MlDsa65StarkErc8569Adapter.sol:MlDsa65StarkErc8569Adapter"), abi.encode(target));
        vm.expectRevert(errorSelector);
        assembly ("memory-safe") {
            pop(create(0, add(init, 32), mload(init)))
        }
    }

    function testConstructorPins() public {
        _rejected("MlDsa65L2Verifier", address(0xdead));
        _rejected("MlDsa65L2Verifier", address(adapter));
        address target = address(0xbeef);
        vm.etch(target, hex"60015f5260205ff3");
        _rejected("MlDsa65L2Verifier", target);
        vm.etch(target, abi.encodePacked(hex"ef0100", evaluator));
        _rejected("MlDsa65L2Verifier", target);

        address fakeVerifier = address(0xcafe);
        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            _rejectAdapter(targets[i], VerifierCall.InvalidVerifier.selector);
        }
        // ABI-sized response with the wrong program ID.
        vm.etch(fakeVerifier, hex"60015f5260205ff3");
        _rejectAdapter(fakeVerifier, Adapter.InvalidProgramId.selector);
        vm.etch(fakeVerifier, bytes.concat(address(verifier).code, hex"00ef01"));
        _deploy("MlDsa65StarkErc8569Adapter", abi.encode(fakeVerifier));
    }

    // Both evaluators report the genuine evaluatorId(), so only the runtime code hash can reject them.
    function testConstructorRejectsTrojanEvaluator() public {
        address target = address(0xbeef);

        // Returns the genuine id for a bare selector and true for every evaluate() call.
        bytes32 id = keccak256(abi.encodePacked("glaux.mldsa65.stark.l2.eval.v1", Key.PREFIX, Key.FIXED));
        vm.etch(target, abi.encodePacked(hex"36600414600f5760015f5260205ff35b7f", id, hex"5f5260205ff3"));
        _rejected("MlDsa65L2Verifier", target);

        // The genuine evaluator with one unreachable trailing byte.
        vm.etch(target, bytes.concat(evaluator.code, hex"00"));
        _rejected("MlDsa65L2Verifier", target);

        // Control: the genuine runtime at the same address is accepted.
        vm.etch(target, evaluator.code);
        verifier = Verifier(_deploy("MlDsa65L2Verifier", abi.encode(target)));
        require(verifier.AIR() == target && verifier.airCodeHash() == evaluator.codehash);
    }

    function _emptyRootAtLevel(uint256 level) private pure returns (bytes32 h) {
        h = keccak256(abi.encodePacked("glaux.mldsa65.roster.empty.v1", uint8(4)));
        for (uint256 i; i < level; ++i) {
            h = keccak256(abi.encodePacked(uint8(1), h, h));
        }
    }

    function _buildSynthetic2Of2(SynthSpec memory s)
        private
        view
        returns (bytes32 root, bytes32 digest, bytes memory wire)
    {
        bytes memory sibs0;
        bytes memory sibs1;
        {
            bytes32 leaf0 = keccak256(abi.encodePacked("glaux.mldsa65.roster.leaf.v1", uint8(4), s.hi0, s.lo0, s.w0));
            bytes32 leaf1 = keccak256(abi.encodePacked("glaux.mldsa65.roster.leaf.v1", uint8(4), s.hi1, s.lo1, s.w1));
            root = keccak256(abi.encodePacked(uint8(1), leaf0, leaf1));
            sibs0 = abi.encodePacked(leaf1);
            sibs1 = abi.encodePacked(leaf0);
            for (uint256 d = 1; d < 7; ++d) {
                bytes32 empty = _emptyRootAtLevel(d);
                root = keccak256(abi.encodePacked(uint8(1), root, empty));
                sibs0 = bytes.concat(sibs0, empty);
                sibs1 = bytes.concat(sibs1, empty);
            }
        }
        digest = verifier.actionDigestFor(root, s.policyWord, DOMAIN_HASH, ACTION_HASH);
        bytes32 batch = keccak256(
            bytes.concat(
                abi.encodePacked("glaux.mldsa65.scheme4.batch.v1", hex"0400", uint64(2)),
                DOMAIN_HASH,
                ACTION_HASH,
                s.hi0,
                s.lo0,
                s.hi1,
                s.lo1
            )
        );
        wire = bytes.concat(
            abi.encodePacked(s.magic, verifier.PROGRAM_ID(), uint8(2), root, DOMAIN_HASH, ACTION_HASH, s.policyWord),
            abi.encodePacked(s.idx0, s.w0, s.hi0, s.lo0, sibs0),
            abi.encodePacked(s.idx1, s.w1, s.hi1, s.lo1, sibs1),
            abi.encodePacked(batch),
            new bytes(7376)
        );
    }

    function _defaultSynth(uint256 pol2) private pure returns (SynthSpec memory s) {
        s.magic = 0x0400;
        s.policyWord = pol2;
        s.idx0 = 0;
        s.w0 = 1;
        s.hi0 = bytes32(uint256(0x11));
        s.lo0 = bytes16(uint128(0x22));
        s.idx1 = 1;
        s.w1 = 1;
        s.hi1 = bytes32(uint256(0x33));
        s.lo1 = bytes16(uint128(0x44));
    }

    // End-to-end negatives only: the zero STARK payload is itself invalid. MlDsa65L2Statement.t.sol
    // isolates each policy and roster guard against an accepted control.
    function testSyntheticHeaderSchemeAndPolicyNegatives() public view {
        uint256 pol2 = (uint256(0x01000710) << 224) | (uint256(2) << 160) | (uint256(1) << 96);

        // Zero, empty, and malformed payloads.
        require(!verifier.verifyProof(bytes32(uint256(1)), bytes32(uint256(2)), pol2, ""));
        require(!adapter.verifyQuorum(bytes32(uint256(1)), bytes32(uint256(2)), pol2, new bytes(162)));
        require(!verifier.verifyProof(bytes32(0), bytes32(uint256(2)), pol2, new bytes(9000)));

        // Non-colliding scheme ID rejections (0x01, 0x02, 0x03, 0x0401, 0x05, 0x06).
        bytes2[6] memory otherSchemes = [bytes2(0x0100), 0x0201, 0x0300, 0x0401, 0x0500, 0x0600];
        for (uint256 i; i < otherSchemes.length; ++i) {
            SynthSpec memory s = _defaultSynth(pol2);
            s.magic = otherSchemes[i];
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!adapter.verifyQuorum(r, d, pol2, w));
        }

        // Malformed policy words: version, mode, depth, C64/C128 capacity, threshold=0, under-threshold, epoch=0, reserved bits.
        uint256[9] memory badPolicies = [
            (uint256(0x02000710) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01020710) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000610) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000740) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000780) << 224) | (uint256(2) << 160) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(3) << 160) | (uint256(1) << 96),
            (uint256(0x01000710) << 224) | (uint256(2) << 160),
            pol2 | 1
        ];
        for (uint256 i; i < badPolicies.length; ++i) {
            SynthSpec memory s = _defaultSynth(badPolicies[i]);
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, badPolicies[i], w));
        }

        // Unweighted weight != 1, out-of-order keyIds, duplicate keyIds, index >= 128, noncanonical limb >= P, zero keyId.
        {
            SynthSpec memory s = _defaultSynth(pol2);
            s.w0 = 2;
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
        {
            SynthSpec memory s = _defaultSynth(pol2);
            (s.hi0, s.hi1) = (s.hi1, s.hi0);
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
        {
            SynthSpec memory s = _defaultSynth(pol2);
            s.hi1 = s.hi0;
            s.lo1 = s.lo0;
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
        {
            SynthSpec memory s = _defaultSynth(pol2);
            s.idx1 = 129; // Same low seven bits as index 1, so the Merkle path stays valid.
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
        {
            SynthSpec memory s = _defaultSynth(pol2);
            s.hi1 = bytes32(uint256(0xffffffff00000001) << 192);
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
        {
            SynthSpec memory s = _defaultSynth(pol2);
            s.hi0 = bytes32(0);
            s.lo0 = bytes16(0);
            (bytes32 r, bytes32 d, bytes memory w) = _buildSynthetic2Of2(s);
            require(!verifier.verifyProof(r, d, pol2, w));
        }
    }

    function _rosterLeafRoot(bytes memory proof, uint256 at, uint8 expectedIdx)
        private
        pure
        returns (bytes32 hi, uint128 lo, bytes32 node)
    {
        uint8 idx;
        uint32 weight;
        bytes16 lo16;
        assembly ("memory-safe") {
            idx := byte(0, mload(add(add(proof, 32), at)))
            weight := shr(224, mload(add(add(proof, 33), at)))
            hi := mload(add(add(proof, 37), at))
            lo16 := mload(add(add(proof, 69), at))
        }
        require(idx == expectedIdx && weight == 1, "fixture signer record");
        lo = uint128(lo16);
        node = keccak256(abi.encodePacked("glaux.mldsa65.roster.leaf.v1", uint8(4), hi, lo16, weight));
        for (uint256 d; d < 7; ++d) {
            bytes32 sib;
            assembly ("memory-safe") { sib := mload(add(add(proof, 85), add(at, mul(d, 32)))) }
            node = ((idx >> d) & 1) == 0
                ? keccak256(abi.encodePacked(uint8(1), node, sib))
                : keccak256(abi.encodePacked(uint8(1), sib, node));
        }
    }

    function _loadFixture() private view returns (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) {
        proof = vm.readFileBinary(FILE);
        require(proof.length > START + 7376, "fixture length");
        require(uint8(proof[0]) == 0x04 && uint8(proof[1]) == 0x00, "fixture scheme magic");
        require(uint8(proof[34]) == ACTIVE_COUNT, "fixture active count");

        // Independently authenticate all 4 distinct active signers (indices 0, 2, 4, 6) and
        // confirm pairwise strictly ascending 48-byte keyIds (zero --repeat) against rosterRoot.
        uint8[4] memory expectedIndices = [uint8(0), 2, 4, 6];
        bytes32 prevHi;
        uint128 prevLo;
        for (uint256 i; i < ACTIVE_COUNT; ++i) {
            (bytes32 hi, uint128 lo, bytes32 node) = _rosterLeafRoot(proof, 163 + i * RECORD_BYTES, expectedIndices[i]);
            if (i != 0) {
                require(hi > prevHi || (hi == prevHi && lo > prevLo), "distinct ascending keyIds");
            }
            prevHi = hi;
            prevLo = lo;
            if (i == 0) rosterRoot = node;
            else require(node == rosterRoot, "shared rosterRoot");
        }
        actionDigest = verifier.actionDigestFor(rosterRoot, C16_POLICY, DOMAIN_HASH, ACTION_HASH);
    }

    function _log(string memory label, uint256 used, bytes memory input, uint256 size) private {
        uint256 tokens = input.length;
        assembly ("memory-safe") {
            let end := add(add(input, 32), mload(input))
            for { let ptr := add(input, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { tokens := add(tokens, 3) }
            }
        }
        uint256 regular = used + 4 * tokens;
        uint256 floor = 10 * tokens;
        uint256 total = 21000 + (regular > floor ? regular : floor);
        emit log_named_uint("wire", size);
        emit log_named_uint(label, used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("tokens", tokens);
        emit log_named_uint("EIP-7623 total", total);
        require(total <= 16777216, "exceeds Osaka EIP-7623 cap");
        emit log_named_uint("Osaka headroom", 16777216 - total);
    }

    function testVerifyProofGas() public {
        (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) = _loadFixture();
        require(verifier.verifyProof(rosterRoot, actionDigest, C16_POLICY, proof), "verifyProof");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        _log(
            "verifyProof",
            gasUsed,
            abi.encodeCall(verifier.verifyProof, (rosterRoot, actionDigest, C16_POLICY, proof)),
            proof.length
        );
    }

    function testVerifyQuorumGas() public {
        (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) = _loadFixture();
        require(adapter.verifyQuorum(rosterRoot, actionDigest, C16_POLICY, proof), "verifyQuorum");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        _log(
            "verifyQuorum",
            gasUsed,
            abi.encodeCall(adapter.verifyQuorum, (rosterRoot, actionDigest, C16_POLICY, proof)),
            proof.length
        );
    }

    function testExpectedStatement() public view {
        (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) = _loadFixture();
        require(!adapter.verifyQuorum(rosterRoot ^ bytes32(uint256(1)), actionDigest, C16_POLICY, proof));
        require(!adapter.verifyQuorum(rosterRoot, actionDigest ^ bytes32(uint256(1)), C16_POLICY, proof));
        bytes32 wrongActionDigest =
            verifier.actionDigestFor(rosterRoot, C16_POLICY, DOMAIN_HASH, ACTION_HASH ^ bytes32(uint256(1)));
        require(!adapter.verifyQuorum(rosterRoot, wrongActionDigest, C16_POLICY, proof));
        bytes32 wrongDomainDigest =
            verifier.actionDigestFor(rosterRoot, C16_POLICY, DOMAIN_HASH ^ bytes32(uint256(1)), ACTION_HASH);
        require(!adapter.verifyQuorum(rosterRoot, wrongDomainDigest, C16_POLICY, proof));
        uint256 otherEpochPolicy = (uint256(0x01000710) << 224) | (uint256(4) << 160) | (uint256(2) << 96);
        require(!adapter.verifyQuorum(rosterRoot, actionDigest, otherEpochPolicy, proof));
        require(!adapter.verifyQuorum(rosterRoot, actionDigest, C16_POLICY, hex"0400"));
        require(!adapter.verifyQuorum(rosterRoot, actionDigest, C16_POLICY, bytes.concat(proof, hex"00")));
        assembly ("memory-safe") { mstore(proof, sub(mload(proof), 1)) }
        require(!adapter.verifyQuorum(rosterRoot, actionDigest, C16_POLICY, proof));
    }

    function testTampering() public view {
        (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) = _loadFixture();
        uint256[20] memory offsets = [
            uint256(0),
            1,
            2,
            34,
            35,
            67,
            99,
            131,
            163,
            164,
            168,
            216,
            163 + 3 * RECORD_BYTES + 10,
            START - 1,
            START,
            START + 48,
            START + 192,
            START + 6840,
            START + 7375,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyProof(rosterRoot, actionDigest, C16_POLICY, proof));
            proof[offsets[i]] ^= 0x01;
        }
        for (uint256 i; i < 8; ++i) {
            proof[START + 192 + i] = 0xff;
        }
        require(!verifier.verifyProof(rosterRoot, actionDigest, C16_POLICY, proof));
    }

    // Mutate actionHash or domainHash and recompute both actionDigest and BatchStatement::public_inputs_hash
    // so the outer header and batch commitment remain self-consistent, proving the STARK proof itself rejects.
    function testReboundActionAndDomain() public view {
        (bytes memory proof, bytes32 rosterRoot,) = _loadFixture();
        bytes memory keyConcat;
        for (uint256 i; i < ACTIVE_COUNT; ++i) {
            uint256 at = 163 + i * RECORD_BYTES;
            bytes32 hi;
            bytes16 lo;
            assembly ("memory-safe") {
                hi := mload(add(add(proof, 37), at))
                lo := mload(add(add(proof, 69), at))
            }
            keyConcat = bytes.concat(keyConcat, hi, lo);
        }

        bytes memory prefix = abi.encodePacked("glaux.mldsa65.scheme4.batch.v1", hex"0400", uint64(ACTIVE_COUNT));

        // 1. Rebind actionHash.
        {
            bytes memory mutated = bytes.concat(proof);
            bytes32 altAction = ACTION_HASH ^ bytes32(uint256(1));
            bytes32 altBatch = keccak256(bytes.concat(prefix, DOMAIN_HASH, altAction, keyConcat));
            uint256 batchOff = START - 32;
            assembly ("memory-safe") {
                mstore(add(add(mutated, 32), 99), altAction)
                mstore(add(add(mutated, 32), batchOff), altBatch)
            }
            bytes32 altDigest = verifier.actionDigestFor(rosterRoot, C16_POLICY, DOMAIN_HASH, altAction);
            require(!adapter.verifyQuorum(rosterRoot, altDigest, C16_POLICY, mutated));
        }

        // 2. Rebind domainHash.
        {
            bytes memory mutated = bytes.concat(proof);
            bytes32 altDomain = DOMAIN_HASH ^ bytes32(uint256(1));
            bytes32 altBatch = keccak256(bytes.concat(prefix, altDomain, ACTION_HASH, keyConcat));
            uint256 batchOff = START - 32;
            assembly ("memory-safe") {
                mstore(add(add(mutated, 32), 67), altDomain)
                mstore(add(add(mutated, 32), batchOff), altBatch)
            }
            bytes32 altDigest = verifier.actionDigestFor(rosterRoot, C16_POLICY, altDomain, ACTION_HASH);
            require(!adapter.verifyQuorum(rosterRoot, altDigest, C16_POLICY, mutated));
        }
    }

    function testCodehashDrift() public {
        (bytes memory proof, bytes32 rosterRoot, bytes32 actionDigest) = _loadFixture();
        vm.etch(evaluator, hex"60015f5260205ff3");
        require(!verifier.verifyProof(rosterRoot, actionDigest, C16_POLICY, proof));
        vm.etch(address(verifier), hex"60015f5260205ff3");
        require(!adapter.verifyQuorum(rosterRoot, actionDigest, C16_POLICY, proof));
    }
}
