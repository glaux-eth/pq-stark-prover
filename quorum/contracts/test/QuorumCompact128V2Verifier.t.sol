// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {K384} from "stark-lib/K384.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {QuorumFp4Field as F} from "../src/QuorumFp4Field.sol";
import {QuorumFp4SaltedFri as Common} from "../src/QuorumFp4SaltedFri.sol";
import {QuorumFp4Transcript} from "../src/IQuorumFp4Evaluator.sol";
import {QuorumFp4Precomputed as C} from "../src/generated/QuorumFp4Precomputed.sol";
import {QuorumCompact128V2Precomputed as V} from "../src/generated/QuorumCompact128V2Precomputed.sol";
import {QuorumCompact128V2Wire as Wire} from "../src/QuorumCompact128V2Wire.sol";
import {QuorumCompact128V2Fri as Fri} from "../src/QuorumCompact128V2Fri.sol";
import {QuorumCompact128V2TranscriptAndFri} from "../src/QuorumCompact128V2TranscriptAndFri.sol";
import {QuorumCompact128V2RecursiveVerifier as Verifier} from "../src/QuorumCompact128V2RecursiveVerifier.sol";

contract CompactV2Probe is QuorumCompact128V2TranscriptAndFri {
    function replay(bytes32 sh, uint256 m, bytes calldata proof) external pure returns (bytes32 digest, uint256 joint) {
        bytes calldata p = proof[14857:];
        K384.State memory state = K384.prefix(m == 16 ? C.QUORUM_L1B_VK_DIGEST_16 : C.QUORUM_L1B_VK_DIGEST_32);
        QuorumFp4Transcript memory t;
        require(_l1Transcript(proof[561:14857], m, _statementWords(proof[:112]), state, t));
        Common.Challenges memory c;
        require(_compactTranscript(p, sh, state, c));
        Merkle.Level[5] memory levels;
        require(Fri.authenticate(p, c, levels));
        joint = levels[1].start;
        digest = keccak256(abi.encodePacked(c.alpha, c.z, c.rho, c.linear, c.eta, c.beta, c.draws));
        for (uint256 i = 1; i < 5; ++i) {
            digest = keccak256(abi.encodePacked(digest, uint32(levels[i].start)));
        }
        digest = keccak256(abi.encodePacked(digest, uint32(p.length)));
        require(Fri.verify(p, c), "positive control");
        // A beta is derived, never serialized. Change it after transcript replay.
        for (uint256 i; i < 3; ++i) {
            c.beta[i] ^= 1;
            require(!Fri.verify(p, c), "wrong beta");
            c.beta[i] ^= 1;
        }
    }

    function workAndQueries() external pure returns (uint256[] memory) {
        K384.State memory state = K384.prefix(V.L2_PREFIX);
        require(K384.validNonce(state, 7449395, 24) && !_validWork(state, 7449395));
        require(_validWork(state, 38202934));
        K384.absorb(state, abi.encodePacked(uint64(38202934)));
        return _compactDraw(state);
    }
}

contract QuorumCompact128V2VerifierTest is QuorumTestBase {
    string private constant C64 = "quorum/vectors/quorum/fp4-compact128-v2-c64-test.bin";
    string private constant C128 = "quorum/vectors/quorum/fp4-compact128-v2-c128-test.bin";
    uint256 private constant OUTER = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES + Wire.CONTEXT_BYTES;
    uint256 private constant P = 0xffffffff00000001;
    Verifier private immutable verifier;
    address private immutable transcript;
    CompactV2Probe private immutable probe;
    event log_named_uint(string key, uint256 value);

    constructor() {
        transcript = _deploy("QuorumCompact128V2TranscriptAndFri");
        verifier = Verifier(_deploy("QuorumCompact128V2RecursiveVerifier", _helpers(transcript)));
        probe = CompactV2Probe(_deployArtifact("QuorumCompact128V2Verifier.t.sol:CompactV2Probe", ""));
    }

    function _helpers(address t) private returns (bytes memory) {
        return abi.encode(
            t,
            _deploy("QuorumFp4WrapBinding"),
            _deploy("QuorumFp4WrapAirEval"),
            _deploy("QuorumFp4RecAirEval"),
            _deploy("QuorumFp4FoldEval"),
            _deploy("QuorumFp4WindowEval")
        );
    }

    function _hash(bytes memory proof) private pure returns (bytes32) {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        return keccak256(abi.encodePacked(Wire.PROGRAM_ID, root, lo, digest, policy));
    }

    function _policy(uint256 cap, uint256 epoch) private pure returns (uint256) {
        return (uint256(0x01000700 | cap) << 224) | (1 << 160) | (epoch << 96);
    }

    // Production keys and geometry, deterministic Rust witnesses with repeated inactive groups.
    function testGasC64() public {
        _gas(C64, 64, 0x80562a21d09d8eebc76e68a5432ec4f4d62e7fa39a5bdb2295092d3c607cfaa6);
    }

    function testGasC128() public {
        _gas(C128, 128, 0x0a80561bbc0397d0e4e1ddf1efff0f51d9ac9717e25c4ab28c297d109214c15d);
    }

    function _gas(string memory path, uint256 cap, bytes32 expected) private {
        bytes memory proof = vm.readFileBinary(path);
        require(keccak256(proof) == expected && proof.length <= 123033, "Rust fixture");
        bytes32 sh = _hash(proof);
        uint256 policy = _policy(cap, 1);
        require(verifier.verifyQuorumProof(sh, policy, proof), "full verifier");
        (, uint64 used,,,) = vm.lastCallGas();
        bytes memory input = abi.encodeCall(verifier.verifyQuorumProof, (sh, policy, proof));
        uint256 nonzero;
        assembly ("memory-safe") {
            let end := add(add(input, 32), mload(input))
            for { let ptr := add(input, 32) } lt(ptr, end) { ptr := add(ptr, 1) } {
                if byte(0, mload(ptr)) { nonzero := add(nonzero, 1) }
            }
        }
        uint256 units = input.length + 3 * nonzero;
        uint256 regular = used + 4 * units;
        uint256 floor = 10 * units;
        uint256 total = 21000 + (regular > floor ? regular : floor);
        emit log_named_uint("production geometry, repeated inactive groups, capacity", cap);
        emit log_named_uint("wire", proof.length);
        emit log_named_uint("verifyQuorumProof", used);
        emit log_named_uint("calldata", input.length);
        emit log_named_uint("zeros", input.length - nonzero);
        emit log_named_uint("nonzeros", nonzero);
        emit log_named_uint("tokens", units);
        emit log_named_uint("floor incl intrinsic", floor + 21000);
        emit log_named_uint("EIP-7623 total", total);
        emit log_named_uint("all nonzero sensitivity", 21000 + used + 16 * input.length);
        require(total <= 16770000, "direct gas target");
    }

    function testProgramAndLegacySeparation() public {
        require(verifier.PROGRAM_ID() == keccak256("glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320"));
        bytes memory proof = vm.readFileBinary(C64);
        bytes32 sh = _hash(proof);
        uint256 policy = _policy(64, 1);
        require(!verifier.verifyQuorumProof(sh ^ bytes32(uint256(1)), policy, proof));
        require(!verifier.verifyQuorumProof(sh, _policy(128, 1), proof));
        proof[112] = 0x90;
        require(!verifier.verifyQuorumProof(sh, policy, proof));
        proof[112] = 0xb0;
        _cross(
            "QuorumCompact128RecursiveVerifier",
            _helpers(_deploy("QuorumCompact128TranscriptAndFri")),
            "fp4-compact128",
            proof
        );
        _cross("QuorumFp4RecursiveVerifier", _helpers(_deploy("QuorumFp4TranscriptAndFri")), "fp4", proof);
        _cross("QuorumSingleL2RecursiveVerifier", abi.encode(_deploy("QuorumSingleL2AirEval")), "fp4-single-l2", proof);
        proof = vm.readFileBinary(C128);
        require(!verifier.verifyQuorumProof(_hash(proof), policy, proof));
    }

    function _cross(string memory name, bytes memory args, string memory profile, bytes memory proof) private {
        address old = _deploy(name, args);
        bytes memory input = abi.encodeCall(verifier.verifyQuorumProof, (_hash(proof), _policy(64, 1), proof));
        require(!abi.decode(_staticResult(old, input, 32), (bool)));
        bytes memory other = vm.readFileBinary(string.concat("quorum/vectors/quorum/", profile, "-c16-test.bin"));
        require(!verifier.verifyQuorumProof(_hash(other), POLICY, other));
    }

    function testPinnedHelpers() public {
        bytes memory init = bytes.concat(
            vm.getCode("QuorumCompact128V2RecursiveVerifier.sol:QuorumCompact128V2RecursiveVerifier"),
            _helpers(_deploy("QuorumCompact128TranscriptAndFri"))
        );
        address deployed;
        bytes4 reason;
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
            if eq(returndatasize(), 4) {
                returndatacopy(0, 0, 4)
                reason := mload(0)
            }
        }
        require(deployed == address(0) && reason == Verifier.InvalidHelper.selector);
        bytes memory proof = vm.readFileBinary(C64);
        vm.etch(transcript, hex"00");
        require(!verifier.verifyQuorumProof(_hash(proof), _policy(64, 1), proof));
    }

    function parse(bytes calldata proof) external pure returns (uint256 m) {
        (m,) = Wire.parse(_hash(proof), uint256(bytes32(proof[80:112])), proof);
    }

    // Recompute both hashes so a domain or policy failure is isolated from digest checks.
    function _action(uint8 tag, uint256 cap, uint256 next, bytes32 program) private pure returns (bytes memory) {
        uint256 policy = _policy(cap, 1);
        bytes32 kind = tag == 0xb0 ? Wire.ACTION_TAG : tag == 0xb1 ? Wire.CANCEL_TAG : Wire.ROTATE_TAG;
        bytes memory action = abi.encode(kind, uint256(1), address(17), program, ROOT, LO, policy, uint256(0));
        if (tag == 0xb0) action = bytes.concat(action, abi.encode(address(34), 0, 0, 0, 0, 2));
        if (tag == 0xb1) action = bytes.concat(action, abi.encode(uint256(2)));
        if (tag == 0xb2) action = bytes.concat(action, abi.encode(ROOT, LO, next, 1, 2));
        return abi.encodePacked(
            ROOT, LO, keccak256(action), policy, tag, action, new bytes(Wire.CONTEXT_BYTES + V.HEADER_BYTES)
        );
    }

    function testActionPolicies() public view {
        for (uint256 cap = 64; cap <= 128; cap *= 2) {
            for (uint8 tag = 0xb0; tag <= 0xb2; ++tag) {
                uint256 next = _policy(192 - cap, 2);
                require(this.parse(_action(tag, cap, next, V.PROGRAM_ID)) == cap / 4);
                require(this.parse(_action(tag, 16, next, V.PROGRAM_ID)) == 0, "C16 old");
                require(this.parse(_action(tag, cap, next, bytes32(0))) == 0, "program");
            }
            require(this.parse(_action(0xb2, cap, _policy(16, 2), V.PROGRAM_ID)) == 0, "C16 next");
            require(this.parse(_action(0xb2, cap, _policy(cap, 1), V.PROGRAM_ID)) == 0, "stale epoch");
        }
    }

    function testProjectedRowsMerge() public pure {
        uint256[] memory draws = new uint256[](4);
        draws[0] = 3 + (1 << 23);
        draws[1] = 1;
        draws[2] = 3;
        draws[3] = 1 + (1 << 18);
        Merkle.Level memory l = Common.positions(draws, 1 << 26, 680, 0, true);
        require(l.count == 4 && l.ids[0] == 32768 && l.ids[3] == 3 * 32768 + 4096);
        l = Common.positions(draws, 1 << 23, 256, 0, false);
        require(l.count == 3 && Common.index(l, draws[0], false) == Common.index(l, draws[2], false));
        l = Common.positions(draws, 1 << 18, 128, 0, false);
        require(l.count == 2 && l.ids[0] == 1 && l.ids[1] == 3);
    }

    function testProductionGrindAndDraws() public view {
        uint256[] memory draws = probe.workAndQueries();
        uint256[19] memory expected = [
            uint256(61439949),
            54678516,
            47839916,
            4029118,
            24677211,
            30651404,
            2376203,
            9376859,
            16642221,
            35130231,
            40109321,
            61247583,
            6906058,
            47419782,
            37244786,
            57820278,
            51535185,
            52657912,
            31458078
        ];
        require(draws.length == 19 && keccak256(abi.encodePacked(draws)) == keccak256(abi.encodePacked(expected)));
    }

    function testReplayAndMutationsC64() public view {
        _mutate(C64, 64, 0xaaeb174d93c7d87ed47100303ed9059c48760c667c967d35cd138cd28df7f80c);
    }

    function testReplayAndMutationsC128() public view {
        _mutate(C128, 128, 0x8b1dcf4f1db020cb1d1e1e8c039d111e31cc0514491c46d19762f43d23d4b34b);
    }

    function _mutate(string memory path, uint256 cap, bytes32 expected) private view {
        bytes memory proof = vm.readFileBinary(path);
        bytes32 sh = _hash(proof);
        uint256 policy = _policy(cap, 1);
        (bytes32 digest, uint256 joint) = probe.replay(sh, cap / 4, proof);
        require(digest == expected, "Rust challenges, draws and tree ends");
        uint256[10] memory offsets = [
            OUTER,
            OUTER + 79,
            OUTER + V.FRI_START,
            OUTER + V.FRI_START + 40,
            OUTER + V.FINAL_START - 1,
            OUTER + V.NONCE - 1,
            OUTER + V.HEADER_BYTES - 1,
            OUTER + joint + 256, // mask
            OUTER + joint - 1,
            proof.length - 1 // main and final siblings
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyQuorumProof(sh, policy, proof), "corruption");
            proof[offsets[i]] ^= 0x01;
        }
        require(!verifier.verifyQuorumProof(sh, policy, bytes.concat(proof, hex"00")), "trailing");
        uint256 length = proof.length;
        uint256[10] memory cuts = [
            OUTER,
            OUTER + 40,
            OUTER + V.OOD_START,
            OUTER + V.FRI_START,
            OUTER + V.FINAL_START,
            OUTER + V.NONCE,
            OUTER + V.HEADER_BYTES,
            OUTER + V.HEADER_BYTES + V.QUERIES * 680 + 40, // first main sibling
            OUTER + joint,
            length
        ];
        for (uint256 i; i < cuts.length; ++i) {
            uint256 short = cuts[i] - 1;
            assembly ("memory-safe") { mstore(proof, short) }
            require(!verifier.verifyQuorumProof(sh, policy, proof), "truncated");
        }
        assembly ("memory-safe") { mstore(proof, length) }
        uint256[5] memory limbs =
            [uint256(561), OUTER + V.OOD_START, OUTER + V.NONCE - 8, OUTER + V.HEADER_BYTES, OUTER + joint + 280];
        for (uint256 i; i < limbs.length; ++i) {
            uint256 at = limbs[i];
            uint256 saved;
            assembly ("memory-safe") {
                let ptr := add(add(proof, 32), at)
                saved := mload(ptr)
                mstore(ptr, or(shl(192, P), shr(64, shl(64, saved))))
            }
            require(!verifier.verifyQuorumProof(sh, policy, proof), "noncanonical");
            assembly ("memory-safe") { mstore(add(add(proof, 32), at), saved) }
        }
    }

    function testRustFold8AndFold4EveryLane() public view {
        bytes32 digest;
        for (uint256 k = 8; k >= 4; k /= 2) {
            for (uint256 n; n < k + 6; ++n) {
                bytes memory row;
                for (uint256 i; i < k; ++i) {
                    uint256 y;
                    if (n == 1) y = (P - 1) * (type(uint256).max / type(uint64).max);
                    if (n >= 2 && n < k + 2 && n == i + 2) y = F.fromBase(1);
                    if (n >= k + 2) y = uint256(keccak256(abi.encodePacked(uint32(n * 8 + i))));
                    row = abi.encodePacked(row, y);
                }
                digest = this.foldRow(row, uint256(keccak256(abi.encodePacked(uint32(n)))), digest);
            }
        }
        require(digest == 0xea8a0979e91cda01e81641cf8eb044c2670372ca325fd05febeca890d16e5254, "Rust inverse FFT");
    }

    function foldRow(bytes calldata row, uint256 beta, bytes32 digest) external pure returns (bytes32) {
        uint256 k = row.length / 32;
        Merkle.Level memory level = Merkle.Level(new uint256[](1), 1, 0, 1, row.length);
        uint256[8] memory roots;
        roots[0] = 1;
        for (uint256 i = 1; i < 8; ++i) {
            roots[i] = mulmod(roots[i - 1], V.ROOT_3, P);
        }
        for (uint256 lane; lane < k; ++lane) {
            uint256 x = mulmod(7, roots[lane * (8 / k)], P);
            (, uint256 inv) = F.fpInv(x);
            Fri.Point memory point = Fri.Point(x, inv, F.load(row, 32 * lane));
            require(Fri.round(row, point, level, lane, beta, roots));
            digest = keccak256(abi.encodePacked(digest, point.value, uint64(point.x), uint64(point.inv)));
        }
        return digest;
    }
}
