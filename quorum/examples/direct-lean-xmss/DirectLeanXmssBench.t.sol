// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {DirectLeanXmssQuorumErc8569Verifier} from "./DirectLeanXmssQuorumErc8569Verifier.sol";
import {DirectLeanXmssVerifier, IDirectLeanXmssVerifier} from "./DirectLeanXmssVerifier.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";

interface LeanVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function getEvmVersion() external pure returns (string memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @dev Fast test double for structural ERC-8569 quorum tests. Binds height, full 56-byte key, digest and tail.
contract LeanXmssStub is IDirectLeanXmssVerifier {
    function verify(uint8 height, bytes calldata pk, bytes32 message, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (height != 32 || pk.length != 56 || sig.length != 2524) return false;
        return bytes32(sig[:32]) == keccak256(abi.encode(height, pk, message, keccak256(sig[32:])));
    }
}

abstract contract DirectLeanXmssCommon {
    LeanVm internal constant vm = LeanVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant FIXTURES = "quorum/examples/direct-lean-xmss/fixtures/";
    uint256 internal constant EIP7825_CAP = 16_777_216;
    uint256 internal constant P = 0xffffffff00000001;
    uint256 internal constant PK_BYTES = 56;
    uint256 internal constant SIG32_BYTES = 2524;
    uint256 internal constant SIG10_BYTES = 1820;
    uint256 internal constant SIGNATURE_OFFSET = 281;
    uint256 internal constant RECORD_BYTES = 2805;
    uint256 internal constant PROOF_HEADER_BYTES = 32;
    bytes32 internal constant ACTION_HASH = keccak256("example action hash");

    bytes32 internal constant KAT_KECCAK = 0x9c9c6c5f9ed75b89833e1b0ba2fb8193ccc57341ee7b50b936d491979402bfc6;
    bytes32 internal constant QUORUM_KECCAK = 0x259af9ed70c4d094510fbc6bd30ddbac9051f29396ef479046cca350a54e26c6;

    event log_named_string(string key, string value);
    event log_named_uint(string key, uint256 value);
    event log_named_bytes32(string key, bytes32 value);

    /// @dev The preceding STATICCALL measures execution only. Price its full ABI input as a direct transaction.
    function _report(string memory name, bytes memory input) internal {
        (, uint64 execution,,,) = vm.lastCallGas();
        uint256 tokens = input.length;
        for (uint256 i; i < input.length; ++i) {
            if (input[i] != 0) tokens += 3;
        }
        uint256 standard = execution + 4 * tokens;
        uint256 floorGas = 10 * tokens;
        uint256 txGas = 21_000 + (standard > floorGas ? standard : floorGas);
        emit log_named_string("fork", vm.getEvmVersion());
        emit log_named_uint(string.concat(name, " execution gas"), execution);
        emit log_named_uint(string.concat(name, " calldata bytes"), input.length);
        emit log_named_uint(string.concat(name, " EIP-7623 tokens"), tokens);
        emit log_named_uint(string.concat(name, " EIP-7623 transaction gas"), txGas);
        require(txGas <= EIP7825_CAP, "EIP-7825 cap");
    }

    function _slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory part) {
        require(start + length <= data.length, "slice bounds");
        part = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(part, 32), add(add(data, 32), start), length)
        }
    }

    function _writeU64(bytes memory data, uint256 offset, uint64 value) internal pure {
        require(offset + 8 <= data.length, "u64 bounds");
        for (uint256 i; i < 8; ++i) {
            data[offset + i] = bytes1(uint8(value >> (56 - 8 * i)));
        }
    }

    function _readU64(bytes memory data, uint256 offset) internal pure returns (uint64 value) {
        require(offset + 8 <= data.length, "u64 bounds");
        for (uint256 i; i < 8; ++i) {
            value = (value << 8) | uint8(data[offset + i]);
        }
    }

    function _writeU32(bytes memory data, uint256 offset, uint32 value) internal pure {
        require(offset + 4 <= data.length, "u32 bounds");
        for (uint256 i; i < 4; ++i) {
            data[offset + i] = bytes1(uint8(value >> (24 - 8 * i)));
        }
    }
}

/// @notice Direct `GoldilocksPoseidon2W12` KATs (`H = 32` and `H = 10`), negative suite, and 1-sig gas probe.
contract DirectLeanXmssVerifierTest is DirectLeanXmssCommon {
    DirectLeanXmssVerifier private verifier;

    function setUp() public {
        verifier = new DirectLeanXmssVerifier();
    }

    function _katBytes() private view returns (bytes memory kat) {
        kat = vm.readFileBinary(string.concat(FIXTURES, "kat.bin"));
        require(kat.length == 8248 && keccak256(kat) == KAT_KECCAK, "unexpected kat.bin");
    }

    function _loadKat32() private view returns (bytes memory pk, bytes32 message, bytes memory sig) {
        bytes memory kat = _katBytes();
        pk = _slice(kat, 0, PK_BYTES);
        message = bytes32(_slice(kat, 56, 32));
        sig = _slice(kat, 88, SIG32_BYTES);
    }

    function _loadKat10() private view returns (bytes memory pk, bytes32 message, bytes memory sig) {
        bytes memory kat = _katBytes();
        pk = _slice(kat, 2612, PK_BYTES);
        message = bytes32(_slice(kat, 2668, 32));
        sig = _slice(kat, 2700, SIG10_BYTES);
    }

    function _loadBadSum10()
        private
        view
        returns (bytes memory pk, bytes32 message, bytes memory sig199, bytes memory sig201)
    {
        bytes memory kat = _katBytes();
        pk = _slice(kat, 4520, PK_BYTES);
        message = bytes32(_slice(kat, 4576, 32));
        sig199 = _slice(kat, 4608, SIG10_BYTES);
        sig201 = _slice(kat, 6428, SIG10_BYTES);
    }

    function testConstantsAndRuntimeInvariants() public {
        require(verifier.GOLDILOCKS_PRIME() == P, "prime");
        require(verifier.PUBLIC_KEY_BYTES() == PK_BYTES, "pk bytes");
        require(verifier.DIMENSION() == 46 && verifier.BASE() == 8, "wots shape");
        require(verifier.TARGET_SUM() == 200 && verifier.VERIFIER_STEPS() == 122, "target sum");
        require(verifier.MAX_HEIGHT() == 32, "max height");
        require(verifier.signatureBytes(0) == 0 && verifier.signatureBytes(33) == 0, "invalid heights");
        require(verifier.signatureBytes(10) == SIG10_BYTES && verifier.signatureBytes(32) == SIG32_BYTES, "sig sizes");

        bytes memory runtime = address(verifier).code;
        require(runtime.length > 0 && runtime.length <= 24_576, "EIP-170 runtime size");
        // Walk instructions skipping PUSH1..PUSH32 immediates: assert 0 CLZ (0x1e), 0 SLOAD (0x54), 0 SSTORE (0x55).
        for (uint256 pc; pc < runtime.length;) {
            uint8 op = uint8(runtime[pc]);
            require(op != 0x1e, "CLZ forbidden");
            require(op != 0x54 && op != 0x55, "storage forbidden");
            pc += 1 + (op >= 0x60 && op <= 0x7f ? uint256(op - 0x5f) : 0);
        }
        emit log_named_uint("DirectLeanXmssVerifier runtime bytes", runtime.length);
        emit log_named_bytes32("DirectLeanXmssVerifier runtime codehash", address(verifier).codehash);
    }

    function testRealRustKatH10() public {
        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        bool valid = verifier.verify(10, pk10, msg10, sig10);
        require(valid, "H=10 KAT rejected");
        _report(
            "DirectLeanXmssVerifier verify(H=10) 1-sig",
            abi.encodeCall(IDirectLeanXmssVerifier.verify, (10, pk10, msg10, sig10))
        );
    }

    function testBenchDirect1SigH32() public {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        bool valid = verifier.verify(32, pk32, msg32, sig32);
        require(valid, "H=32 KAT rejected");
        _report(
            "DirectLeanXmssVerifier verify(H=32) 1-sig",
            abi.encodeCall(IDirectLeanXmssVerifier.verify, (32, pk32, msg32, sig32))
        );
    }

    function testRejectsWrongMessageAcrossAllFiveChunks() public view {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        uint8[7] memory bytePositions = [0, 6, 7, 14, 21, 28, 31];
        for (uint256 i; i < bytePositions.length; ++i) {
            bytes32 mask = bytes32(uint256(0x80) << (8 * (31 - uint256(bytePositions[i]))));
            require(!verifier.verify(32, pk32, msg32 ^ mask, sig32), "H=32 wrong msg");
            require(!verifier.verify(10, pk10, msg10 ^ mask, sig10), "H=10 wrong msg");
        }
    }

    function testRejectsWrongAndOutOfRangeEpochs() public view {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        sig32[3] ^= 0x01;
        require(!verifier.verify(32, pk32, msg32, sig32), "H=32 flipped epoch");
        sig32[3] ^= 0x01;
        require(verifier.verify(32, pk32, msg32, sig32), "H=32 restored");

        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        // Epoch 0x02a4 != 0x02a5 (in range, wrong leaf).
        _writeU32(sig10, 0, 0x02a4);
        require(!verifier.verify(10, pk10, msg10, sig10), "H=10 wrong epoch");
        // Out-of-range epochs >= 2^10 = 1024.
        _writeU32(sig10, 0, 1024);
        require(!verifier.verify(10, pk10, msg10, sig10), "H=10 epoch == 2^10");
        _writeU32(sig10, 0, type(uint32).max);
        require(!verifier.verify(10, pk10, msg10, sig10), "H=10 epoch == u32::MAX");
        _writeU32(sig10, 0, 0x02a5);
        require(verifier.verify(10, pk10, msg10, sig10), "H=10 restored");
    }

    function testRejectsTamperedWotsElements() public view {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        uint256[3] memory chains = [uint256(0), 23, 45];
        for (uint256 i; i < chains.length; ++i) {
            uint256 byteAt = 28 + 32 * chains[i] + 31;
            sig32[byteAt] ^= 0x01;
            require(!verifier.verify(32, pk32, msg32, sig32), "H=32 tampered chain");
            sig32[byteAt] ^= 0x01;

            sig10[byteAt] ^= 0x01;
            require(!verifier.verify(10, pk10, msg10, sig10), "H=10 tampered chain");
            sig10[byteAt] ^= 0x01;
        }
        require(verifier.verify(32, pk32, msg32, sig32) && verifier.verify(10, pk10, msg10, sig10), "restored");
    }

    function testRejectsTamperedMerklePath() public view {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        uint256[3] memory levels32 = [uint256(0), 15, 31];
        for (uint256 i; i < levels32.length; ++i) {
            uint256 byteAt = 1500 + 32 * levels32[i] + 31;
            sig32[byteAt] ^= 0x01;
            require(!verifier.verify(32, pk32, msg32, sig32), "H=32 tampered path");
            sig32[byteAt] ^= 0x01;
        }

        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        uint256[3] memory levels10 = [uint256(0), 5, 9];
        for (uint256 i; i < levels10.length; ++i) {
            uint256 byteAt = 1500 + 32 * levels10[i] + 31;
            sig10[byteAt] ^= 0x01;
            require(!verifier.verify(10, pk10, msg10, sig10), "H=10 tampered path");
            sig10[byteAt] ^= 0x01;
        }
    }

    function testRejectsWrongTargetSumAblationVectors() public view {
        (bytes memory badPk10, bytes32 badMsg10, bytes memory sig10Sum199, bytes memory sig10Sum201) = _loadBadSum10();
        // Both signatures have canonical limbs and genuine WOTS chains climbing to badPk10.root;
        // only digitSum == 200 rejects them.
        require(!verifier.verify(10, badPk10, badMsg10, sig10Sum199), "digitSum == 199 accepted");
        require(!verifier.verify(10, badPk10, badMsg10, sig10Sum201), "digitSum == 201 accepted");
    }

    function testRejectsNonCanonicalGoldilocksLimbs() public view {
        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        uint64[2] memory invalid = [uint64(P), type(uint64).max];

        // All 7 limbs of pk (4 root limbs + 3 parameter limbs).
        for (uint256 limb; limb < 7; ++limb) {
            uint256 off = 8 * limb;
            uint64 saved = _readU64(pk10, off);
            for (uint256 j; j < invalid.length; ++j) {
                _writeU64(pk10, off, invalid[j]);
                require(!verifier.verify(10, pk10, msg10, sig10), "noncanonical pk limb");
            }
            _writeU64(pk10, off, saved);
        }
        require(verifier.verify(10, pk10, msg10, sig10), "pk restored");

        // Randomness (3 limbs), WOTS chains (first, middle, last limb), and Merkle path (first, last limb).
        uint256[8] memory sigOffsets = [uint256(4), 12, 20, 28, 764, 1492, 1500, SIG10_BYTES - 8];
        for (uint256 i; i < sigOffsets.length; ++i) {
            uint256 off = sigOffsets[i];
            uint64 saved = _readU64(sig10, off);
            for (uint256 j; j < invalid.length; ++j) {
                _writeU64(sig10, off, invalid[j]);
                require(!verifier.verify(10, pk10, msg10, sig10), "noncanonical sig limb");
            }
            _writeU64(sig10, off, saved);
        }
        require(verifier.verify(10, pk10, msg10, sig10), "sig restored");
    }

    function testRejectsBadHeightsAndLengths() public view {
        (bytes memory pk32, bytes32 msg32, bytes memory sig32) = _loadKat32();
        (bytes memory pk10, bytes32 msg10, bytes memory sig10) = _loadKat10();
        require(!verifier.verify(0, pk32, msg32, sig32), "height 0");
        require(!verifier.verify(33, pk32, msg32, sig32), "height 33");
        require(!verifier.verify(255, pk32, msg32, sig32), "height 255");
        require(!verifier.verify(10, pk32, msg32, sig32), "H=32 sig at H=10");
        require(!verifier.verify(32, pk10, msg10, sig10), "H=10 sig at H=32");
        require(!verifier.verify(32, "", msg32, sig32), "empty pk");
        require(!verifier.verify(32, _slice(pk32, 0, 55), msg32, sig32), "short pk");
        require(!verifier.verify(32, bytes.concat(pk32, hex"00"), msg32, sig32), "long pk");
        require(!verifier.verify(32, pk32, msg32, ""), "empty sig");
        require(!verifier.verify(32, pk32, msg32, _slice(sig32, 0, SIG32_BYTES - 1)), "short sig32");
        require(!verifier.verify(32, pk32, msg32, bytes.concat(sig32, hex"00")), "long sig32");
        require(!verifier.verify(10, pk10, msg10, _slice(sig10, 0, SIG10_BYTES - 1)), "short sig10");
        require(!verifier.verify(10, pk10, msg10, bytes.concat(sig10, hex"00")), "long sig10");
    }
}

/// @notice Structural and adversarial ERC-8569 `IQuorumVerifier` (`0xcf61b5e4`) tests using `LeanXmssStub`.
contract DirectLeanXmssQuorumTest is DirectLeanXmssCommon {
    uint256 private constant MEMBERS = 4;
    DirectLeanXmssQuorumErc8569Verifier private quorum;
    bytes32[256] private tree;

    function setUp() public {
        quorum = new DirectLeanXmssQuorumErc8569Verifier(new LeanXmssStub());
        for (uint256 i; i < MEMBERS; ++i) {
            tree[128 + i] = _leaf(_key(i));
        }
        _buildTree();
    }

    function _leaf(bytes memory key) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), key));
    }

    function _buildTree() private {
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
    }

    function _policy(uint256 k) private pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _path(uint256 index) private view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _digest(bytes32 root, uint256 policy, bytes32 actionHash) private pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("glaux.quorum.direct.leanxmss.action.v1"), root, policy, actionHash));
    }

    function _key(uint256 i) private pure returns (bytes memory) {
        // 56-byte keys differing only in the last 8 bytes to catch accidental truncation.
        return abi.encodePacked(keccak256("lean-xmss key prefix"), uint128(0x01020304), uint64(i));
    }

    function _record(uint256 index, bytes memory key, bytes32 digest) private view returns (bytes memory) {
        bytes memory tail = new bytes(SIG32_BYTES - 32);
        bytes32 head = keccak256(abi.encode(uint8(32), key, digest, keccak256(tail)));
        return abi.encodePacked(uint8(index), key, _path(index), head, tail);
    }

    function _record(uint256 index, uint256 k) private view returns (bytes memory) {
        return _record(index, _key(index), _digest(tree[1], _policy(k), ACTION_HASH));
    }

    function _records(uint256 k, bytes32 digest) private view returns (bytes memory records) {
        for (uint256 i; i < k; ++i) {
            records = bytes.concat(records, _record(i, _key(i), digest));
        }
    }

    function _records(uint256 k) private view returns (bytes memory) {
        return _records(k, _digest(tree[1], _policy(k), ACTION_HASH));
    }

    function _verifyPolicy(uint256 policy, bytes memory records) private view returns (bool) {
        return quorum.verifyQuorum(
            tree[1], _digest(tree[1], policy, ACTION_HASH), policy, abi.encodePacked(ACTION_HASH, records)
        );
    }

    function _verify(uint256 k, bytes memory records) private view returns (bool) {
        return _verifyPolicy(_policy(k), records);
    }

    function testInterfaceAndProofLayout() public {
        require(IQuorumVerifier.verifyQuorum.selector == bytes4(0xcf61b5e4), "selector");
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "interface ID");
        require(quorum.supportsInterface(0xcf61b5e4), "IQuorumVerifier");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "IERC165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(quorum.TREE_HEIGHT() == 32, "tree height");
        require(quorum.PUBLIC_KEY_BYTES() == PK_BYTES && quorum.SIGNATURE_BYTES() == SIG32_BYTES, "field sizes");
        require(quorum.MAX_THRESHOLD() == MEMBERS && quorum.ROSTER_SIZE() == 128, "limits");
        require(quorum.SIGNATURE_OFFSET() == SIGNATURE_OFFSET && quorum.RECORD_BYTES() == RECORD_BYTES, "layout");
        require(quorum.actionDigestFor(tree[1], _policy(2), ACTION_HASH) == _digest(tree[1], _policy(2), ACTION_HASH));
        uint256 runtimeSize = address(quorum).code.length;
        require(runtimeSize > 0 && runtimeSize <= 24_576, "wrapper runtime size");
        emit log_named_uint("DirectLeanXmssQuorumErc8569Verifier runtime bytes", runtimeSize);
        emit log_named_bytes32("DirectLeanXmssQuorumErc8569Verifier runtime codehash", address(quorum).codehash);
    }

    function testConstructorRejectsEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(quorum));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new DirectLeanXmssQuorumErc8569Verifier(IDirectLeanXmssVerifier(targets[i]));
        }
        address target = targets[0];
        vm.etch(target, abi.encodePacked(hex"00ef01", address(quorum)));
        new DirectLeanXmssQuorumErc8569Verifier(IDirectLeanXmssVerifier(target));
    }

    function testAcceptsAllFourThresholdsAndSparseIndices() public {
        for (uint256 k = 1; k <= MEMBERS; ++k) {
            bytes memory proof = _records(k);
            require(proof.length == k * RECORD_BYTES, "proof length");
            require(_verify(k, proof), "valid quorum rejected");
        }
        tree[128 + 11] = _leaf(_key(11));
        tree[255] = _leaf(_key(127));
        _buildTree();
        require(_verify(3, bytes.concat(_record(1, 3), _record(11, 3), _record(127, 3))), "sparse signers");
    }

    function testRejectsBadLastPathBeforeCallingVerifier() public {
        bytes memory records = _records(3);
        records[2 * RECORD_BYTES + 1 + PK_BYTES] ^= 0x01;
        vm.expectCall(address(quorum.verifier()), abi.encodePacked(IDirectLeanXmssVerifier.verify.selector), 0);
        require(!_verify(3, records), "invalid last path");
    }

    function testRejectsDuplicateUnorderedAliasedAndTwiceEnrolledSigners() public {
        require(!_verify(2, bytes.concat(_record(2, 2), _record(2, 2))), "duplicate signer");
        require(!_verify(2, bytes.concat(_record(3, 2), _record(2, 2))), "descending signers");
        require(!_verify(3, bytes.concat(_record(0, 3), _record(1, 3), _record(0, 3))), "repeated first signer");

        bytes memory aliased = _record(0, 1);
        require(_verify(1, aliased), "index zero control");
        aliased[0] = 0x80;
        require(!_verify(1, aliased), "aliased index >= 128");

        tree[128 + MEMBERS] = _leaf(_key(0));
        _buildTree();
        bytes memory secondEnrollment = _record(MEMBERS, _key(0), _digest(tree[1], _policy(2), ACTION_HASH));
        require(!_verify(2, bytes.concat(_record(0, 2), secondEnrollment)), "same key enrolled twice");
    }

    function testRejectsWrongStatementThresholdPolicyAndLength() public {
        require(!_verify(0, ""), "zero threshold");
        tree[128 + MEMBERS] = _leaf(_key(MEMBERS));
        _buildTree();
        require(!_verify(5, _records(5)), "threshold above four");

        uint256 policy = _policy(2);
        uint256[5] memory unsupported =
            [policy | (uint256(1) << 240), policy ^ (uint256(3) << 248), policy ^ (uint256(1) << 96), policy | 1, 2];
        for (uint256 i; i < unsupported.length; ++i) {
            uint256 invalid = unsupported[i];
            require(!_verifyPolicy(invalid, _records(2, _digest(tree[1], invalid, ACTION_HASH))), "unsupported policy");
        }

        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(2));
        bytes32 root = tree[1];
        bytes32 digest = _digest(root, policy, ACTION_HASH);
        require(!quorum.verifyQuorum(root ^ bytes32(uint256(1)), digest, policy, proof), "wrong root");
        require(!quorum.verifyQuorum(root, digest ^ bytes32(uint256(1)), policy, proof), "wrong digest");
        require(!_verify(2, bytes.concat(_records(2), hex"00")), "trailing byte");
        require(!quorum.verifyQuorum(root, digest, policy, _records(2)), "missing header");
    }

    function testVerifierFailureModesPinAndDelegationGuards() public {
        require(_verifyWith(hex"600160005260206000f3"), "always-true control");
        require(!_verifyWith(hex"60006000fd"), "revert");
        require(!_verifyWith(hex"600160005260206000fd"), "revert carrying true");
        require(!_verifyWith(hex"00"), "empty return data");
        require(!_verifyWith(hex"60016000526001601ff3"), "one byte");
        require(!_verifyWith(hex"600260005260206000f3"), "noncanonical bool");
        require(!_verifyWith(hex"600160005260406000f3"), "extra word");

        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectLeanXmssQuorumErc8569Verifier delegated = DirectLeanXmssQuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches verifier");
        bytes32 digest = _digest(tree[1], _policy(1), ACTION_HASH);
        require(!delegated.verifyQuorum(tree[1], digest, _policy(1), abi.encodePacked(ACTION_HASH, _records(1))));

        vm.etch(address(quorum.verifier()), hex"600160005260206000f3");
        require(!_verify(1, _records(1)), "codehash pin");
    }

    function _verifyWith(bytes memory code) private returns (bool) {
        address target = address(0x3000);
        vm.etch(target, code);
        DirectLeanXmssQuorumErc8569Verifier direct =
            new DirectLeanXmssQuorumErc8569Verifier(IDirectLeanXmssVerifier(target));
        return direct.verifyQuorum(
            tree[1], _digest(tree[1], _policy(1), ACTION_HASH), _policy(1), abi.encodePacked(ACTION_HASH, _records(1))
        );
    }
}

/// @notice End-to-end real `GoldilocksPoseidon2W12` (`H = 32`) ERC-8569 benchmarks (`k = 1` and `k = 2` `2-of-3`).
contract DirectLeanXmssRealQuorumBenchTest is DirectLeanXmssCommon {
    DirectLeanXmssVerifier private verifier;
    DirectLeanXmssQuorumErc8569Verifier private quorum;
    bytes32[256] private tree;

    function setUp() public {
        verifier = new DirectLeanXmssVerifier();
        quorum = new DirectLeanXmssQuorumErc8569Verifier(verifier);
    }

    function _policy(uint256 k) private pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _path(uint256 index) private view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _loadQuorumFixture()
        private
        returns (
            bytes32 root,
            bytes[3] memory keys,
            bytes memory sigK1Key0,
            bytes memory sigK2Key0,
            bytes memory sigK2Key2
        )
    {
        bytes memory raw = vm.readFileBinary(string.concat(FIXTURES, "quorum-2of3.bin"));
        require(raw.length == 7804 && keccak256(raw) == QUORUM_KECCAK, "unexpected quorum-2of3.bin");
        require(bytes32(_slice(raw, 0, 32)) == ACTION_HASH, "fixture actionHash");
        bytes32 expectedRoot = bytes32(_slice(raw, 32, 32));
        for (uint256 i; i < 3; ++i) {
            keys[i] = _slice(raw, 64 + i * PK_BYTES, PK_BYTES);
            tree[128 + i] = keccak256(abi.encodePacked(bytes1(0), keys[i]));
        }
        require(keccak256(keys[0]) != keccak256(keys[1]) && keccak256(keys[0]) != keccak256(keys[2]), "distinct keys");
        require(keccak256(keys[1]) != keccak256(keys[2]), "distinct keys 1-2");
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
        root = tree[1];
        require(root == expectedRoot, "roster root parity");
        sigK1Key0 = _slice(raw, 232, SIG32_BYTES);
        sigK2Key0 = _slice(raw, 2756, SIG32_BYTES);
        sigK2Key2 = _slice(raw, 5280, SIG32_BYTES);
    }

    function testBenchRealQuorum1Of3H32() public {
        (bytes32 root, bytes[3] memory keys, bytes memory sigK1Key0,,) = _loadQuorumFixture();
        uint256 policy = _policy(1);
        bytes32 digest = quorum.actionDigestFor(root, policy, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, uint8(0), keys[0], _path(0), sigK1Key0);
        require(proof.length == PROOF_HEADER_BYTES + RECORD_BYTES, "k=1 proof length");
        bool valid = quorum.verifyQuorum(root, digest, policy, proof);
        require(valid, "real k=1 H=32 quorum rejected");
        _report(
            "DirectLeanXmssQuorum verifyQuorum(H=32, k=1, 1-of-3)",
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (root, digest, policy, proof))
        );
    }

    function testBenchRealQuorum2Of3GlauxCoreH32() public {
        (bytes32 root, bytes[3] memory keys,, bytes memory sigK2Key0, bytes memory sigK2Key2) = _loadQuorumFixture();
        uint256 policy = _policy(2);
        bytes32 digest = quorum.actionDigestFor(root, policy, ACTION_HASH);
        bytes memory proof = abi.encodePacked(
            ACTION_HASH, uint8(0), keys[0], _path(0), sigK2Key0, uint8(2), keys[2], _path(2), sigK2Key2
        );
        require(proof.length == PROOF_HEADER_BYTES + 2 * RECORD_BYTES, "k=2 proof length");
        bool valid = quorum.verifyQuorum(root, digest, policy, proof);
        require(valid, "real k=2 H=32 2-of-3 quorum rejected");
        _report(
            "DirectLeanXmssQuorum verifyQuorum(H=32, k=2, 2-of-3)",
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (root, digest, policy, proof))
        );
    }

    function testRealQuorumRejectsTamperedSignatureAndWrongDigest() public {
        (bytes32 root, bytes[3] memory keys,, bytes memory sigK2Key0, bytes memory sigK2Key2) = _loadQuorumFixture();
        uint256 policy = _policy(2);
        bytes32 digest = quorum.actionDigestFor(root, policy, ACTION_HASH);
        bytes memory proof = abi.encodePacked(
            ACTION_HASH, uint8(0), keys[0], _path(0), sigK2Key0, uint8(2), keys[2], _path(2), sigK2Key2
        );

        uint256 firstSigByte = PROOF_HEADER_BYTES + SIGNATURE_OFFSET;
        uint256 lastSigByte = proof.length - 1;
        proof[firstSigByte] ^= 0x01;
        require(!quorum.verifyQuorum(root, digest, policy, proof), "first sig bit flip");
        proof[firstSigByte] ^= 0x01;

        proof[lastSigByte] ^= 0x01;
        require(!quorum.verifyQuorum(root, digest, policy, proof), "last sig bit flip");
        proof[lastSigByte] ^= 0x01;
        require(quorum.verifyQuorum(root, digest, policy, proof), "restored 2-of-3 proof");

        // Keep header and actionDigest consistent so rejection comes from cryptographic signature check.
        proof[0] ^= 0x01;
        bytes32 changedDigest = quorum.actionDigestFor(root, policy, bytes32(_slice(proof, 0, 32)));
        require(!quorum.verifyQuorum(root, changedDigest, policy, proof), "wrong signed digest");
    }
}
