// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {DirectLeanSphincsQuorumErc8569Verifier} from "../DirectLeanSphincsQuorumErc8569Verifier.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {ILeanSphincsVerifier} from "../ILeanSphincsVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";

interface LeanVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @dev Test double that binds the full key, digest and signature tail. Anyone can compute the head.
contract LeanSphincsStub is ILeanSphincsVerifier {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external pure override returns (bool) {
        if (pk.length != 40 || sig.length != 6772) return false;
        return bytes32(sig[:32]) == keccak256(abi.encode(pk, digest, keccak256(sig[32:])));
    }
}

abstract contract DirectLeanSphincsFixture {
    LeanVm internal constant vm = LeanVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant SIGNATURE_OFFSET = 265;
    uint256 internal constant RECORD_BYTES = 7037;
    uint256 internal constant SIGNATURE_BYTES = 6772;
    uint256 internal constant MEMBERS = 12;
    bytes32 internal constant ACTION_HASH = keccak256("example action hash");
    uint256 internal constant PROOF_HEADER_BYTES = 32;

    DirectLeanSphincsQuorumErc8569Verifier internal quorum;
    bytes32[256] internal tree;

    function _leaf(bytes memory key) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0), key));
    }

    function _buildTree() internal {
        for (uint256 i = 127; i > 0; --i) {
            tree[i] = keccak256(abi.encode(tree[2 * i], tree[2 * i + 1]));
        }
    }

    function _policy(uint256 k) internal pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (uint256(1) << 96);
    }

    function _path(uint256 index) internal view returns (bytes memory path) {
        for (uint256 at = 128 + index; at > 1; at >>= 1) {
            path = abi.encodePacked(path, tree[at ^ 1]);
        }
    }

    function _digest(bytes32 root, uint256 policy, bytes32 actionHash) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("glaux.quorum.direct.leansphincs.action.v1"), root, policy, actionHash));
    }
}

contract DirectLeanSphincsQuorumTest is DirectLeanSphincsFixture {
    function setUp() public {
        quorum = new DirectLeanSphincsQuorumErc8569Verifier(new LeanSphincsStub());
        for (uint256 i; i < MEMBERS; ++i) {
            tree[128 + i] = _leaf(_key(i));
        }
        _buildTree();
    }

    // ---------------------------------------------------------------- helpers

    function _key(uint256 i) private pure returns (bytes memory) {
        // Keys differ only in the last eight bytes to catch accidental bytes32 truncation.
        return abi.encodePacked(keccak256("test key prefix"), uint64(i));
    }

    function _record(uint256 index, bytes memory key, bytes32 digest) private view returns (bytes memory) {
        bytes memory tail = new bytes(SIGNATURE_BYTES - 32);
        bytes32 head = keccak256(abi.encode(key, digest, keccak256(tail)));
        return abi.encodePacked(uint8(index), key, _path(index), head, tail);
    }

    function _record(uint256 index, uint256 k) private view returns (bytes memory) {
        return _record(index, _key(index), _digest(tree[1], _policy(k), ACTION_HASH));
    }

    /// @dev Approvals from roster indices 0 to k - 1.
    function _records(uint256 k, bytes32 digest) private view returns (bytes memory records) {
        for (uint256 i; i < k; ++i) {
            records = bytes.concat(records, _record(i, _key(i), digest));
        }
    }

    function _verify(uint256 k, bytes memory records) private view returns (bool) {
        return _verifyPolicy(_policy(k), records);
    }

    function _verifyPolicy(uint256 policy, bytes memory records) private view returns (bool) {
        return quorum.verifyQuorum(
            tree[1], _digest(tree[1], policy, ACTION_HASH), policy, abi.encodePacked(ACTION_HASH, records)
        );
    }

    function _records(uint256 k) private view returns (bytes memory) {
        return _records(k, _digest(tree[1], _policy(k), ACTION_HASH));
    }

    // ---------------------------------------------------------------- interface and configuration

    function testInterfaceAndProofLayout() public view {
        require(IQuorumVerifier.verifyQuorum.selector == bytes4(0xcf61b5e4), "selector");
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "interface ID");
        require(quorum.supportsInterface(0xcf61b5e4), "IQuorumVerifier");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "IERC165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(quorum.PUBLIC_KEY_BYTES() == 40 && quorum.SIGNATURE_BYTES() == SIGNATURE_BYTES, "field sizes");
        require(quorum.MAX_THRESHOLD() == MEMBERS && quorum.ROSTER_SIZE() == 128, "limits");
        require(quorum.SIGNATURE_OFFSET() == SIGNATURE_OFFSET && quorum.RECORD_BYTES() == RECORD_BYTES, "layout");
        require(quorum.actionDigestFor(tree[1], _policy(1), ACTION_HASH) == _digest(tree[1], _policy(1), ACTION_HASH));
        uint256 runtimeSize = address(quorum).code.length;
        require(runtimeSize == 3421 && runtimeSize <= 24_576, "wrapper runtime size");
    }

    function testConstructorRejectsEmptyAndEfPrefixedCode() public {
        address[6] memory targets = rejectedCodeTargets(address(quorum));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(VerifierCall.InvalidVerifier.selector);
            new DirectLeanSphincsQuorumErc8569Verifier(ILeanSphincsVerifier(targets[i]));
        }
        address target = targets[0];
        vm.etch(target, abi.encodePacked(hex"00ef01", address(quorum)));
        new DirectLeanSphincsQuorumErc8569Verifier(ILeanSphincsVerifier(target));
    }

    // ---------------------------------------------------------------- accepted quorums

    function testAcceptsAllTwelveThresholds() public view {
        for (uint256 k = 1; k <= MEMBERS; ++k) {
            bytes memory proof = _records(k);
            require(proof.length == k * RECORD_BYTES, "proof length");
            require(_verify(k, proof), "valid quorum rejected");
        }
    }

    function testAcceptsSparseSignersIncludingLastIndex() public {
        tree[255] = _leaf(_key(127));
        _buildTree();
        require(_verify(3, bytes.concat(_record(1, 3), _record(11, 3), _record(127, 3))), "sparse signers");
    }

    // ---------------------------------------------------------------- signer set

    function testRejectsBadLastPathBeforeCallingVerifier() public {
        bytes memory records = _records(3);
        records[2 * RECORD_BYTES + 41] ^= 0x01;
        vm.expectCall(address(quorum.verifier()), abi.encodePacked(ILeanSphincsVerifier.verify.selector), 0);
        require(!_verify(3, records), "invalid last path");
    }

    function testRejectsDuplicateAndUnorderedSigners() public view {
        require(!_verify(2, bytes.concat(_record(3, 2), _record(3, 2))), "duplicate signer");
        require(!_verify(2, bytes.concat(_record(4, 2), _record(3, 2))), "descending signers");
        require(!_verify(3, bytes.concat(_record(1, 3), _record(2, 3), _record(1, 3))), "repeated first signer");
    }

    function testRejectsAliasedIndex() public view {
        bytes memory proof = _record(0, 1);
        require(_verify(1, proof), "index zero control");
        proof[0] = 0x80;
        require(!_verify(1, proof), "out-of-range index");
    }

    function testRejectsOneKeyEnrolledTwice() public {
        tree[128 + MEMBERS] = _leaf(_key(0));
        _buildTree();
        bytes memory key = _key(0);
        bytes32 root = tree[1];
        bytes memory single = _record(MEMBERS, key, _digest(root, _policy(1), ACTION_HASH));
        bytes memory pair = _record(MEMBERS, key, _digest(root, _policy(2), ACTION_HASH));
        bytes memory triple = _record(MEMBERS, key, _digest(root, _policy(3), ACTION_HASH));
        require(_verify(1, single), "second enrollment is a roster member");
        require(!_verify(2, bytes.concat(_record(0, 2), pair)), "one key counted twice");
        require(!_verify(3, bytes.concat(_record(0, 3), _record(1, 3), triple)), "nonadjacent repeat");
    }

    function testRejectsNonmemberAndWrongPath() public view {
        bytes32 digest = _digest(tree[1], _policy(1), ACTION_HASH);
        require(!_verify(1, _record(0, _key(99), digest)), "outsider");
        require(!_verify(1, _record(MEMBERS, _key(MEMBERS), digest)), "empty leaf");

        bytes memory proof = _records(1);
        for (uint256 i; i < 7; ++i) {
            uint256 at = 41 + 32 * i;
            proof[at] ^= 0x01;
            require(!_verify(1, proof), "changed sibling");
            proof[at] ^= 0x01;
        }
        proof[0] = 0x01;
        require(!_verify(1, proof), "wrong index for path");
    }

    // ---------------------------------------------------------------- statement binding

    function testRejectsWrongRosterRootAndDigest() public view {
        for (uint256 k = 1; k <= 2; ++k) {
            bytes memory proof = abi.encodePacked(ACTION_HASH, _records(k));
            bytes32 root = tree[1];
            bytes32 digest = _digest(root, _policy(k), ACTION_HASH);
            require(!quorum.verifyQuorum(root ^ bytes32(uint256(1)), digest, _policy(k), proof), "root");
            require(!quorum.verifyQuorum(bytes32(0), digest, _policy(k), proof), "zero root");
            require(!quorum.verifyQuorum(root, digest ^ bytes32(uint256(1)), _policy(k), proof), "digest");
            proof[0] ^= 0x01;
            require(!quorum.verifyQuorum(root, digest, _policy(k), proof), "action hash");
        }
    }

    function testRejectsWrongThreshold() public {
        require(!_verify(0, ""), "zero threshold");
        for (uint256 k = 1; k <= 3; k += 2) {
            require(!_verify(k, _records(2, _digest(tree[1], _policy(k), ACTION_HASH))), "record count");
        }
        // Give the thirteenth signer a valid path and sign the matching policy.
        tree[128 + MEMBERS] = _leaf(_key(MEMBERS));
        _buildTree();
        require(!_verify(13, _records(13)), "threshold above twelve");
    }

    function testRejectsUnsupportedPolicies() public view {
        uint256 policy = _policy(2);
        require(_verify(2, _records(2)), "control");
        uint256[5] memory unsupported =
            [policy | (uint256(1) << 240), policy ^ (uint256(3) << 248), policy ^ (uint256(1) << 96), policy | 1, 2];
        for (uint256 i; i < unsupported.length; ++i) {
            uint256 invalid = unsupported[i];
            require(!_verifyPolicy(invalid, _records(2, _digest(tree[1], invalid, ACTION_HASH))), "unsupported policy");
        }
    }

    function testRejectsProofUnderDifferentPolicy() public view {
        uint256 policy = _policy(2);
        uint256[2] memory changedPolicies = [policy ^ (uint256(3) << 96), policy ^ (uint256(0x50) << 224)];
        bytes32 digest = _digest(tree[1], policy, ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(2));
        require(quorum.verifyQuorum(tree[1], digest, policy, proof), "control");
        for (uint256 i; i < changedPolicies.length; ++i) {
            uint256 changed = changedPolicies[i];
            bytes32 changedDigest = _digest(tree[1], changed, ACTION_HASH);
            require(_verifyPolicy(changed, _records(2, changedDigest)), "alternate policy control");
            require(!quorum.verifyQuorum(tree[1], digest, changed, proof), "policy binding");
            require(!quorum.verifyQuorum(tree[1], changedDigest, changed, proof), "signature binding");
        }
    }

    // ---------------------------------------------------------------- signatures and encoding

    function testRejectsInvalidSignatureInEveryRecord() public view {
        bytes memory proof = _records(4);
        for (uint256 i; i < 4; ++i) {
            uint256 first = i * RECORD_BYTES + SIGNATURE_OFFSET;
            uint256 last = (i + 1) * RECORD_BYTES - 1;
            proof[first] ^= 0x01;
            require(!_verify(4, proof), "first signature byte");
            proof[first] ^= 0x01;
            proof[last] ^= 0x01;
            require(!_verify(4, proof), "last signature byte");
            proof[last] ^= 0x01;
        }
        require(_verify(4, proof), "restored proof");
    }

    function testRejectsMalformedProofLength() public view {
        bytes memory proof = _records(2);
        require(!_verify(2, bytes.concat(proof, hex"00")), "trailing byte");
        assembly ("memory-safe") {
            mstore(proof, sub(mload(proof), 1))
        }
        require(!_verify(2, proof), "truncated");
        require(!quorum.verifyQuorum(tree[1], bytes32(0), _policy(1), ""), "empty");
        require(
            !quorum.verifyQuorum(tree[1], _digest(tree[1], _policy(1), ACTION_HASH), _policy(1), _records(1)),
            "missing header"
        );
    }

    function testVerifierFailureModesReturnFalse() public {
        require(_verifyWith(hex"600160005260206000f3"), "always-true control");
        require(!_verifyWith(hex"60006000fd"), "revert");
        require(!_verifyWith(hex"600160005260206000fd"), "revert carrying true");
        require(!_verifyWith(hex"00"), "empty return data");
        require(!_verifyWith(hex"60016000526001601ff3"), "one byte");
        require(!_verifyWith(hex"600260005260206000f3"), "noncanonical bool");
        require(!_verifyWith(hex"600160005260406000f3"), "extra word");
    }

    function _verifyWith(bytes memory code) private returns (bool) {
        address target = address(0x3000);
        vm.etch(target, code);
        DirectLeanSphincsQuorumErc8569Verifier direct =
            new DirectLeanSphincsQuorumErc8569Verifier(ILeanSphincsVerifier(target));
        return direct.verifyQuorum(
            tree[1], _digest(tree[1], _policy(1), ACTION_HASH), _policy(1), abi.encodePacked(ACTION_HASH, _records(1))
        );
    }

    function testVerifierCodeChangeReturnsFalse() public {
        bytes memory proof = _records(1);
        require(_verify(1, proof), "control");
        vm.etch(address(quorum.verifier()), hex"600160005260206000f3");
        require(!_verify(1, proof), "code hash pin");
    }

    function testDelegatedExecutionReturnsFalse() public {
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectLeanSphincsQuorumErc8569Verifier delegated = DirectLeanSphincsQuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches the verifier");
        bytes32 digest = _digest(tree[1], _policy(1), ACTION_HASH);
        bytes memory proof = abi.encodePacked(ACTION_HASH, _records(1));
        require(!delegated.verifyQuorum(tree[1], digest, _policy(1), proof), "delegated execution");
    }
}

contract DirectLeanSphincsRealTest is DirectLeanSphincsFixture {
    string private constant FIXTURES = "quorum/examples/direct-leansphincs/fixtures/";
    address private constant REAL_VERIFIER = address(0x5000);
    // glaux-eth/leansphincs-verifier v0.1.0, LeanSphincs160Verifier compiled with solc 0.8.28.
    bytes32 private constant RUNTIME_HASH = 0x12b26bd2b0a00635023513b0f2cabd403404ab5e955d99f9b0770e4ecd79d816;
    uint256 private constant SIGNATURES_START = 32 + MEMBERS * 40;

    event log_named_uint(string key, uint256 value);

    function _loadVerifier() private returns (ILeanSphincsVerifier) {
        bytes memory runtime = vm.readFileBinary(string.concat(FIXTURES, "leansphincs-verifier-runtime.bin"));
        require(runtime.length == 5692 && keccak256(runtime) == RUNTIME_HASH, "unexpected verifier runtime");
        vm.etch(REAL_VERIFIER, runtime);
        return ILeanSphincsVerifier(REAL_VERIFIER);
    }

    function testUpstreamKnownAnswer() public {
        ILeanSphincsVerifier verifier = _loadVerifier();
        bytes memory kat = vm.readFileBinary(string.concat(FIXTURES, "upstream-kat.bin"));
        require(kat.length == 40 + 32 + SIGNATURE_BYTES, "KAT length");
        bytes memory key = _slice(kat, 0, 40);
        bytes32 digest = bytes32(_slice(kat, 40, 32));
        bytes memory signature = _slice(kat, 72, SIGNATURE_BYTES);
        require(verifier.verify(key, digest, signature), "upstream KAT");
        require(!verifier.verify(key, digest ^ bytes32(uint256(1)), signature), "changed KAT digest");
    }

    function testRealLeanSphincsK1() public {
        _checkReal(1, "leanSPHINCS-160 verifyQuorum gas k=1");
    }

    function testRealLeanSphincsK2() public {
        _checkReal(2, "leanSPHINCS-160 verifyQuorum gas k=2");
    }

    function testRealLeanSphincsK4() public {
        _checkReal(4, "leanSPHINCS-160 verifyQuorum gas k=4");
    }

    function testRealLeanSphincsK9() public {
        _checkReal(9, "leanSPHINCS-160 verifyQuorum gas k=9");
    }

    function testRealLeanSphincsRejectsBitFlip() public {
        (bytes32 digest, bytes memory proof) = _realProof(9);
        uint256 first = PROOF_HEADER_BYTES + SIGNATURE_OFFSET;
        uint256 last = proof.length - 1;
        proof[first] ^= 0x01;
        require(!quorum.verifyQuorum(tree[1], digest, _policy(9), proof), "first bit flip");
        proof[first] ^= 0x01;
        proof[last] ^= 0x01;
        require(!quorum.verifyQuorum(tree[1], digest, _policy(9), proof), "last bit flip");
        proof[last] ^= 0x01;
        require(quorum.verifyQuorum(tree[1], digest, _policy(9), proof), "restored proof");
    }

    function testRealLeanSphincsRejectsWrongDigest() public {
        (bytes32 digest, bytes memory proof) = _realProof(2);
        require(quorum.verifyQuorum(tree[1], digest, _policy(2), proof), "control");
        // Keep the header and digest consistent so rejection requires signature verification.
        proof[0] ^= 0x01;
        bytes32 changed = _digest(tree[1], _policy(2), bytes32(proof));
        require(!quorum.verifyQuorum(tree[1], changed, _policy(2), proof), "wrong signed digest");
    }

    function _checkReal(uint256 k, string memory name) private {
        (bytes32 digest, bytes memory proof) = _realProof(k);
        require(proof.length == PROOF_HEADER_BYTES + k * RECORD_BYTES, "proof length");
        bool valid = quorum.verifyQuorum(tree[1], digest, _policy(k), proof);
        (, uint64 cost,,,) = vm.lastCallGas();
        require(valid, "real quorum rejected");
        emit log_named_uint(name, cost);
    }

    /// @dev The fixture contains actionHash, twelve keys and signature groups of sizes 1, 2, 4 and 9.
    ///      Each group signs its own policy with keys 0 through k - 1.
    function _realProof(uint256 k) private returns (bytes32 digest, bytes memory proof) {
        quorum = new DirectLeanSphincsQuorumErc8569Verifier(_loadVerifier());
        require(quorum.verifierCodeHash() == RUNTIME_HASH, "runtime pin");
        bytes memory fixture = vm.readFileBinary(string.concat(FIXTURES, "real-leansphincs-k9.bin"));
        require(fixture.length == SIGNATURES_START + 16 * SIGNATURE_BYTES, "fixture size");
        require(bytes32(fixture) == ACTION_HASH, "fixture action hash");
        for (uint256 i; i < MEMBERS; ++i) {
            tree[128 + i] = _leaf(_slice(fixture, 32 + i * 40, 40));
        }
        _buildTree();
        digest = _digest(tree[1], _policy(k), ACTION_HASH);
        proof = abi.encodePacked(ACTION_HASH);
        uint256 first = k == 1 ? 0 : k == 2 ? 1 : k == 4 ? 3 : 7;
        for (uint256 i; i < k; ++i) {
            bytes memory key = _slice(fixture, 32 + i * 40, 40);
            uint256 at = SIGNATURES_START + (first + i) * SIGNATURE_BYTES;
            bytes memory signature = _slice(fixture, at, SIGNATURE_BYTES);
            proof = abi.encodePacked(proof, uint8(i), key, _path(i), signature);
        }
    }

    function _slice(bytes memory data, uint256 start, uint256 length) private pure returns (bytes memory part) {
        require(start + length <= data.length, "slice bounds");
        part = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(part, 32), add(add(data, 32), start), length)
        }
    }
}
