// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {DirectSlhQuorumErc8569Verifier} from "../DirectSlhQuorumErc8569Verifier.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {ISlhDsaVerifier} from "../ISlhDsaVerifier.sol";
import {VerifierCall} from "../ZeroDkgQuorumVerifierAdapter.sol";

interface DirectVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function warp(uint256 time) external;
    function chainId(uint256 id) external;
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @dev Not a signature scheme: anyone can produce an accepted value. It binds the key, the message and every
///      signature byte, so tests using it cover the quorum logic but not FIPS 205 verification or its gas.
contract SlhDsaStub is ISlhDsaVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (pk.length != 32 || ctx.length != 0 || m.length != 32 || sig.length != 7856) return false;
        return bytes32(sig[:32]) == keccak256(abi.encode(bytes32(pk), bytes32(m), keccak256(sig[32:])));
    }
}

/// @dev IQuorumVerifier has no time input. This consumer binds and enforces the 16-byte big-endian window prefix
///      in the same way as ZeroDkgSafeTxSigner.
contract WindowedConsumer {
    IQuorumVerifier private immutable verifier;
    bytes32 private immutable root;
    uint256 private immutable policy;

    constructor(IQuorumVerifier verifier_, bytes32 root_, uint256 policy_) {
        verifier = verifier_;
        root = root_;
        policy = policy_;
    }

    function actionDigest(bytes32 hash, uint64 validAfter, uint64 validUntil) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), root, policy, hash, validAfter, validUntil));
    }

    function isValid(bytes32 hash, bytes calldata envelope) external view returns (bool) {
        if (envelope.length < 16) return false;
        uint64 validAfter = uint64(bytes8(envelope[:8]));
        uint64 validUntil = uint64(bytes8(envelope[8:16]));
        if (validUntil == 0 || block.timestamp < validAfter || block.timestamp > validUntil) return false;
        return verifier.verifyQuorum(root, actionDigest(hash, validAfter, validUntil), policy, envelope[16:]);
    }
}

contract DirectSlhQuorumTest {
    DirectVm private constant vm = DirectVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant SIGNATURE_OFFSET = 257;
    uint256 private constant RECORD_BYTES = 8113;
    uint256 private constant MEMBERS = 12;
    bytes32 private constant DIGEST = keccak256("example action digest");

    /// @dev Runtime bytecode of the frozen GlauxSlhVerifier.sol.
    string private constant GLAUX_RUNTIME = "quorum/examples/direct-slh/fixtures/glaux-slh-verifier-runtime.bin";
    /// @dev actionDigest || 4 * (publicKey || signature), signed by OpenSSL in pure mode with an empty context.
    string private constant REAL_FIXTURE = "quorum/examples/direct-slh/fixtures/real-fips205-k4.bin";
    address private constant GLAUX_VERIFIER = address(0x5000);
    uint256 private constant REAL_ENTRY_BYTES = 32 + 7856;

    event log_named_uint(string key, uint256 value);

    DirectSlhQuorumErc8569Verifier private quorum;
    bytes32[256] private tree;

    function setUp() public {
        quorum = new DirectSlhQuorumErc8569Verifier(new SlhDsaStub());
        for (uint256 i; i < MEMBERS; ++i) {
            tree[128 + i] = _leaf(_key(i));
        }
        _buildTree();
    }

    // ---------------------------------------------------------------- helpers

    function _key(uint256 i) private pure returns (bytes32) {
        return keccak256(abi.encode("test public key", i));
    }

    function _leaf(bytes32 key) private pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("glaux.quorum.direct.leaf.v1"), key));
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

    function _record(uint256 index, bytes32 key, bytes32 digest) private view returns (bytes memory) {
        bytes memory tail = new bytes(7824);
        bytes32 head = keccak256(abi.encode(key, digest, keccak256(tail)));
        return abi.encodePacked(uint8(index), key, _path(index), head, tail);
    }

    function _record(uint256 index) private view returns (bytes memory) {
        return _record(index, _key(index), DIGEST);
    }

    /// @dev Approvals from roster indices 0 to k - 1.
    function _proof(uint256 k, bytes32 digest) private view returns (bytes memory proof) {
        for (uint256 i; i < k; ++i) {
            proof = bytes.concat(proof, _record(i, _key(i), digest));
        }
    }

    function _verify(uint256 k, bytes memory proof) private view returns (bool) {
        return quorum.verifyQuorum(tree[1], DIGEST, _policy(k), proof);
    }

    // ---------------------------------------------------------------- interface and configuration

    function testInterfaceAndProofLayout() public view {
        require(IQuorumVerifier.verifyQuorum.selector == bytes4(0xcf61b5e4), "selector");
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "interface ID");
        require(quorum.supportsInterface(0xcf61b5e4), "IQuorumVerifier");
        require(quorum.supportsInterface(type(IERC165).interfaceId), "IERC165");
        require(!quorum.supportsInterface(0xffffffff), "ERC-165 sentinel");
        require(quorum.SIGNATURE_OFFSET() == SIGNATURE_OFFSET && quorum.RECORD_BYTES() == RECORD_BYTES, "layout");
    }

    function testConstructorRejectsEmptyAndDelegatedCode() public {
        address target = address(0x2000);
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(target));
        vm.etch(target, abi.encodePacked(hex"ef0100", address(quorum)));
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(target));
    }

    // ---------------------------------------------------------------- accepted quorums

    function testAcceptsOneToFourSigners() public view {
        for (uint256 k = 1; k <= 4; ++k) {
            bytes memory proof = _proof(k, DIGEST);
            require(proof.length == k * RECORD_BYTES, "proof length");
            require(_verify(k, proof), "valid quorum rejected");
        }
    }

    function testAcceptsNonconsecutiveSigners() public view {
        require(_verify(4, bytes.concat(_record(1), _record(4), _record(5), _record(11))), "sparse signers");
    }

    /// @dev Everything except FIPS 205 verification, which costs far more. Run with -vv to print the values.
    function testGasExcludingSignatureVerification() public {
        string[4] memory names = ["stub gas k=1", "stub gas k=2", "stub gas k=3", "stub gas k=4"];
        for (uint256 k = 1; k <= 4; ++k) {
            bytes memory proof = _proof(k, DIGEST);
            require(_verify(k, proof), "valid quorum rejected");
            (, uint64 cost,,,) = vm.lastCallGas();
            emit log_named_uint(names[k - 1], cost);
            require(cost < 50_000 * k, "quorum overhead");
        }
    }

    // ---------------------------------------------------------------- signer set

    function testRejectsDuplicateAndUnorderedSigners() public view {
        require(!_verify(2, bytes.concat(_record(3), _record(3))), "duplicate signer");
        require(!_verify(2, bytes.concat(_record(4), _record(3))), "descending signers");
        require(!_verify(3, bytes.concat(_record(1), _record(2), _record(1))), "repeated first signer");
    }

    function testRejectsAliasedIndex() public view {
        bytes memory proof = bytes.concat(_record(3), _record(3));
        proof[RECORD_BYTES] = bytes1(uint8(3 + 128));
        require(!_verify(2, proof), "index 131 aliases index 3");
    }

    function testRejectsOneKeyEnrolledTwice() public {
        tree[128 + MEMBERS] = _leaf(_key(0));
        _buildTree();
        bytes memory repeated = _record(MEMBERS, _key(0), DIGEST);
        require(_verify(1, repeated), "second enrollment is a roster member");
        require(!_verify(2, bytes.concat(_record(0), repeated)), "one key counted twice");
        require(!_verify(3, bytes.concat(_record(0), _record(1), repeated)), "nonadjacent repeat");
    }

    function testRejectsNonmemberAndWrongPath() public view {
        require(!_verify(1, _record(0, keccak256("outsider"), DIGEST)), "outsider");
        require(!_verify(1, _record(MEMBERS, _key(MEMBERS), DIGEST)), "empty leaf");

        bytes memory proof = _proof(1, DIGEST);
        for (uint256 i; i < 7; ++i) {
            uint256 at = 33 + 32 * i;
            proof[at] ^= 0x01;
            require(!_verify(1, proof), "changed sibling");
            proof[at] ^= 0x01;
        }
        proof[0] = 0x01;
        require(!_verify(1, proof), "wrong index for path");
    }

    // ---------------------------------------------------------------- statement binding

    function testRejectsWrongRosterRootAndDigest() public view {
        for (uint256 k = 1; k <= 4; ++k) {
            bytes memory proof = _proof(k, DIGEST);
            bytes32 root = tree[1];
            require(!quorum.verifyQuorum(root ^ bytes32(uint256(1)), DIGEST, _policy(k), proof), "root");
            require(!quorum.verifyQuorum(bytes32(0), DIGEST, _policy(k), proof), "zero root");
            require(!quorum.verifyQuorum(root, DIGEST ^ bytes32(uint256(1)), _policy(k), proof), "digest");
        }
    }

    function testRejectsWrongThreshold() public view {
        for (uint256 k = 1; k <= 4; ++k) {
            bytes memory proof = _proof(k, DIGEST);
            for (uint256 required; required <= 5; ++required) {
                require(_verify(required, proof) == (required == k), "threshold must equal record count");
            }
        }
        require(!_verify(5, _proof(5, DIGEST)), "five signers need the STARK path");
    }

    function testRejectsUnsupportedPolicies() public view {
        bytes memory proof = _proof(2, DIGEST);
        uint256 policy = _policy(2);
        bytes32 root = tree[1];
        require(quorum.verifyQuorum(root, DIGEST, policy, proof), "control");
        require(!quorum.verifyQuorum(root, DIGEST, policy | (uint256(1) << 240), proof), "weighted mode");
        require(!quorum.verifyQuorum(root, DIGEST, policy ^ (uint256(3) << 248), proof), "version 2");
        require(!quorum.verifyQuorum(root, DIGEST, policy ^ (uint256(1) << 96), proof), "zero epoch");
        require(!quorum.verifyQuorum(root, DIGEST, policy | 1, proof), "reserved bits");
        require(!quorum.verifyQuorum(root, DIGEST, 2, proof), "bare threshold");
    }

    // ---------------------------------------------------------------- signatures and encoding

    function testRejectsInvalidSignatureInEveryRecord() public view {
        bytes memory proof = _proof(4, DIGEST);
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
        bytes memory proof = _proof(2, DIGEST);
        require(!_verify(2, bytes.concat(proof, hex"00")), "trailing byte");
        assembly ("memory-safe") {
            mstore(proof, sub(mload(proof), 1))
        }
        require(!_verify(2, proof), "truncated");
        require(!_verify(1, ""), "empty");
    }

    function testVerifierFailureModesReturnFalse() public {
        require(_verifyWith(hex"600160005260206000f3"), "always-true control");
        require(!_verifyWith(hex"60006000fd"), "revert");
        require(!_verifyWith(hex"600160005260206000fd"), "revert carrying true");
        require(!_verifyWith(hex"00"), "empty return data");
        require(!_verifyWith(hex"600260005260206000f3"), "noncanonical bool");
        require(!_verifyWith(hex"600160005260406000f3"), "extra word");
    }

    function _verifyWith(bytes memory code) private returns (bool) {
        address target = address(0x3000);
        vm.etch(target, code);
        DirectSlhQuorumErc8569Verifier direct = new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(target));
        return direct.verifyQuorum(tree[1], DIGEST, _policy(1), _proof(1, DIGEST));
    }

    function testVerifierCodeChangeReturnsFalse() public {
        bytes memory proof = _proof(1, DIGEST);
        require(_verify(1, proof), "control");
        vm.etch(address(quorum.verifier()), hex"600160005260206000f3");
        require(!_verify(1, proof), "code hash pin");
    }

    function testDelegatedExecutionReturnsFalse() public {
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(quorum)));
        DirectSlhQuorumErc8569Verifier delegated = DirectSlhQuorumErc8569Verifier(eoa);
        require(delegated.SELF() == address(quorum), "delegation reaches the verifier");
        require(!delegated.verifyQuorum(tree[1], DIGEST, _policy(1), _proof(1, DIGEST)), "delegated execution");
    }

    // ---------------------------------------------------------------- consumer-enforced window

    function testConsumerWindowAndContextBinding() public {
        uint256 policy = _policy(3);
        WindowedConsumer consumer = new WindowedConsumer(quorum, tree[1], policy);
        bytes32 hash = keccak256("example transaction");
        bytes memory proof = _proof(3, consumer.actionDigest(hash, 100, 200));
        bytes memory envelope = abi.encodePacked(uint64(100), uint64(200), proof);

        vm.warp(99);
        require(!consumer.isValid(hash, envelope), "early");
        vm.warp(100);
        require(consumer.isValid(hash, envelope), "inclusive start");
        vm.warp(200);
        require(consumer.isValid(hash, envelope), "inclusive end");
        vm.warp(201);
        require(!consumer.isValid(hash, envelope), "expired");
        require(!consumer.isValid(hash, abi.encodePacked(uint64(100), uint64(300), proof)), "extended window");

        vm.warp(150);
        require(!consumer.isValid(keccak256("other transaction"), envelope), "transaction binding");
        WindowedConsumer other = new WindowedConsumer(quorum, tree[1], policy);
        require(!other.isValid(hash, envelope), "account binding");
        vm.chainId(block.chainid + 1);
        require(!consumer.isValid(hash, envelope), "chain binding");
    }

    // ---------------------------------------------------------------- real FIPS 205 signatures

    function test_realFips205_k1() public {
        _checkReal(1, "real FIPS 205 verifyQuorum gas k=1");
    }

    function test_realFips205_k2() public {
        _checkReal(2, "real FIPS 205 verifyQuorum gas k=2");
    }

    function test_realFips205_k3() public {
        _checkReal(3, "real FIPS 205 verifyQuorum gas k=3");
    }

    function test_realFips205_k4() public {
        _checkReal(4, "real FIPS 205 verifyQuorum gas k=4");
    }

    function test_realFips205_rejectsBitFlip() public {
        (DirectSlhQuorumErc8569Verifier direct, bytes32 digest, bytes memory proof) = _realProof(4);
        bytes32 root = tree[1];
        uint256 first = SIGNATURE_OFFSET;
        uint256 last = proof.length - 1;
        proof[first] ^= 0x01;
        require(!direct.verifyQuorum(root, digest, _policy(4), proof), "first bit flip");
        proof[first] ^= 0x01;
        proof[last] ^= 0x01;
        require(!direct.verifyQuorum(root, digest, _policy(4), proof), "last bit flip");
        proof[last] ^= 0x01;
        require(direct.verifyQuorum(root, digest, _policy(4), proof), "restored proof");
    }

    function test_realFips205_rejectsWrongDigest() public {
        (DirectSlhQuorumErc8569Verifier direct, bytes32 digest, bytes memory proof) = _realProof(1);
        bytes32 root = tree[1];
        require(direct.verifyQuorum(root, digest, _policy(1), proof), "control");
        require(!direct.verifyQuorum(root, digest ^ bytes32(uint256(1)), _policy(1), proof), "wrong digest");
    }

    /// @dev Logs the execution gas of the whole verifyQuorum call, excluding calldata and transaction costs.
    function _checkReal(uint256 k, string memory name) private {
        (DirectSlhQuorumErc8569Verifier direct, bytes32 digest, bytes memory proof) = _realProof(k);
        require(proof.length == k * RECORD_BYTES, "proof length");
        bool valid = direct.verifyQuorum(tree[1], digest, _policy(k), proof);
        (, uint64 cost,,,) = vm.lastCallGas();
        require(valid, "real quorum rejected");
        emit log_named_uint(name, cost);
    }

    /// @dev Etches GlauxSlhVerifier, enrolls the four real keys at indices 0 to 3 and uses the first k signatures.
    function _realProof(uint256 k)
        private
        returns (DirectSlhQuorumErc8569Verifier direct, bytes32 digest, bytes memory proof)
    {
        vm.etch(GLAUX_VERIFIER, vm.readFileBinary(GLAUX_RUNTIME));
        require(GLAUX_VERIFIER.code.length == 2058, "GlauxSlhVerifier runtime size");
        direct = new DirectSlhQuorumErc8569Verifier(ISlhDsaVerifier(GLAUX_VERIFIER));

        bytes memory fixture = vm.readFileBinary(REAL_FIXTURE);
        require(fixture.length == 32 + 4 * REAL_ENTRY_BYTES, "fixture size");
        digest = bytes32(_slice(fixture, 0, 32));
        for (uint256 i; i < 4; ++i) {
            tree[128 + i] = _leaf(bytes32(_slice(fixture, 32 + i * REAL_ENTRY_BYTES, 32)));
        }
        _buildTree();
        for (uint256 i; i < k; ++i) {
            uint256 at = 32 + i * REAL_ENTRY_BYTES;
            bytes memory key = _slice(fixture, at, 32);
            bytes memory signature = _slice(fixture, at + 32, 7856);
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
