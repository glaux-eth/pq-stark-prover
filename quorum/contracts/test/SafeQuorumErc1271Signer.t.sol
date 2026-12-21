// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../../examples/IQuorumVerifier.sol";
import {VerifierCall, ZeroDkgQuorumVerifierAdapter} from "../../examples/ZeroDkgQuorumVerifierAdapter.sol";
import {
    IERC1271,
    SafeQuorumErc1271Signer,
    ZeroDkgSafeTxSigner,
    ZeroDkgErc1271DigestSigner
} from "../../examples/SafeQuorumErc1271Signer.sol";
import {IQuorumProofVerifier, ZeroDkgQuorumController as Controller} from "../src/ZeroDkgQuorumController.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../src/generated/QuorumRuntime.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";

/// @dev Only for encoding tests. Checks the wire preimage and skips the STARK.
contract SafeTxWireProbe is IQuorumProofVerifier {
    function verifyQuorumProof(bytes32 statementHash, uint256 policy, bytes calldata proof)
        external
        pure
        override
        returns (bool)
    {
        (uint256 m,) = Wire.parse(statementHash, policy, proof);
        return m != 0;
    }
}

abstract contract SignerTestBase is QuorumTestBase {
    function _probeAdapter() internal returns (ZeroDkgQuorumVerifierAdapter) {
        address probe = _deployArtifact("SafeQuorumErc1271Signer.t.sol:SafeTxWireProbe", "");
        return ZeroDkgQuorumVerifierAdapter(_deploy("ZeroDkgQuorumVerifierAdapter", abi.encode(probe)));
    }
}

contract SafeQuorumErc1271SignerTest is SignerTestBase {
    string private constant FIXTURE = "quorum/vectors/quorum/controller-execute.bin";
    bytes4 private constant INVALID = 0xffffffff;

    bytes32 private root;
    bytes16 private lo;
    bytes32 private commitment;
    bytes32 private digest;
    uint256 private policy;
    address private hub;
    ZeroDkgQuorumVerifierAdapter private adapter;
    SafeQuorumErc1271Signer private signer;

    function setUp() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(proof.length == 103_993, "fixture length");
        (root, lo, digest, policy) = _statement(proof);
        commitment = keccak256(abi.encodePacked(root, lo));

        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        hub = _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold));
        adapter = new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(hub));
        signer = new SafeQuorumErc1271Signer(adapter, root, lo, policy);
    }

    function testRealControllerProof() public view {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(signer.isValidSignature(digest, proof) == 0x1626ba7e, "controller proof rejected");
    }

    function testExecuteAndCancelDigestsCannotCrossVerify() public {
        // Same controller, chain, roster, policy, nonce and expiry as the committed execute proof.
        address controller = 0x1d1499e622D69689cdf9004d05Ec547d650Ff211;
        Controller.Action memory action =
            Controller.Action(1, address(0x1000), 1, 100_000, keccak256("quorum"), 0, 3600);
        bytes32 execute =
            keccak256(abi.encode(Wire.ACTION_TAG, 1, controller, Runtime.PROGRAM_ID, root, lo, policy, action));
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG, 1, controller, Runtime.PROGRAM_ID, root, lo, policy, action.nonce, action.validUntil
        );
        bytes32 cancel = keccak256(preimage);
        require(execute == digest && execute != cancel, "typed digests");
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(adapter.verifyQuorum(commitment, execute, policy, proof), "execute proof");
        require(!adapter.verifyQuorum(commitment, cancel, policy, proof), "execute accepted as cancel");

        // There is no committed cancellation STARK. Check the reverse binding at the wire boundary.
        ZeroDkgQuorumVerifierAdapter wireOnly = _probeAdapter();
        bytes memory cancellation = abi.encodePacked(
            root, lo, cancel, policy, uint8(1), preimage, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(wireOnly.verifyQuorum(commitment, cancel, policy, cancellation), "cancel preimage");
        require(!wireOnly.verifyQuorum(commitment, execute, policy, cancellation), "cancel accepted as execute");
    }

    function testRejectChangedDigestAndConfiguration() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(signer.isValidSignature(digest ^ bytes32(uint256(1)), proof) == INVALID, "digest");
        SafeQuorumErc1271Signer other = new SafeQuorumErc1271Signer(adapter, root, lo ^ bytes16(uint128(1)), policy);
        require(other.isValidSignature(digest, proof) == INVALID, "roster");
        uint256 otherPolicy = policy ^ (uint256(1) << 97);
        require(Wire.capacity(otherPolicy) != 0, "expected valid alternate epoch");
        other = new SafeQuorumErc1271Signer(adapter, root, lo, otherPolicy);
        require(other.isValidSignature(digest, proof) == INVALID, "policy");
    }

    function testRejectCorruptionAndMalformedLengths() public view {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        uint256 offset = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES + Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES + 7;
        proof[offset] ^= 0x01;
        require(signer.isValidSignature(digest, proof) == INVALID, "multiproof");
        proof[offset] ^= 0x01;
        require(signer.isValidSignature(digest, bytes.concat(proof, hex"00")) == INVALID, "trailing byte");
        assembly ("memory-safe") {
            mstore(proof, sub(mload(proof), 1))
        }
        require(signer.isValidSignature(digest, proof) == INVALID, "truncated");
        require(signer.isValidSignature(digest, new bytes(Wire.STATEMENT_BYTES)) == INVALID, "missing tag");
        require(signer.isValidSignature(digest, "") == INVALID, "empty");
    }

    function testInterfaceDetection() public view {
        require(adapter.supportsInterface(type(IERC165).interfaceId), "ERC-165");
        require(adapter.supportsInterface(IQuorumVerifier.verifyQuorum.selector), "quorum");
        require(!adapter.supportsInterface(0xffffffff), "invalid interface");
        require(!adapter.supportsInterface(type(IERC1271).interfaceId), "unrelated interface");
    }

    function testRejectReplacedCodeAtEitherBoundary() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        bytes memory alwaysTrue = hex"600160005260206000f3";
        vm.etch(hub, alwaysTrue);
        require(!adapter.verifyQuorum(commitment, digest, policy, proof), "hub pin");
        require(signer.isValidSignature(digest, proof) == INVALID, "hub changed");
        vm.etch(address(adapter), alwaysTrue);
        require(signer.isValidSignature(digest, proof) == INVALID, "adapter changed");
    }

    function testRejectEmptyAndDelegatedVerifiers() public {
        address target = address(0x2000);
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        vm.etch(target, abi.encodePacked(hex"ef0100", hub));
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        vm.expectRevert(VerifierCall.InvalidVerifier.selector);
        new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, lo, policy);
        // Non-delegation 23-byte code is accepted on Prague and Osaka (revm rejects non-0x00 0xef01 versions).
        vm.etch(target, abi.encodePacked(hex"00ef01", hub));
        new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, lo, policy);
    }

    function testVerifierFailureReturnsInvalid() public {
        _checkFailure(hex"60006000fd"); // revert
        _checkFailure(hex"00"); // empty response
        _checkFailure(hex"600260005260206000f3"); // noncanonical bool
        _checkFailure(hex"600160005260406000f3"); // true followed by a second word
    }

    function _checkFailure(bytes memory code) private {
        address target = address(0x2000);
        vm.etch(target, code);
        ZeroDkgQuorumVerifierAdapter broken = new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        require(!broken.verifyQuorum(commitment, digest, policy, vm.readFileBinary(FIXTURE)), "invalid hub response");
        SafeQuorumErc1271Signer other = new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, lo, policy);
        require(other.isValidSignature(digest, new bytes(Wire.PREFIX_BYTES)) == INVALID, "invalid adapter response");
    }

    function testSafeTxWireBinding() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = _probeAdapter();
        ZeroDkgSafeTxSigner owner = ZeroDkgSafeTxSigner(
            _deployArtifact("SafeQuorumErc1271Signer.sol:ZeroDkgSafeTxSigner", abi.encode(wireOnly, root, lo, policy))
        );
        bytes32 txHash = keccak256("example Safe transaction");
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        vm.warp(150);
        bytes memory domain =
            abi.encode(Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, root, lo, policy);
        bytes memory action = abi.encode(uint64(0), address(owner), 0, uint64(0), txHash, validAfter, validUntil);
        bytes32 expected = keccak256(bytes.concat(domain, action));
        bytes memory wire = abi.encodePacked(
            root, lo, expected, policy, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        bytes memory envelope = abi.encodePacked(validAfter, validUntil, wire);
        require(owner.isValidSignature(txHash, envelope) == 0x1626ba7e, "execute preimage");
        require(owner.isValidSignature(bytes32(0), envelope) == INVALID, "hash binding");
        require(owner.isValidSignature(txHash, wire) == INVALID, "unprefixed raw wire");
        require(
            owner.isValidSignature(digest, abi.encodePacked(uint64(0), type(uint64).max, vm.readFileBinary(FIXTURE)))
                == INVALID,
            "direct digest fallback"
        );
        ZeroDkgSafeTxSigner other = ZeroDkgSafeTxSigner(
            _deployArtifact("SafeQuorumErc1271Signer.sol:ZeroDkgSafeTxSigner", abi.encode(wireOnly, root, lo, policy))
        );
        require(other.isValidSignature(txHash, envelope) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(txHash, envelope) == INVALID, "chain binding");
    }

    function testRejectDelegatedExecutionViaEip7702() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(adapter)));
        ZeroDkgQuorumVerifierAdapter broken = ZeroDkgQuorumVerifierAdapter(eoa);
        require(adapter.verifyQuorum(commitment, digest, policy, proof), "canonical adapter");
        require(!broken.verifyQuorum(commitment, digest, policy, proof), "delegated adapter");

        address eoa2 = address(0x4002);
        vm.etch(eoa2, abi.encodePacked(hex"ef0100", address(signer)));
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(eoa2);
        require(signer.isValidSignature(digest, proof) == 0x1626ba7e, "canonical signer");
        require(other.isValidSignature(digest, proof) == INVALID, "delegated base signer");
    }
}

contract ZeroDkgErc1271DigestSignerTest is SignerTestBase {
    bytes4 private constant INVALID = 0xffffffff;

    function _wireProof(address signerAddr, bytes32 innerHash, uint64 validAfter, uint64 validUntil)
        private
        view
        returns (bytes32 expected, bytes memory wire)
    {
        bytes memory domain =
            abi.encode(Wire.ACTION_TAG, block.chainid, signerAddr, Runtime.PROGRAM_ID, ROOT, LO, POLICY);
        bytes memory action = abi.encode(uint64(0), signerAddr, 0, uint64(0), innerHash, validAfter, validUntil);
        expected = keccak256(bytes.concat(domain, action));
        wire = abi.encodePacked(
            ROOT, LO, expected, POLICY, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _signedEnvelope(address signerAddr, bytes32 innerHash, uint64 validAfter, uint64 validUntil)
        private
        view
        returns (bytes32 expected, bytes memory envelope)
    {
        bytes memory wire;
        (expected, wire) = _wireProof(signerAddr, innerHash, validAfter, validUntil);
        envelope = abi.encodePacked(validAfter, validUntil, wire);
    }

    function _assertWindowBounds(
        SafeQuorumErc1271Signer owner,
        bytes32 hash,
        bytes32 innerHash,
        uint64 validAfter,
        uint64 validUntil
    ) private {
        (, bytes memory envelope) = _signedEnvelope(address(owner), innerHash, validAfter, validUntil);
        vm.warp(validAfter);
        require(owner.isValidSignature(hash, envelope) == IERC1271.isValidSignature.selector, "inclusive start");
        vm.warp(validUntil);
        require(owner.isValidSignature(hash, envelope) == IERC1271.isValidSignature.selector, "inclusive end");
        vm.warp(validAfter - 1);
        require(owner.isValidSignature(hash, envelope) == INVALID, "before validAfter");
        vm.warp(validUntil + 1);
        require(owner.isValidSignature(hash, envelope) == INVALID, "after validUntil");

        (, bytes memory zeroExpiry) = _signedEnvelope(address(owner), innerHash, 0, 0);
        vm.warp(0);
        require(owner.isValidSignature(hash, zeroExpiry) == INVALID, "zero validUntil");
    }

    function testErc1271DigestDomain() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = _probeAdapter();
        ZeroDkgErc1271DigestSigner owner = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, LO, POLICY);
        bytes32 hash = keccak256("example application message");
        bytes32 tagged = keccak256(abi.encode(keccak256("glaux.quorum.erc1271.digest.v1"), hash));
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        vm.warp(150);
        (bytes32 expected, bytes memory wire) = _wireProof(address(owner), tagged, validAfter, validUntil);
        bytes memory envelope = abi.encodePacked(validAfter, validUntil, wire);
        require(owner.actionDigest(hash, validAfter, validUntil) == expected, "action digest");
        require(owner.isValidSignature(hash, envelope) == IERC1271.isValidSignature.selector, "tagged digest");
        require(owner.isValidSignature(expected, envelope) == INVALID, "direct digest fallback");
        // The same ACTION_TAG preimage under the cancel discriminant must fail the wire's type check.
        wire[Wire.STATEMENT_BYTES] = 0x01;
        require(
            owner.isValidSignature(hash, abi.encodePacked(validAfter, validUntil, wire)) == INVALID,
            "execute preimage as cancel"
        );
        _checkSafeDomainRejected(wireOnly, owner, hash, validAfter, validUntil);
        _checkCancelTagRejected(wireOnly, owner, hash, validAfter, validUntil);
        ZeroDkgErc1271DigestSigner other = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, LO, POLICY);
        require(other.isValidSignature(hash, envelope) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(hash, envelope) == INVALID, "chain binding");
    }

    function testSafeTxValidityWindows() public {
        ZeroDkgSafeTxSigner owner = new ZeroDkgSafeTxSigner(_probeAdapter(), ROOT, LO, POLICY);
        bytes32 txHash = keccak256("windowed Safe transaction");
        vm.expectRevert(ZeroDkgSafeTxSigner.WindowRequired.selector);
        owner.actionDigest(txHash);
        vm.expectRevert(ZeroDkgSafeTxSigner.InvalidWindow.selector);
        owner.actionDigest(txHash, 0, 0);
        vm.expectRevert(ZeroDkgSafeTxSigner.InvalidWindow.selector);
        owner.actionDigest(txHash, 200, 100);

        _assertWindowBounds(owner, txHash, txHash, 100, 200);

        (, bytes memory envelope) = _signedEnvelope(address(owner), txHash, 100, 200);
        // Header tampering without re-signing fails even inside the altered timestamp range.
        vm.warp(150);
        bytes memory tamperedAfter = bytes.concat(envelope);
        tamperedAfter[7] = 0x63; // 99
        require(owner.isValidSignature(txHash, tamperedAfter) == INVALID, "tampered validAfter");
        bytes memory tamperedUntil = bytes.concat(envelope);
        tamperedUntil[15] = 0xc9; // 201
        require(owner.isValidSignature(txHash, tamperedUntil) == INVALID, "tampered validUntil");

        // Short/malformed envelopes return INVALID instead of reverting.
        require(owner.isValidSignature(txHash, "") == INVALID, "empty");
        require(owner.isValidSignature(txHash, new bytes(15)) == INVALID, "short header");
        require(owner.isValidSignature(txHash, abi.encodePacked(uint64(100), uint64(200))) == INVALID, "header only");

        // Inverted window fails closed even with a matching wire proof.
        (, bytes memory inverted) = _signedEnvelope(address(owner), txHash, 200, 100);
        vm.warp(150);
        require(owner.isValidSignature(txHash, inverted) == INVALID, "inverted window");

        // Explicit non-expiring sentinel works for pre-signed emergency actions.
        (, bytes memory permanent) = _signedEnvelope(address(owner), txHash, 0, type(uint64).max);
        vm.warp(1_000_000_000_000);
        require(owner.isValidSignature(txHash, permanent) == IERC1271.isValidSignature.selector, "explicit no-expiry");
    }

    function testDigestSignerValidityWindows() public {
        ZeroDkgErc1271DigestSigner owner = new ZeroDkgErc1271DigestSigner(_probeAdapter(), ROOT, LO, POLICY);
        bytes32 hash = keccak256("windowed application message");
        bytes32 tagged = keccak256(abi.encode(keccak256("glaux.quorum.erc1271.digest.v1"), hash));
        vm.expectRevert(ZeroDkgSafeTxSigner.WindowRequired.selector);
        owner.actionDigest(hash);
        vm.expectRevert(ZeroDkgSafeTxSigner.InvalidWindow.selector);
        owner.actionDigest(hash, 0, 0);
        vm.expectRevert(ZeroDkgSafeTxSigner.InvalidWindow.selector);
        owner.actionDigest(hash, 200, 100);

        _assertWindowBounds(owner, hash, tagged, 500, 600);
    }

    function testSafeTxSignerRejectsDelegatedExecution() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = _probeAdapter();
        ZeroDkgSafeTxSigner safeOwner = new ZeroDkgSafeTxSigner(wireOnly, ROOT, LO, POLICY);
        address safeEoa = address(0x4003);
        vm.etch(safeEoa, abi.encodePacked(hex"ef0100", address(safeOwner)));
        bytes32 txHash = keccak256("example Safe transaction");
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        vm.warp(150);
        (bytes32 safeDigest, bytes memory safeWire) = _wireProof(safeEoa, txHash, validAfter, validUntil);
        bytes memory safeEnvelope = abi.encodePacked(validAfter, validUntil, safeWire);
        ZeroDkgSafeTxSigner owner = ZeroDkgSafeTxSigner(safeEoa);
        require(owner.actionDigest(txHash, validAfter, validUntil) == safeDigest, "delegated safe digest");
        require(wireOnly.verifyQuorum(COMMITMENT, safeDigest, POLICY, safeWire), "valid safe eoa wire");
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(safeEoa);
        require(other.isValidSignature(txHash, safeEnvelope) == INVALID, "delegated safe signer");
    }

    function testDigestSignerRejectsDelegatedExecution() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = _probeAdapter();
        ZeroDkgErc1271DigestSigner owner = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, LO, POLICY);
        address eoa = address(0x4004);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(owner)));
        bytes32 hash = keccak256("example application message");
        bytes32 tagged = keccak256(abi.encode(keccak256("glaux.quorum.erc1271.digest.v1"), hash));
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        vm.warp(150);
        (bytes32 eoaDigest, bytes memory wireForEoa) = _wireProof(eoa, tagged, validAfter, validUntil);
        bytes memory envelopeForEoa = abi.encodePacked(validAfter, validUntil, wireForEoa);
        owner = ZeroDkgErc1271DigestSigner(eoa);
        require(owner.actionDigest(hash, validAfter, validUntil) == eoaDigest, "delegated digest");
        require(wireOnly.verifyQuorum(COMMITMENT, eoaDigest, POLICY, wireForEoa), "valid eoa-bound wire");
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(eoa);
        require(other.isValidSignature(hash, envelopeForEoa) == INVALID, "delegated digest signer");
    }

    /// @dev A well-formed ZeroDkgSafeTxSigner-style preimage for the raw hash lacks ERC1271_DIGEST_TAG.
    function _checkSafeDomainRejected(
        ZeroDkgQuorumVerifierAdapter wireOnly,
        ZeroDkgErc1271DigestSigner owner,
        bytes32 hash,
        uint64 validAfter,
        uint64 validUntil
    ) private view {
        bytes32 tag = keccak256("glaux.quorum.erc1271.digest.v1");
        require(tag != Wire.ACTION_TAG && tag != Wire.CANCEL_TAG && tag != Wire.ROTATE_TAG, "tag collision");
        (bytes32 safeDigest, bytes memory safeWire) = _wireProof(address(owner), hash, validAfter, validUntil);
        require(wireOnly.verifyQuorum(COMMITMENT, safeDigest, POLICY, safeWire), "Safe preimage");
        require(
            owner.isValidSignature(hash, abi.encodePacked(validAfter, validUntil, safeWire)) == INVALID,
            "Safe domain accepted"
        );
    }

    /// @dev A well-formed CANCEL_TAG preimage bound to the same chain, signer, roster and policy.
    function _checkCancelTagRejected(
        ZeroDkgQuorumVerifierAdapter wireOnly,
        ZeroDkgErc1271DigestSigner owner,
        bytes32 hash,
        uint64 validAfter,
        uint64 validUntil
    ) private view {
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, ROOT, LO, POLICY, uint64(0), validUntil
        );
        bytes32 cancel = keccak256(preimage);
        bytes memory cancelWire = abi.encodePacked(
            ROOT, LO, cancel, POLICY, uint8(1), preimage, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(wireOnly.verifyQuorum(COMMITMENT, cancel, POLICY, cancelWire), "cancel preimage");
        require(
            owner.isValidSignature(hash, abi.encodePacked(validAfter, validUntil, cancelWire)) == INVALID,
            "cancel accepted"
        );
    }
}

contract QuorumSignerPolicyTest is SignerTestBase {
    function testRejectRotationAcceptedByWireParser() public {
        ZeroDkgQuorumVerifierAdapter adapter = _probeAdapter();
        SafeQuorumErc1271Signer signer = new SafeQuorumErc1271Signer(adapter, ROOT, LO, POLICY);
        bytes memory domain =
            abi.encode(Wire.ROTATE_TAG, block.chainid, address(signer), Runtime.PROGRAM_ID, ROOT, LO, POLICY);
        bytes memory rotation = abi.encode(uint64(0), ROOT, LO, POLICY + (1 << 96), uint64(0), type(uint64).max);
        bytes32 digest = keccak256(bytes.concat(domain, rotation));
        bytes memory proof = abi.encodePacked(
            ROOT,
            LO,
            digest,
            POLICY,
            Wire.TAG_ROTATE,
            domain,
            rotation,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(adapter.verifyQuorum(COMMITMENT, digest, POLICY, proof), "rotation wire");
        require(signer.isValidSignature(digest, proof) == 0xffffffff, "rotation accepted");
    }

    function testRejectInvalidPolicy() public {
        address target = address(0x2000);
        vm.etch(target, hex"600160005260206000f3");
        vm.expectRevert(SafeQuorumErc1271Signer.InvalidPolicy.selector);
        new SafeQuorumErc1271Signer(IQuorumVerifier(target), ROOT, LO, POLICY | 1);
    }

    function testRejectRotateAndUnknownTagEvenWithAcceptingVerifier() public {
        address target = address(0x2000);
        vm.etch(target, hex"600160005260206000f3");
        SafeQuorumErc1271Signer signer = new SafeQuorumErc1271Signer(IQuorumVerifier(target), ROOT, LO, POLICY);
        bytes memory proof = abi.encodePacked(ROOT, LO, bytes32(0), POLICY, Wire.TAG_CANCEL);
        require(signer.isValidSignature(bytes32(0), proof) == IERC1271.isValidSignature.selector);
        proof[Wire.STATEMENT_BYTES] = bytes1(Wire.TAG_ROTATE);
        require(signer.isValidSignature(bytes32(0), proof) == 0xffffffff, "rotate");
        proof[Wire.STATEMENT_BYTES] = 0x03;
        require(signer.isValidSignature(bytes32(0), proof) == 0xffffffff, "unknown discriminant 3");
    }
}

contract QuorumAdapterRootTest is QuorumTestBase {
    function testRejectNoncanonicalRootWithMatchingCommitment() public {
        address target = address(0x2000);
        vm.etch(target, hex"600160005260206000f3");
        IQuorumVerifier adapter = new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        bytes16 lo = bytes16(uint128(0xffffffff00000001));
        bytes memory proof = abi.encodePacked(ROOT, lo, bytes32(0), POLICY);
        bytes32 commitment = keccak256(abi.encodePacked(ROOT, lo));
        require(!adapter.verifyQuorum(commitment, bytes32(0), POLICY, proof));
    }

    // The verifier accepts every statement, isolating the adapter's own checks.
    function testAdapterBindsAllRootBytesBeforeDispatch() public {
        address target = address(0x2000);
        vm.etch(target, hex"600160005260206000f3");
        IQuorumVerifier adapter = new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        bytes memory proof = abi.encodePacked(ROOT, LO, bytes32(0), POLICY);
        require(adapter.verifyQuorum(COMMITMENT, bytes32(0), POLICY, proof));
        for (uint256 i; i < 48; i += 8) {
            proof[i + 7] ^= 0x01;
            require(!adapter.verifyQuorum(COMMITMENT, bytes32(0), POLICY, proof));
            proof[i + 7] ^= 0x01;
        }
        assembly ("memory-safe") { mstore(proof, 111) }
        require(!adapter.verifyQuorum(COMMITMENT, bytes32(0), POLICY, proof));
    }
}
