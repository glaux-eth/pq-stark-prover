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

contract SafeQuorumErc1271SignerTest is QuorumTestBase {
    string private constant FIXTURE = "quorum/vectors/quorum/controller-execute.bin";
    bytes4 private constant INVALID = 0xffffffff;

    bytes32 private root;
    bytes32 private digest;
    uint256 private policy;
    address private hub;
    ZeroDkgQuorumVerifierAdapter private adapter;
    SafeQuorumErc1271Signer private signer;

    function setUp() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(proof.length == 100_177, "fixture length");
        (root, digest, policy) = abi.decode(proof, (bytes32, bytes32, uint256));

        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        hub = _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold));
        adapter = new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(hub));
        signer = new SafeQuorumErc1271Signer(adapter, root, policy);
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
            keccak256(abi.encode(Wire.ACTION_TAG, 1, controller, Runtime.PROGRAM_ID, root, policy, action));
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG, 1, controller, Runtime.PROGRAM_ID, root, policy, action.nonce, action.validUntil
        );
        bytes32 cancel = keccak256(preimage);
        require(execute == digest && execute != cancel, "typed digests");
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(adapter.verifyQuorum(root, execute, policy, proof), "execute proof");
        require(!adapter.verifyQuorum(root, cancel, policy, proof), "execute accepted as cancel");

        // There is no committed cancellation STARK. Check the reverse binding at the wire boundary.
        ZeroDkgQuorumVerifierAdapter wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        bytes memory cancellation = abi.encodePacked(
            root, cancel, policy, uint8(1), preimage, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(wireOnly.verifyQuorum(root, cancel, policy, cancellation), "cancel preimage");
        require(!wireOnly.verifyQuorum(root, execute, policy, cancellation), "cancel accepted as execute");
    }

    function testRejectChangedDigestAndConfiguration() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(signer.isValidSignature(digest ^ bytes32(uint256(1)), proof) == INVALID, "digest");
        SafeQuorumErc1271Signer other = new SafeQuorumErc1271Signer(adapter, root ^ bytes32(uint256(1)), policy);
        require(other.isValidSignature(digest, proof) == INVALID, "roster");
        uint256 otherPolicy = policy ^ (uint256(1) << 97);
        require(Wire.capacity(otherPolicy) != 0, "expected valid alternate epoch");
        other = new SafeQuorumErc1271Signer(adapter, root, otherPolicy);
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
        require(!adapter.verifyQuorum(root, digest, policy, proof), "hub pin");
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
        new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, policy);
        // Non-delegation 23-byte code is accepted on Prague and Osaka (revm rejects non-0x00 0xef01 versions).
        vm.etch(target, abi.encodePacked(hex"00ef01", hub));
        new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(target));
        new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, policy);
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
        require(!broken.verifyQuorum(root, digest, policy, ""), "invalid hub response");
        SafeQuorumErc1271Signer other = new SafeQuorumErc1271Signer(IQuorumVerifier(target), root, policy);
        require(other.isValidSignature(digest, "") == INVALID, "invalid adapter response");
    }

    function testSafeTxWireBinding() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        ZeroDkgSafeTxSigner owner = new ZeroDkgSafeTxSigner(wireOnly, root, policy);
        bytes32 txHash = keccak256("example Safe transaction");
        bytes memory domain =
            abi.encode(Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, root, policy);
        bytes memory action = abi.encode(uint64(0), address(owner), 0, uint64(0), txHash, uint64(0), uint64(0));
        bytes32 expected = keccak256(bytes.concat(domain, action));
        bytes memory wire = abi.encodePacked(
            root, expected, policy, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(owner.isValidSignature(txHash, wire) == 0x1626ba7e, "execute preimage");
        require(owner.isValidSignature(bytes32(0), wire) == INVALID, "hash binding");
        require(owner.isValidSignature(digest, vm.readFileBinary(FIXTURE)) == INVALID, "direct digest fallback");
        ZeroDkgSafeTxSigner other = new ZeroDkgSafeTxSigner(wireOnly, root, policy);
        require(other.isValidSignature(txHash, wire) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(txHash, wire) == INVALID, "chain binding");
    }

    function testRejectDelegatedExecutionViaEip7702() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(adapter)));
        ZeroDkgQuorumVerifierAdapter broken = ZeroDkgQuorumVerifierAdapter(eoa);
        require(adapter.verifyQuorum(root, digest, policy, proof), "canonical adapter");
        require(!broken.verifyQuorum(root, digest, policy, proof), "delegated adapter");

        address eoa2 = address(0x4002);
        vm.etch(eoa2, abi.encodePacked(hex"ef0100", address(signer)));
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(eoa2);
        require(signer.isValidSignature(digest, proof) == 0x1626ba7e, "canonical signer");
        require(other.isValidSignature(digest, proof) == INVALID, "delegated base signer");
    }
}

contract ZeroDkgErc1271DigestSignerTest is QuorumTestBase {
    bytes4 private constant INVALID = 0xffffffff;

    function testErc1271DigestDomain() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        ZeroDkgErc1271DigestSigner owner = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, POLICY);
        bytes32 hash = keccak256("example application message");
        bytes32 tagged = keccak256(abi.encode(keccak256("glaux.quorum.erc1271.digest.v1"), hash));
        bytes memory domain =
            abi.encode(Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, ROOT, POLICY);
        bytes memory action = abi.encode(uint64(0), address(owner), 0, uint64(0), tagged, uint64(0), uint64(0));
        bytes32 expected = keccak256(bytes.concat(domain, action));
        bytes memory wire = abi.encodePacked(
            ROOT, expected, POLICY, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(owner.actionDigest(hash) == expected, "action digest");
        require(owner.isValidSignature(hash, wire) == IERC1271.isValidSignature.selector, "tagged digest");
        require(owner.isValidSignature(expected, wire) == INVALID, "direct digest fallback");
        // The same ACTION_TAG preimage under the cancel discriminant must fail the wire's type check.
        wire[Wire.STATEMENT_BYTES] = 0x01;
        require(owner.isValidSignature(hash, wire) == INVALID, "execute preimage as cancel");
        wire[Wire.STATEMENT_BYTES] = 0x00;
        _checkSafeDomainRejected(wireOnly, owner, hash, domain);
        _checkCancelTagRejected(wireOnly, owner, hash);
        ZeroDkgErc1271DigestSigner other = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, POLICY);
        require(other.isValidSignature(hash, wire) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(hash, wire) == INVALID, "chain binding");
    }

    function testSafeTxSignerRejectsDelegatedExecution() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        ZeroDkgSafeTxSigner safeOwner = new ZeroDkgSafeTxSigner(wireOnly, ROOT, POLICY);
        address safeEoa = address(0x4003);
        vm.etch(safeEoa, abi.encodePacked(hex"ef0100", address(safeOwner)));
        bytes32 txHash = keccak256("example Safe transaction");
        bytes memory safeDomain = abi.encode(Wire.ACTION_TAG, block.chainid, safeEoa, Runtime.PROGRAM_ID, ROOT, POLICY);
        bytes memory safeAction = abi.encode(uint64(0), safeEoa, 0, uint64(0), txHash, uint64(0), uint64(0));
        bytes32 safeDigest = keccak256(bytes.concat(safeDomain, safeAction));
        bytes memory safeWire = abi.encodePacked(
            ROOT,
            safeDigest,
            POLICY,
            uint8(0),
            safeDomain,
            safeAction,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        ZeroDkgSafeTxSigner owner = ZeroDkgSafeTxSigner(safeEoa);
        require(owner.actionDigest(txHash) == safeDigest, "delegated safe digest");
        require(wireOnly.verifyQuorum(ROOT, safeDigest, POLICY, safeWire), "valid safe eoa wire");
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(safeEoa);
        require(other.isValidSignature(txHash, safeWire) == INVALID, "delegated safe signer");
    }

    function testDigestSignerRejectsDelegatedExecution() public {
        ZeroDkgQuorumVerifierAdapter wireOnly = new ZeroDkgQuorumVerifierAdapter(new SafeTxWireProbe());
        ZeroDkgErc1271DigestSigner owner = new ZeroDkgErc1271DigestSigner(wireOnly, ROOT, POLICY);
        address eoa = address(0x4004);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(owner)));
        bytes32 hash = keccak256("example application message");
        bytes32 tagged = keccak256(abi.encode(keccak256("glaux.quorum.erc1271.digest.v1"), hash));
        bytes memory domain = abi.encode(Wire.ACTION_TAG, block.chainid, eoa, Runtime.PROGRAM_ID, ROOT, POLICY);
        bytes memory action = abi.encode(uint64(0), eoa, 0, uint64(0), tagged, uint64(0), uint64(0));
        bytes32 eoaDigest = keccak256(bytes.concat(domain, action));
        bytes memory wireForEoa = abi.encodePacked(
            ROOT, eoaDigest, POLICY, uint8(0), domain, action, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        owner = ZeroDkgErc1271DigestSigner(eoa);
        require(owner.actionDigest(hash) == eoaDigest, "delegated digest");
        require(wireOnly.verifyQuorum(ROOT, eoaDigest, POLICY, wireForEoa), "valid eoa-bound wire");
        SafeQuorumErc1271Signer other = SafeQuorumErc1271Signer(eoa);
        require(other.isValidSignature(hash, wireForEoa) == INVALID, "delegated digest signer");
    }

    /// @dev A well-formed ZeroDkgSafeTxSigner-style preimage for the raw hash lacks ERC1271_DIGEST_TAG.
    function _checkSafeDomainRejected(
        ZeroDkgQuorumVerifierAdapter wireOnly,
        ZeroDkgErc1271DigestSigner owner,
        bytes32 hash,
        bytes memory domain
    ) private view {
        bytes32 tag = keccak256("glaux.quorum.erc1271.digest.v1");
        require(tag != Wire.ACTION_TAG && tag != Wire.CANCEL_TAG && tag != Wire.ROTATE_TAG, "tag collision");
        bytes memory untagged = abi.encode(uint64(0), address(owner), 0, uint64(0), hash, uint64(0), uint64(0));
        bytes32 safeDigest = keccak256(bytes.concat(domain, untagged));
        bytes memory safeWire = abi.encodePacked(
            ROOT, safeDigest, POLICY, uint8(0), domain, untagged, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(wireOnly.verifyQuorum(ROOT, safeDigest, POLICY, safeWire), "Safe preimage");
        require(owner.isValidSignature(hash, safeWire) == INVALID, "Safe domain accepted");
    }

    /// @dev A well-formed CANCEL_TAG preimage bound to the same chain, signer, roster and policy.
    function _checkCancelTagRejected(
        ZeroDkgQuorumVerifierAdapter wireOnly,
        ZeroDkgErc1271DigestSigner owner,
        bytes32 hash
    ) private view {
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, ROOT, POLICY, uint64(0), uint64(0)
        );
        bytes32 cancel = keccak256(preimage);
        bytes memory cancelWire = abi.encodePacked(
            ROOT, cancel, POLICY, uint8(1), preimage, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        require(wireOnly.verifyQuorum(ROOT, cancel, POLICY, cancelWire), "cancel preimage");
        require(owner.isValidSignature(hash, cancelWire) == INVALID, "cancel accepted");
    }
}
