// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC1271, QuorumErc1271Core, Safe9of12QuorumSigner, safe9of12Policy} from "./Safe9of12QuorumSigner.sol";
import {ZeroDkgQuorumVerifierAdapter} from "../ZeroDkgQuorumVerifierAdapter.sol";
import {IQuorumProofVerifier} from "../../contracts/src/ZeroDkgQuorumController.sol";
import {QuorumRecursiveVerifier} from "../../contracts/src/QuorumRecursiveVerifier.sol";
import {QuorumWire as Wire} from "../../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../../contracts/src/generated/QuorumRuntime.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";

/// @dev Same verification path as Safe9of12QuorumSigner, but the hash is the action digest. This lets the
///      committed 103,993 B controller proof (weighted policy, C = 16) exercise the real STARK verifier.
contract FixtureDigestSigner is QuorumErc1271Core {
    constructor(address verifier, bytes32 rosterRoot, bytes16 low, uint256 policyWord)
        QuorumErc1271Core(verifier, rosterRoot, low, policyWord)
    {}

    function _prepare(bytes32 hash, bytes calldata signature)
        internal
        pure
        override
        returns (bool ok, bytes32 digest, bytes calldata proof)
    {
        return (true, hash, signature);
    }
}

/// @dev Only for Safe binding tests. Runs QuorumWire.parse and skips the STARK.
contract SafeWireProbe {
    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        pure
        returns (bool)
    {
        (uint256 m,) = Wire.parse(statementHash, policyWord, proof);
        return m != 0;
    }
}

/// @dev Reproduces only the contract-signature (v = 0) branch of Safe 1.5.0 checkNSignatures for one
///      owner, to check the signature packing in README.md. This is not Safe code and skips owner checks.
contract SafeContractSignatureProbe {
    function check(bytes32 dataHash, bytes memory signatures) external view returns (bool) {
        if (signatures.length < 65) return false;
        bytes32 r;
        uint256 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(signatures, 0x20))
            s := mload(add(signatures, 0x40))
            v := and(mload(add(signatures, 0x41)), 0xff)
        }
        if (v != 0 || s < 65 || s > signatures.length || s + 32 > signatures.length) return false;
        uint256 len;
        assembly ("memory-safe") {
            len := mload(add(add(signatures, s), 0x20))
        }
        if (len > signatures.length || s + 32 + len > signatures.length) return false;
        bytes memory contractSignature;
        assembly ("memory-safe") {
            contractSignature := add(add(signatures, s), 0x20)
        }
        address owner = address(uint160(uint256(r)));
        return IERC1271(owner).isValidSignature(dataHash, contractSignature) == 0x1626ba7e;
    }
}

contract Safe9of12QuorumSignerTest is QuorumTestBase {
    string private constant FIXTURE = "quorum/vectors/quorum/controller-execute.bin";
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes4 private constant INVALID = 0xffffffff;
    uint64 private constant EPOCH = 1;
    bytes private constant ALWAYS_TRUE = hex"600160005260206000f3";
    uint256 private constant MULTIPROOF_START =
        Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES + Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES;

    event log_named_uint(string key, uint256 value);

    bytes32 private root;
    bytes16 private lo;
    bytes32 private digest;
    uint256 private fixturePolicy;
    address private hub;
    FixtureDigestSigner private fixtureSigner;
    Safe9of12QuorumSigner private council;

    function setUp() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(proof.length == 103_993, "fixture length");
        (root, lo, digest, fixturePolicy) = _statement(proof);
        require(Wire.capacity(fixturePolicy) == 16, "fixture capacity");

        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        hub = _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold));
        hub = _adapter(hub);
        fixtureSigner = new FixtureDigestSigner(hub, root, lo, fixturePolicy);
        council = new Safe9of12QuorumSigner(hub, root, lo, EPOCH);
    }

    // ---------------------------------------------------------------- configuration

    function testCouncilPolicyWordIsNineOfSixteenCountMode() public view {
        uint256 expected = 0x0100071000000000000000090000000000000001000000000000000000000000;
        require(safe9of12Policy(EPOCH) == expected, "policy layout");
        require(council.POLICY_WORD() == expected, "stored policy");
        require(Wire.capacity(expected) == 16 && Wire.epoch(expected) == EPOCH, "capacity or epoch");
        require((expected >> 240) & 0xff == 0, "count mode");
        require((expected >> 160) & type(uint32).max == 9, "threshold");
        require(council.THRESHOLD() == 9 && council.CAPACITY() == 16 && council.COUNCIL_SIZE() == 12, "constants");
        require(council.ROSTER_ROOT() == keccak256(abi.encodePacked(root, lo)), "roster");
        require(council.QUORUM_VERIFIER() == hub && council.QUORUM_VERIFIER_CODE_HASH() == hub.codehash, "verifier pin");
    }

    function testSelectorsMatchCodebaseAndErc1271() public view {
        require(IERC1271.isValidSignature.selector == MAGIC, "ERC-1271 magic");
        require(MAGIC == bytes4(keccak256("isValidSignature(bytes32,bytes)")), "ERC-1271 signature");
        require(
            QuorumRecursiveVerifier.verifyQuorumProof.selector
                == bytes4(keccak256("verifyQuorumProof(bytes32,uint256,bytes)")),
            "verifier selector"
        );
        // Safe 1.4.1 calls the legacy overload. This signer has no fallback, so the call fails.
        bytes4 legacy = bytes4(keccak256("isValidSignature(bytes,bytes)"));
        require(legacy == 0x20c13b0b, "legacy magic");
        (bool ok,) = address(council).staticcall(abi.encodeWithSelector(legacy, bytes(""), bytes("")));
        require(!ok, "legacy overload must be absent");
    }

    function testConstructorRejectsEoaDelegatedVerifierRootAndEpoch() public {
        address target = address(0x2000);
        vm.expectRevert(QuorumErc1271Core.InvalidVerifier.selector);
        new Safe9of12QuorumSigner(target, root, lo, EPOCH);
        vm.etch(target, abi.encodePacked(hex"ef0100", hub));
        require(target.code.length == 23, "delegation length");
        vm.expectRevert(QuorumErc1271Core.InvalidVerifier.selector);
        new Safe9of12QuorumSigner(target, root, lo, EPOCH);
        // A 23-byte runtime without the delegation prefix is accepted, as in the controller.
        vm.etch(target, abi.encodePacked(hex"00ef01", hub));
        new Safe9of12QuorumSigner(target, root, lo, EPOCH);

        vm.expectRevert(QuorumErc1271Core.InvalidRoster.selector);
        new Safe9of12QuorumSigner(hub, bytes32(0), bytes16(0), EPOCH);
        vm.expectRevert(QuorumErc1271Core.InvalidPolicy.selector);
        new Safe9of12QuorumSigner(hub, root, lo, 0);
    }

    // ---------------------------------------------------------------- real STARK path

    function testRealStarkProofAcceptedThroughCore() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(fixtureSigner.isValidSignature(digest, proof) == MAGIC, "valid proof rejected");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        emit log_named_uint("isValidSignature execution gas (direct-digest harness)", gasUsed);
        emit log_named_uint("wire bytes", proof.length);
    }

    function testMalformedAndEmptyProofsReturnInvalid() public view {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        proof[MULTIPROOF_START + 7] ^= 0x01;
        require(fixtureSigner.isValidSignature(digest, proof) == INVALID, "corrupted multiproof");
        proof[MULTIPROOF_START + 7] ^= 0x01;
        require(fixtureSigner.isValidSignature(digest, bytes.concat(proof, hex"00")) == INVALID, "trailing byte");
        bytes memory truncated = bytes.concat(proof);
        assembly ("memory-safe") {
            mstore(truncated, sub(mload(truncated), 1))
        }
        require(fixtureSigner.isValidSignature(digest, truncated) == INVALID, "truncated");

        bytes memory badTag = new bytes(Wire.PREFIX_BYTES);
        badTag[Wire.STATEMENT_BYTES] = 0x03;
        bytes[] memory junk = new bytes[](5);
        junk[0] = "";
        junk[1] = hex"ff";
        junk[2] = new bytes(Wire.STATEMENT_BYTES); // missing discriminant
        junk[3] = badTag; // unknown discriminant 3
        junk[4] = new bytes(proof.length); // full length, zero statement
        for (uint256 i; i < junk.length; ++i) {
            require(fixtureSigner.isValidSignature(digest, junk[i]) == INVALID, "malformed (harness)");
            require(council.isValidSignature(digest, junk[i]) == INVALID, "malformed (council raw)");
            require(
                council.isValidSignature(digest, abi.encodePacked(uint64(0), type(uint64).max, junk[i])) == INVALID,
                "malformed (council windowed)"
            );
        }
    }

    function testWrongDigestRosterAndPolicyReturnInvalid() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(fixtureSigner.isValidSignature(digest ^ bytes32(uint256(1)), proof) == INVALID, "digest");

        FixtureDigestSigner other = new FixtureDigestSigner(hub, root ^ bytes32(uint256(1)), lo, fixturePolicy);
        require(other.isValidSignature(digest, proof) == INVALID, "roster");

        uint256 otherEpoch = fixturePolicy ^ (uint256(1) << 97);
        require(Wire.capacity(otherEpoch) != 0, "expected valid alternate epoch");
        other = new FixtureDigestSigner(hub, root, lo, otherEpoch);
        require(other.isValidSignature(digest, proof) == INVALID, "policy epoch");

        // The committed proof is weighted. The 9-of-12 count policy must refuse it.
        other = new FixtureDigestSigner(hub, root, lo, safe9of12Policy(EPOCH));
        require(other.isValidSignature(digest, proof) == INVALID, "policy mode");
        // Through the Safe binding, the fixture digest is never the signed action digest.
        require(
            council.isValidSignature(digest, abi.encodePacked(uint64(0), type(uint64).max, proof)) == INVALID,
            "Safe binding fallback"
        );
    }

    // ---------------------------------------------------------------- verifier pinning

    function testCodehashDriftReturnsInvalid() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        bytes memory original = hub.code;
        vm.etch(hub, ALWAYS_TRUE);
        bytes memory anyCall =
            abi.encodeCall(QuorumRecursiveVerifier.verifyQuorumProof, (bytes32(0), uint256(0), bytes("")));
        (bool ok, bytes memory ret) = hub.staticcall(anyCall);
        require(ok && abi.decode(ret, (bool)), "etched verifier accepts everything");
        require(fixtureSigner.isValidSignature(digest, proof) == INVALID, "drift (harness)");
        require(
            council.isValidSignature(bytes32(0), abi.encodePacked(uint64(0), type(uint64).max)) == INVALID,
            "drift (council)"
        );

        vm.etch(hub, hex"");
        require(fixtureSigner.isValidSignature(digest, proof) == INVALID, "erased code");

        // The pin is a hash comparison. Identical runtime code restores acceptance.
        vm.etch(hub, original);
        require(fixtureSigner.isValidSignature(digest, proof) == MAGIC, "restored code");
    }

    function testRejectRotateEvenWithAcceptingVerifier() public {
        address target = address(0x3001);
        vm.etch(target, ALWAYS_TRUE);
        Safe9of12QuorumSigner owner = new Safe9of12QuorumSigner(target, root, lo, EPOCH);
        bytes memory wire = new bytes(Wire.PREFIX_BYTES);
        wire[Wire.STATEMENT_BYTES] = bytes1(Wire.TAG_ROTATE);
        require(owner.isValidSignature(digest, abi.encodePacked(uint64(0), type(uint64).max, wire)) == INVALID);
    }

    function testVerifierFailureModesReturnInvalid() public {
        address okTarget = address(0x3001);
        vm.etch(okTarget, ALWAYS_TRUE);
        Safe9of12QuorumSigner alwaysTrue = new Safe9of12QuorumSigner(okTarget, root, lo, EPOCH);
        require(
            alwaysTrue.isValidSignature{gas: 5_000_000}(
                bytes32(0), abi.encodePacked(uint64(0), type(uint64).max, new bytes(Wire.PREFIX_BYTES))
            ) == MAGIC,
            "positive control reaches verifier"
        );
        _checkFailure(hex"60006000fd"); // revert
        _checkFailure(hex"600160005260206000fd"); // revert carrying a canonical true word
        _checkFailure(hex"00"); // stop, empty return data
        _checkFailure(hex"600260005260206000f3"); // noncanonical bool
        _checkFailure(hex"600160005260406000f3"); // true followed by a second word
        _checkFailure(hex"5b600056"); // infinite loop, out of gas
    }

    function _checkFailure(bytes memory code) private {
        address target = address(0x3000);
        vm.etch(target, code);
        Safe9of12QuorumSigner broken = new Safe9of12QuorumSigner(target, root, lo, EPOCH);
        require(
            broken.isValidSignature{gas: 5_000_000}(
                bytes32(0), abi.encodePacked(uint64(0), type(uint64).max, new bytes(Wire.PREFIX_BYTES))
            ) == INVALID,
            "verifier failure"
        );
    }

    // ---------------------------------------------------------------- Safe binding (STARK skipped)

    function _adapter(address verifier) private returns (address) {
        return address(new ZeroDkgQuorumVerifierAdapter(IQuorumProofVerifier(verifier)));
    }

    function _probeCouncil() private returns (Safe9of12QuorumSigner) {
        return new Safe9of12QuorumSigner(_adapter(address(new SafeWireProbe())), root, lo, EPOCH);
    }

    function _wireProof(Safe9of12QuorumSigner owner, bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        private
        view
        returns (bytes memory)
    {
        bytes memory preimage = owner.actionPreimage(safeTxHash, validAfter, validUntil);
        return abi.encodePacked(
            root,
            lo,
            keccak256(preimage),
            owner.POLICY_WORD(),
            uint8(0),
            preimage,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _wire(Safe9of12QuorumSigner owner, bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        private
        view
        returns (bytes memory)
    {
        return abi.encodePacked(validAfter, validUntil, _wireProof(owner, safeTxHash, validAfter, validUntil));
    }

    function testSafeActionPreimageMatchesIndependentEncoding() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        uint256 policy = safe9of12Policy(EPOCH);
        bytes memory expected = bytes.concat(
            abi.encode(Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, root, lo, policy),
            abi.encode(uint64(0), address(owner), uint256(0), uint64(0), h, validAfter, validUntil)
        );
        bytes memory preimage = owner.actionPreimage(h, validAfter, validUntil);
        require(preimage.length == Wire.EXECUTE_BYTES, "448-byte execute preimage");
        require(keccak256(preimage) == keccak256(expected), "preimage");
        require(owner.actionDigest(h, validAfter, validUntil) == keccak256(expected), "digest");
    }

    function testSafeIsValidSignatureAcceptsBoundWire() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        vm.warp(150);
        bytes memory envelope = _wire(owner, h, 100, 200);
        require(owner.isValidSignature(h, envelope) == MAGIC, "Safe hash rejected");

        bytes memory signatures = abi.encodePacked(
            bytes32(uint256(uint160(address(owner)))), uint256(65), uint8(0), uint256(envelope.length), envelope
        );
        SafeContractSignatureProbe safe = new SafeContractSignatureProbe();
        require(safe.check(h, signatures), "Safe 1.5.0 v = 0 packing");
        require(!safe.check(bytes32(0), signatures), "packing with wrong hash");
    }

    function testSafeBindingRejectsOtherHashSignerAndChain() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        vm.warp(150);
        bytes memory envelope = _wire(owner, h, 100, 200);
        require(owner.isValidSignature(bytes32(0), envelope) == INVALID, "hash binding");
        require(_probeCouncil().isValidSignature(h, envelope) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(h, envelope) == INVALID, "chain binding");
    }

    function _rawWire(Safe9of12QuorumSigner owner, bytes32 safeTxHash, uint64 validAfter, uint64 validUntil)
        private
        view
        returns (bytes memory)
    {
        bytes memory domain = abi.encode(
            Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, root, lo, owner.POLICY_WORD()
        );
        bytes memory action =
            abi.encode(uint64(0), address(owner), uint256(0), uint64(0), safeTxHash, validAfter, validUntil);
        bytes memory preimage = bytes.concat(domain, action);
        bytes memory wireProof = abi.encodePacked(
            root,
            lo,
            keccak256(preimage),
            owner.POLICY_WORD(),
            uint8(0),
            preimage,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        return abi.encodePacked(validAfter, validUntil, wireProof);
    }

    function testSafeValidityWindowEnforcement() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("windowed Safe transaction");
        vm.expectRevert(Safe9of12QuorumSigner.InvalidWindow.selector);
        owner.actionPreimage(h, 0, 0);
        vm.expectRevert(Safe9of12QuorumSigner.InvalidWindow.selector);
        owner.actionDigest(h, 200, 100);

        bytes memory wireProof = _wireProof(owner, h, 100, 200);
        bytes memory envelope = abi.encodePacked(uint64(100), uint64(200), wireProof);

        vm.warp(100);
        require(owner.isValidSignature(h, envelope) == MAGIC, "inclusive validAfter");
        vm.warp(200);
        require(owner.isValidSignature(h, envelope) == MAGIC, "inclusive validUntil");
        vm.warp(99);
        require(owner.isValidSignature(h, envelope) == INVALID, "before validAfter");
        vm.warp(201);
        require(owner.isValidSignature(h, envelope) == INVALID, "after validUntil");

        vm.warp(150);
        bytes memory tamperedAfter = abi.encodePacked(uint64(99), uint64(200), wireProof);
        require(owner.isValidSignature(h, tamperedAfter) == INVALID, "tampered validAfter");
        bytes memory tamperedUntil = abi.encodePacked(uint64(100), uint64(201), wireProof);
        require(owner.isValidSignature(h, tamperedUntil) == INVALID, "tampered validUntil");

        require(owner.isValidSignature(h, wireProof) == INVALID, "unprefixed raw wire");
        require(owner.isValidSignature(h, new bytes(15)) == INVALID, "short header");
        require(owner.isValidSignature(h, abi.encodePacked(uint64(100), uint64(200))) == INVALID, "header only");

        vm.warp(0);
        require(owner.isValidSignature(h, _rawWire(owner, h, 0, 0)) == INVALID, "zero validUntil");
        vm.warp(150);
        require(owner.isValidSignature(h, _rawWire(owner, h, 200, 100)) == INVALID, "inverted window");

        vm.warp(1_000_000_000_000);
        require(owner.isValidSignature(h, _wire(owner, h, 0, type(uint64).max)) == MAGIC, "explicit no-expiry");
    }

    function testDelegatedExecutionReturnsInvalid() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        address eoa = address(0x4001);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(fixtureSigner)));
        FixtureDigestSigner delegatedFixture = FixtureDigestSigner(eoa);
        require(delegatedFixture.SELF() == address(fixtureSigner), "fixture self immutable");
        require(fixtureSigner.isValidSignature(digest, proof) == MAGIC, "canonical fixture signer");
        require(delegatedFixture.isValidSignature(digest, proof) == INVALID, "delegated fixture signer");

        SafeWireProbe probe = new SafeWireProbe();
        Safe9of12QuorumSigner owner = new Safe9of12QuorumSigner(_adapter(address(probe)), root, lo, EPOCH);
        address eoa2 = address(0x4002);
        vm.etch(eoa2, abi.encodePacked(hex"ef0100", address(owner)));
        Safe9of12QuorumSigner delegated = Safe9of12QuorumSigner(eoa2);
        bytes32 h = keccak256("example Safe transaction");
        uint64 validAfter = 100;
        uint64 validUntil = 200;
        vm.warp(150);
        bytes memory envelopeForOwner = _wire(owner, h, validAfter, validUntil);
        bytes memory wireForEoa = _wireProof(delegated, h, validAfter, validUntil);
        bytes memory envelopeForEoa = abi.encodePacked(validAfter, validUntil, wireForEoa);
        require(owner.isValidSignature(h, envelopeForOwner) == MAGIC, "canonical safe signer");
        require(
            probe.verifyQuorumProof(
                keccak256(
                    abi.encodePacked(
                        Runtime.PROGRAM_ID,
                        root,
                        lo,
                        keccak256(delegated.actionPreimage(h, validAfter, validUntil)),
                        owner.POLICY_WORD()
                    )
                ),
                owner.POLICY_WORD(),
                wireForEoa
            ),
            "valid eoa-bound wire"
        );
        require(delegated.isValidSignature(h, envelopeForEoa) == INVALID, "delegated safe signer");
    }
}
