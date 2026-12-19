// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC1271, QuorumErc1271Core, Safe9of12QuorumSigner, safe9of12Policy} from "./Safe9of12QuorumSigner.sol";
import {QuorumRecursiveVerifier} from "../../contracts/src/QuorumRecursiveVerifier.sol";
import {QuorumWire as Wire} from "../../contracts/src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../../contracts/src/generated/QuorumRuntime.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";

/// @dev Same verification path as Safe9of12QuorumSigner, but the hash is the action digest. This lets the
///      committed 100,177 B controller proof (weighted policy, C = 16) exercise the real STARK verifier.
contract FixtureDigestSigner is QuorumErc1271Core {
    constructor(address verifier, bytes32 rosterRoot, uint256 policyWord)
        QuorumErc1271Core(verifier, rosterRoot, policyWord)
    {}

    function actionDigest(bytes32 hash) public pure override returns (bytes32) {
        return hash;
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
    bytes32 private digest;
    uint256 private fixturePolicy;
    address private hub;
    FixtureDigestSigner private fixtureSigner;
    Safe9of12QuorumSigner private council;

    function setUp() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(proof.length == 100_177, "fixture length");
        (root, digest, fixturePolicy) = abi.decode(proof, (bytes32, bytes32, uint256));
        require(Wire.capacity(fixturePolicy) == 16, "fixture capacity");

        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        hub = _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold));
        fixtureSigner = new FixtureDigestSigner(hub, root, fixturePolicy);
        council = new Safe9of12QuorumSigner(hub, root, EPOCH);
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
        require(council.ROSTER_ROOT() == root, "roster");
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
        new Safe9of12QuorumSigner(target, root, EPOCH);
        vm.etch(target, abi.encodePacked(hex"ef0100", hub));
        require(target.code.length == 23, "delegation length");
        vm.expectRevert(QuorumErc1271Core.InvalidVerifier.selector);
        new Safe9of12QuorumSigner(target, root, EPOCH);
        // A 23-byte runtime without the delegation prefix is accepted, as in the controller.
        vm.etch(target, abi.encodePacked(hex"00ef01", hub));
        new Safe9of12QuorumSigner(target, root, EPOCH);

        vm.expectRevert(QuorumErc1271Core.InvalidRoster.selector);
        new Safe9of12QuorumSigner(hub, bytes32(0), EPOCH);
        vm.expectRevert(QuorumErc1271Core.InvalidPolicy.selector);
        new Safe9of12QuorumSigner(hub, root, 0);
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
        badTag[Wire.STATEMENT_BYTES] = 0x02;
        bytes[] memory junk = new bytes[](5);
        junk[0] = "";
        junk[1] = hex"ff";
        junk[2] = new bytes(Wire.STATEMENT_BYTES); // missing discriminant
        junk[3] = badTag; // unknown discriminant 2
        junk[4] = new bytes(proof.length); // full length, zero statement
        for (uint256 i; i < junk.length; ++i) {
            require(fixtureSigner.isValidSignature(digest, junk[i]) == INVALID, "malformed (harness)");
            require(council.isValidSignature(digest, junk[i]) == INVALID, "malformed (council)");
        }
    }

    function testWrongDigestRosterAndPolicyReturnInvalid() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(fixtureSigner.isValidSignature(digest ^ bytes32(uint256(1)), proof) == INVALID, "digest");

        FixtureDigestSigner other = new FixtureDigestSigner(hub, root ^ bytes32(uint256(1)), fixturePolicy);
        require(other.isValidSignature(digest, proof) == INVALID, "roster");

        uint256 otherEpoch = fixturePolicy ^ (uint256(1) << 97);
        require(Wire.capacity(otherEpoch) != 0, "expected valid alternate epoch");
        other = new FixtureDigestSigner(hub, root, otherEpoch);
        require(other.isValidSignature(digest, proof) == INVALID, "policy epoch");

        // The committed proof is weighted. The 9-of-12 count policy must refuse it.
        other = new FixtureDigestSigner(hub, root, safe9of12Policy(EPOCH));
        require(other.isValidSignature(digest, proof) == INVALID, "policy mode");
        // Through the Safe binding, the fixture digest is never the signed action digest.
        require(council.isValidSignature(digest, proof) == INVALID, "Safe binding fallback");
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
        require(council.isValidSignature(bytes32(0), "") == INVALID, "drift (council)");

        vm.etch(hub, hex"");
        require(fixtureSigner.isValidSignature(digest, proof) == INVALID, "erased code");

        // The pin is a hash comparison. Identical runtime code restores acceptance.
        vm.etch(hub, original);
        require(fixtureSigner.isValidSignature(digest, proof) == MAGIC, "restored code");
    }

    function testVerifierFailureModesReturnInvalid() public {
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
        Safe9of12QuorumSigner broken = new Safe9of12QuorumSigner(target, root, EPOCH);
        require(broken.isValidSignature{gas: 5_000_000}(bytes32(0), "") == INVALID, "verifier failure");
    }

    // ---------------------------------------------------------------- Safe binding (STARK skipped)

    function _probeCouncil() private returns (Safe9of12QuorumSigner) {
        return new Safe9of12QuorumSigner(address(new SafeWireProbe()), root, EPOCH);
    }

    function _wire(Safe9of12QuorumSigner owner, bytes32 safeTxHash) private view returns (bytes memory) {
        bytes memory preimage = owner.actionPreimage(safeTxHash);
        return abi.encodePacked(
            root,
            keccak256(preimage),
            owner.POLICY_WORD(),
            uint8(0),
            preimage,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function testSafeActionPreimageMatchesIndependentEncoding() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        uint256 policy = safe9of12Policy(EPOCH);
        bytes memory expected = bytes.concat(
            abi.encode(Wire.ACTION_TAG, block.chainid, address(owner), Runtime.PROGRAM_ID, root, policy),
            abi.encode(uint64(0), address(owner), uint256(0), uint64(0), h, uint64(0), uint64(0))
        );
        bytes memory preimage = owner.actionPreimage(h);
        require(preimage.length == Wire.EXECUTE_BYTES, "416-byte execute preimage");
        require(keccak256(preimage) == keccak256(expected), "preimage");
        require(owner.actionDigest(h) == keccak256(expected), "digest");
    }

    function testSafeIsValidSignatureAcceptsBoundWire() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        bytes memory wire = _wire(owner, h);
        require(owner.isValidSignature(h, wire) == MAGIC, "Safe hash rejected");

        bytes memory signatures = abi.encodePacked(
            bytes32(uint256(uint160(address(owner)))), uint256(65), uint8(0), uint256(wire.length), wire
        );
        SafeContractSignatureProbe safe = new SafeContractSignatureProbe();
        require(safe.check(h, signatures), "Safe 1.5.0 v = 0 packing");
        require(!safe.check(bytes32(0), signatures), "packing with wrong hash");
    }

    function testSafeBindingRejectsOtherHashSignerAndChain() public {
        Safe9of12QuorumSigner owner = _probeCouncil();
        bytes32 h = keccak256("example Safe transaction");
        bytes memory wire = _wire(owner, h);
        require(owner.isValidSignature(bytes32(0), wire) == INVALID, "hash binding");
        require(_probeCouncil().isValidSignature(h, wire) == INVALID, "signer binding");
        vm.chainId(block.chainid + 1);
        require(owner.isValidSignature(h, wire) == INVALID, "chain binding");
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
        Safe9of12QuorumSigner owner = new Safe9of12QuorumSigner(address(probe), root, EPOCH);
        address eoa2 = address(0x4002);
        vm.etch(eoa2, abi.encodePacked(hex"ef0100", address(owner)));
        Safe9of12QuorumSigner delegated = Safe9of12QuorumSigner(eoa2);
        bytes32 h = keccak256("example Safe transaction");
        bytes memory wireForOwner = _wire(owner, h);
        bytes memory wireForEoa = _wire(delegated, h);
        require(owner.isValidSignature(h, wireForOwner) == MAGIC, "canonical safe signer");
        require(
            probe.verifyQuorumProof(
                keccak256(
                    abi.encodePacked(
                        Runtime.PROGRAM_ID, root, keccak256(delegated.actionPreimage(h)), owner.POLICY_WORD()
                    )
                ),
                owner.POLICY_WORD(),
                wireForEoa
            ),
            "valid eoa-bound wire"
        );
        require(delegated.isValidSignature(h, wireForEoa) == INVALID, "delegated safe signer");
    }
}
