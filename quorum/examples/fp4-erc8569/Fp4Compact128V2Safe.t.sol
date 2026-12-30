// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {mockQuorumInterfaces, rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {Fp4VerifierCall, IFp4Compact128ProofVerifier} from "./Fp4Compact128Erc8569Adapter.sol";
import {IERC1271, safe9of12Policy} from "./SafeFp4Compact128Signer.sol";
import {Fp4Compact128V2Erc8569Adapter} from "./Fp4Compact128V2Erc8569Adapter.sol";
import {SafeFp4Compact128V2Signer, safe9of12PolicyV2} from "./SafeFp4Compact128V2Signer.sol";
import {
    AlwaysTrueErc165Stub,
    DelegateProxy,
    ISafe,
    RevertingErc8569Adapter,
    SafeRuntime,
    WrongProgramIdVerifier
} from "./Fp4Compact128Safe.t.sol";
import {QuorumCompact128V2RecursiveVerifier} from "../../contracts/src/QuorumCompact128V2RecursiveVerifier.sol";
import {QuorumCompact128V2Precomputed as V} from "../../contracts/src/generated/QuorumCompact128V2Precomputed.sol";
import {QuorumCompact128V2Wire as Wire} from "../../contracts/src/QuorumCompact128V2Wire.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";
import {QuorumActionTarget} from "../../contracts/test/QuorumFullE2E.t.sol";

/// @dev Test-only Safe owner subclass that runs the exact SafeFp4Compact128V2Signer envelope, window, and digest
///      computation, then binds the single expected Safe tx hash to the committed V2 fixture digest so the
///      real Safe 1.5.0 -> ERC-1271 -> ERC-8569 -> QuorumCompact128V2RecursiveVerifier path can be benchmarked.
contract FixtureSafeV2BenchmarkSigner is SafeFp4Compact128V2Signer {
    bytes32 public immutable EXPECTED_SAFE_TX_HASH;
    bytes32 public immutable FIXTURE_ACTION_DIGEST;

    constructor(
        address verifier,
        bytes32 rosterRootHi,
        bytes16 rosterRootLo,
        uint256 policyWord,
        bytes32 expectedSafeTxHash,
        bytes32 fixtureActionDigest
    ) SafeFp4Compact128V2Signer(verifier, rosterRootHi, rosterRootLo, policyWord) {
        EXPECTED_SAFE_TX_HASH = expectedSafeTxHash;
        FIXTURE_ACTION_DIGEST = fixtureActionDigest;
    }

    function _prepare(bytes32 safeTxHash, bytes calldata signature)
        internal
        view
        override
        returns (bool ok, bytes32 digest, bytes calldata proof)
    {
        (ok, digest, proof) = super._prepare(safeTxHash, signature);
        if (!ok || safeTxHash != EXPECTED_SAFE_TX_HASH) return (false, bytes32(0), signature);
        return (true, FIXTURE_ACTION_DIGEST, proof);
    }
}

/// @dev Test-only verifier running exact QuorumCompact128V2Wire.parse without the STARK backend,
///      used to verify production SafeFp4Compact128V2Signer 9-of-12 execute preimage binding end to end.
contract Compact128V2WireProbe is IFp4Compact128ProofVerifier {
    function PROGRAM_ID() external pure override returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32 statementHash, uint256 policyWord, bytes calldata proof)
        external
        pure
        override
        returns (bool)
    {
        (uint256 m,) = Wire.parse(statementHash, policyWord, proof);
        return m != 0;
    }
}

/// @dev Always-true V2 mock verifier used to prove Fp4Compact128V2Erc8569Adapter enforces C64/C128 and prefix guards
///      before calling the downstream proof verifier.
contract AlwaysTrueV2Verifier is IFp4Compact128ProofVerifier {
    function PROGRAM_ID() external pure override returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, uint256, bytes calldata) external pure override returns (bool) {
        return true;
    }
}

contract RevertingCompactV2Verifier is IFp4Compact128ProofVerifier {
    error Boom();

    function PROGRAM_ID() external pure override returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, uint256, bytes calldata) external pure override returns (bool) {
        revert Boom();
    }
}

contract MalformedReturnV2Verifier is IFp4Compact128ProofVerifier {
    uint8 public immutable MODE;

    constructor(uint8 mode_) {
        MODE = mode_;
    }

    function PROGRAM_ID() external pure override returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, uint256, bytes calldata) external view override returns (bool) {
        uint8 mode = MODE;
        assembly ("memory-safe") {
            if eq(mode, 0) { return(0, 0) }
            if eq(mode, 1) {
                mstore(0, 2)
                return(0, 32)
            }
            mstore(0, 1)
            mstore(32, 0)
            return(0, 64)
        }
    }
}

contract Fp4Compact128V2SafeTest is QuorumTestBase {
    string private constant C64_FIXTURE = "quorum/vectors/quorum/fp4-compact128-v2-c64-test.bin";
    string private constant C128_FIXTURE = "quorum/vectors/quorum/fp4-compact128-v2-c128-test.bin";
    string private constant V1_COMPACT_FIXTURE = "quorum/vectors/quorum/fp4-compact128-c16-test.bin";
    string private constant V060_FIXTURE = "quorum/vectors/quorum/fp4-c16-test.bin";
    string private constant SINGLE_L2_C64_FIXTURE = "quorum/vectors/quorum/fp4-single-l2-c64-test.bin";

    bytes32 private constant C64_KECCAK = 0x80562a21d09d8eebc76e68a5432ec4f4d62e7fa39a5bdb2295092d3c607cfaa6;
    bytes32 private constant C128_KECCAK = 0x0a80561bbc0397d0e4e1ddf1efff0f51d9ac9717e25c4ab28c297d109214c15d;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;
    uint256 private constant OUTER = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES + Wire.CONTEXT_BYTES;
    uint256 private constant OSAKA_TX_GAS_CAP = 16_777_216;
    address private constant TARGET = address(0x1000);

    address private transcript;
    address private binder;
    address private wrap;
    address private rec;
    address private fold;
    address private windows;
    QuorumCompact128V2RecursiveVerifier private verifier;
    Fp4Compact128V2Erc8569Adapter private adapter;
    address private safeSingleton;

    bytes32 private c64RootHi;
    bytes16 private c64RootLo;
    bytes32 private c64RosterRoot;
    bytes32 private c64Digest;
    uint256 private c64Policy;

    event log_named_uint(string key, uint256 value);

    function setUp() public {
        vm.chainId(1);
        vm.warp(1);

        bytes memory proof = vm.readFileBinary(C64_FIXTURE);
        require(keccak256(proof) == C64_KECCAK, "c64 fixture hash");
        require(proof.length == 120_833 && proof.length < 131_072, "c64 fixture wire");
        (c64RootHi, c64RootLo, c64Digest, c64Policy) = _statement(proof);
        c64RosterRoot = keccak256(abi.encodePacked(c64RootHi, c64RootLo));

        transcript = _deploy("QuorumCompact128V2TranscriptAndFri");
        binder = _deploy("QuorumFp4WrapBinding");
        wrap = _deploy("QuorumFp4WrapAirEval");
        rec = _deploy("QuorumFp4RecAirEval");
        fold = _deploy("QuorumFp4FoldEval");
        windows = _deploy("QuorumFp4WindowEval");
        verifier = QuorumCompact128V2RecursiveVerifier(
            _deploy("QuorumCompact128V2RecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold, windows))
        );
        adapter = new Fp4Compact128V2Erc8569Adapter(address(verifier));

        safeSingleton =
            address(new SafeRuntime(vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/Safe.bin"), address(0)));
        require(
            safeSingleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2, "Safe.bin"
        );
        require(ISafe(safeSingleton).getThreshold() == 1, "singleton threshold");

        vm.etch(TARGET, type(QuorumActionTarget).runtimeCode);
    }

    // ---------------------------------------------------------------- adapter tests

    function testV2AdapterInterfaceAndConstructorGuards() public {
        require(type(IERC165).interfaceId == 0x01ffc9a7, "ERC-165 id");
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4, "ERC-8569 id");
        require(adapter.supportsInterface(0x01ffc9a7), "supports ERC-165");
        require(adapter.supportsInterface(0xcf61b5e4), "supports IQuorumVerifier");
        require(!adapter.supportsInterface(0xffffffff), "rejects 0xffffffff");
        require(!adapter.supportsInterface(0x12345678), "rejects unknown id");
        require(adapter.PROGRAM_ID() == Wire.PROGRAM_ID, "program id");
        require(adapter.PROGRAM_ID() == keccak256("glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320"), "v2 program id");
        require(adapter.SELF() == address(adapter), "self");
        require(adapter.PROOF_VERIFIER() == address(verifier), "verifier");
        require(adapter.VERIFIER_CODE_HASH() == address(verifier).codehash, "codehash pin");

        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
            new Fp4Compact128V2Erc8569Adapter(targets[i]);
        }
        address compatibleVerifier = targets[0];
        vm.etch(compatibleVerifier, bytes.concat(address(verifier).code, hex"00ef01"));
        new Fp4Compact128V2Erc8569Adapter(compatibleVerifier);

        WrongProgramIdVerifier wrongProg = new WrongProgramIdVerifier();
        vm.expectRevert(Fp4Compact128V2Erc8569Adapter.InvalidProgramId.selector);
        new Fp4Compact128V2Erc8569Adapter(address(wrongProg));

        // V1 Compact128 verifier has a different PROGRAM_ID and must be rejected.
        address v1Transcript = _deploy("QuorumCompact128TranscriptAndFri");
        address v1Verifier =
            _deploy("QuorumCompact128RecursiveVerifier", abi.encode(v1Transcript, binder, wrap, rec, fold, windows));
        vm.expectRevert(Fp4Compact128V2Erc8569Adapter.InvalidProgramId.selector);
        new Fp4Compact128V2Erc8569Adapter(v1Verifier);

        vm.expectRevert(Fp4Compact128V2Erc8569Adapter.InvalidProgramId.selector);
        new Fp4Compact128V2Erc8569Adapter(address(safeSingleton));
    }

    function testV2AdapterLiveVerifyQuorumAndGasC64() public {
        _testAdapterLiveGas(C64_FIXTURE, C64_KECCAK, 120_833, 64);
    }

    function testV2AdapterLiveVerifyQuorumAndGasC128() public {
        _testAdapterLiveGas(C128_FIXTURE, C128_KECCAK, 120_473, 128);
    }

    function _testAdapterLiveGas(string memory path, bytes32 expected, uint256 expectedLen, uint256 cap) private {
        bytes memory proof = vm.readFileBinary(path);
        require(keccak256(proof) == expected, "fixture hash");
        require(proof.length == expectedLen && proof.length < 131_072, "fixture wire");
        (bytes32 rootHi, bytes16 rootLo, bytes32 digest, uint256 policy) = _statement(proof);
        bytes32 rosterRoot = keccak256(abi.encodePacked(rootHi, rootLo));

        bytes memory data = abi.encodeCall(IQuorumVerifier.verifyQuorum, (rosterRoot, digest, policy, proof));
        (uint256 zeros, uint256 tokens) = _calldataTokens(data);
        require(
            adapter.verifyQuorum{gas: _osakaExecutionBudget(tokens)}(rosterRoot, digest, policy, proof),
            "adapter live proof at Osaka gas cap"
        );
        (, uint64 used,,,) = vm.lastCallGas();
        uint256 total = _eip7623Total(used, tokens);
        emit log_named_uint("v2 adapter capacity", cap);
        emit log_named_uint("v2 adapter wire bytes", proof.length);
        emit log_named_uint("v2 adapter verifyQuorum gas", used);
        emit log_named_uint("v2 adapter calldata bytes", data.length);
        emit log_named_uint("v2 adapter zero bytes", zeros);
        emit log_named_uint("v2 adapter EIP-7623 tokens", tokens);
        emit log_named_uint("v2 adapter EIP-7623 total tx gas", total);
        require(total <= OSAKA_TX_GAS_CAP, "adapter exceeds Osaka cap");
    }

    function testV2AdapterRejectsC16AndPrefixGuardsBeforeVerifier() public {
        AlwaysTrueV2Verifier alwaysTrue = new AlwaysTrueV2Verifier();
        Fp4Compact128V2Erc8569Adapter mockAdapter = new Fp4Compact128V2Erc8569Adapter(address(alwaysTrue));
        bytes32 digest = keccak256("v2.prefix.guard");

        // C64 and C128 prefixes pass all three V2 tags (0xb0..0xb2).
        for (uint8 tag = Wire.TAG_EXECUTE; tag <= Wire.TAG_ROTATE; ++tag) {
            bytes memory p64 = abi.encodePacked(c64RootHi, c64RootLo, digest, _policy(64, 1), tag);
            require(mockAdapter.verifyQuorum(c64RosterRoot, digest, _policy(64, 1), p64), "C64 tag accepted");
            bytes memory p128 = abi.encodePacked(c64RootHi, c64RootLo, digest, _policy(128, 1), tag);
            require(mockAdapter.verifyQuorum(c64RosterRoot, digest, _policy(128, 1), p128), "C128 tag accepted");
        }

        // Explicit C16 policies must be rejected by the adapter itself before calling the verifier.
        uint256 c16Threshold1 = _policy(16, 1);
        bytes memory p16 = abi.encodePacked(c64RootHi, c64RootLo, digest, c16Threshold1, Wire.TAG_EXECUTE);
        require(!mockAdapter.verifyQuorum(c64RosterRoot, digest, c16Threshold1, p16), "C16 policy rejected");

        uint256 c16Council = safe9of12Policy(1);
        bytes memory p16Council = abi.encodePacked(c64RootHi, c64RootLo, digest, c16Council, Wire.TAG_EXECUTE);
        require(!mockAdapter.verifyQuorum(c64RosterRoot, digest, c16Council, p16Council), "C16 council rejected");

        // Invalid policy (epoch 0) rejected.
        uint256 epochZero = safe9of12PolicyV2(0);
        bytes memory pZero = abi.encodePacked(c64RootHi, c64RootLo, digest, epochZero, Wire.TAG_EXECUTE);
        require(!mockAdapter.verifyQuorum(c64RosterRoot, digest, epochZero, pZero), "epoch 0 rejected");

        // Out-of-range tags rejected.
        uint8[6] memory badTags = [uint8(0x00), 0x80, 0x90, 0xa0, 0xaf, 0xb3];
        for (uint256 i; i < badTags.length; ++i) {
            bytes memory bad = abi.encodePacked(c64RootHi, c64RootLo, digest, _policy(64, 1), badTags[i]);
            require(!mockAdapter.verifyQuorum(c64RosterRoot, digest, _policy(64, 1), bad), "bad tag rejected");
        }
    }

    function testV2AdapterRejectsMalformedStatementsAndCrossProfileProofs() public view {
        _checkMalformedFixture(C64_FIXTURE, _policy(128, 1));
        _checkMalformedFixture(C128_FIXTURE, _policy(64, 1));

        // Non-canonical 48-byte roster root (>= Goldilocks P)
        bytes memory nonCanon =
            abi.encodePacked(bytes32(type(uint256).max), bytes16(0), c64Digest, c64Policy, Wire.TAG_EXECUTE);
        bytes32 nonCanonRoot = keccak256(abi.encodePacked(bytes32(type(uint256).max), bytes16(0)));
        require(!adapter.verifyQuorum(nonCanonRoot, c64Digest, c64Policy, nonCanon), "non-canonical root");

        // Cross-profile fixtures (V1 Compact128 C16, v0.6.0 C16, Single-L2 C64) must be rejected.
        _checkCrossProfileRejected(V1_COMPACT_FIXTURE);
        _checkCrossProfileRejected(V060_FIXTURE);
        _checkCrossProfileRejected(SINGLE_L2_C64_FIXTURE);
    }

    function _checkMalformedFixture(string memory path, uint256 wrongCapPolicy) private view {
        bytes memory proof = vm.readFileBinary(path);
        (bytes32 rootHi, bytes16 rootLo, bytes32 digest, uint256 policy) = _statement(proof);
        bytes32 rosterRoot = keccak256(abi.encodePacked(rootHi, rootLo));

        // Wrong public statement inputs
        require(!adapter.verifyQuorum(bytes32(uint256(rosterRoot) ^ 1), digest, policy, proof), "wrong roster");
        require(!adapter.verifyQuorum(rosterRoot, bytes32(uint256(digest) ^ 1), policy, proof), "wrong digest");
        require(!adapter.verifyQuorum(rosterRoot, digest, wrongCapPolicy, proof), "wrong capacity policy");
        require(!adapter.verifyQuorum(rosterRoot, digest, safe9of12Policy(1), proof), "C16 policy");
        require(!adapter.verifyQuorum(rosterRoot, digest, safe9of12PolicyV2(1), proof), "wrong threshold policy");
        require(!adapter.verifyQuorum(rosterRoot, digest, safe9of12PolicyV2(0), proof), "epoch 0 policy");

        // Short / padded / truncated proofs
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, ""), "empty");
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, new bytes(112)), "short 112");
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, bytes.concat(proof, hex"00")), "trailing");
        bytes memory truncated = new bytes(proof.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = proof[i];
        }
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, truncated), "truncated");

        // Corrupted tags and proof slices
        uint256[5] memory offsets =
            [uint256(112), OUTER + V.FRI_START, OUTER + V.HEADER_BYTES - 1, OUTER + V.HEADER_BYTES, proof.length - 1];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!adapter.verifyQuorum(rosterRoot, digest, policy, proof), "tampered byte");
            proof[offsets[i]] ^= 0x01;
        }
        proof[112] = 0x90;
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, proof), "v1 compact tag");
        proof[112] = 0x80;
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, proof), "v0.6.0 tag");
        proof[112] = 0xa0;
        require(!adapter.verifyQuorum(rosterRoot, digest, policy, proof), "single-l2 tag");
        proof[112] = bytes1(Wire.TAG_EXECUTE);
    }

    function _checkCrossProfileRejected(string memory path) private view {
        bytes memory raw = vm.readFileBinary(path);
        (bytes32 oHi, bytes16 oLo, bytes32 oDigest, uint256 oPolicy) = _statement(raw);
        require(!adapter.verifyQuorum(keccak256(abi.encodePacked(oHi, oLo)), oDigest, oPolicy, raw), "cross-profile");
    }

    function testV2AdapterIsolatesRevertsAndCodehashDrift() public {
        bytes memory proof = vm.readFileBinary(C64_FIXTURE);

        // Delegatecall into adapter returns false
        DelegateProxy proxy = new DelegateProxy();
        (bool ok, bytes memory ret) = proxy.callVerify(address(adapter), c64RosterRoot, c64Digest, c64Policy, proof);
        require(ok && ret.length == 32 && !abi.decode(ret, (bool)), "delegatecall");

        // Reverting verifier is converted cleanly into false (no revert propagation)
        RevertingCompactV2Verifier revVerifier = new RevertingCompactV2Verifier();
        Fp4Compact128V2Erc8569Adapter revAdapter = new Fp4Compact128V2Erc8569Adapter(address(revVerifier));
        require(!revAdapter.verifyQuorum(c64RosterRoot, c64Digest, c64Policy, proof), "reverting verifier");

        // Non-canonical return data (empty, word == 2, 64 bytes) is rejected
        for (uint8 mode; mode < 3; ++mode) {
            MalformedReturnV2Verifier mal = new MalformedReturnV2Verifier(mode);
            Fp4Compact128V2Erc8569Adapter malAdapter = new Fp4Compact128V2Erc8569Adapter(address(mal));
            require(!malAdapter.verifyQuorum(c64RosterRoot, c64Digest, c64Policy, proof), "malformed ret");
        }

        // Swapping one of the 6 pinned helpers causes verifyQuorum to return false without reverting
        bytes memory savedTranscript = transcript.code;
        vm.etch(transcript, hex"60006000fd");
        require(!adapter.verifyQuorum(c64RosterRoot, c64Digest, c64Policy, proof), "swapped transcript");
        vm.etch(transcript, savedTranscript);

        bytes memory savedWindows = windows.code;
        vm.etch(windows, hex"600160005260206000f3");
        require(!adapter.verifyQuorum(c64RosterRoot, c64Digest, c64Policy, proof), "swapped windows");
        vm.etch(windows, savedWindows);

        // Swapping the verifier contract itself is rejected by EXTCODEHASH pin
        bytes memory savedVerifier = address(verifier).code;
        vm.etch(address(verifier), hex"600160005260206000f3");
        require(!adapter.verifyQuorum(c64RosterRoot, c64Digest, c64Policy, proof), "swapped verifier");
        vm.etch(address(verifier), savedVerifier);
    }

    // ---------------------------------------------------------------- signer unit & guard tests

    function testV2SignerConfigAndConstructorGuards() public {
        uint256 councilPolicy = safe9of12PolicyV2(1);
        require(councilPolicy == 0x0100074000000000000000090000000000000001000000000000000000000000, "9of12 policy");

        SafeFp4Compact128V2Signer signer =
            new SafeFp4Compact128V2Signer(address(adapter), c64RootHi, c64RootLo, councilPolicy);
        require(signer.SELF() == address(signer), "self");
        require(signer.QUORUM_VERIFIER() == address(adapter), "adapter");
        require(signer.QUORUM_VERIFIER_CODE_HASH() == address(adapter).codehash, "adapter pin");
        require(signer.ROSTER_ROOT() == c64RosterRoot, "roster root");
        require(signer.ROSTER_ROOT_HI() == c64RootHi, "roster root hi");
        require(signer.ROSTER_ROOT_LO() == c64RootLo, "roster root lo");
        require(signer.POLICY_WORD() == councilPolicy, "policy");
        require(signer.PROGRAM_ID() == Wire.PROGRAM_ID, "program id");
        require(signer.capacity() == 64 && signer.threshold() == 9 && signer.epoch() == 1, "policy fields");

        // C128 policy is also accepted.
        SafeFp4Compact128V2Signer c128Signer =
            new SafeFp4Compact128V2Signer(address(adapter), c64RootHi, c64RootLo, _policy(128, 2));
        require(c128Signer.capacity() == 128 && c128Signer.threshold() == 1 && c128Signer.epoch() == 2, "c128 fields");

        // Legacy Safe 1.4.1 overload must be absent
        bytes4 legacy = bytes4(keccak256("isValidSignature(bytes,bytes)"));
        require(legacy == 0x20c13b0b, "legacy selector");
        (bool ok,) = address(signer).staticcall(abi.encodeWithSelector(legacy, bytes(""), bytes("")));
        require(!ok, "legacy absent");

        // Constructor guards
        address[6] memory targets = rejectedCodeTargets(address(adapter));
        for (uint256 i; i < targets.length; ++i) {
            mockQuorumInterfaces(targets[i]);
            vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
            new SafeFp4Compact128V2Signer(targets[i], c64RootHi, c64RootLo, councilPolicy);
        }
        address compatibleAdapter = targets[0];
        vm.etch(compatibleAdapter, bytes.concat(address(adapter).code, hex"00ef01"));
        new SafeFp4Compact128V2Signer(compatibleAdapter, c64RootHi, c64RootLo, councilPolicy);

        // Raw recursive verifier does not implement ERC-165 IQuorumVerifier
        vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
        new SafeFp4Compact128V2Signer(address(verifier), c64RootHi, c64RootLo, councilPolicy);

        // Always-true ERC-165 stub must be rejected
        AlwaysTrueErc165Stub stub = new AlwaysTrueErc165Stub();
        vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
        new SafeFp4Compact128V2Signer(address(stub), c64RootHi, c64RootLo, councilPolicy);

        // Zero or non-canonical roster root
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidRoster.selector);
        new SafeFp4Compact128V2Signer(address(adapter), bytes32(0), bytes16(0), councilPolicy);
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidRoster.selector);
        new SafeFp4Compact128V2Signer(address(adapter), bytes32(type(uint256).max), bytes16(0), councilPolicy);

        // Invalid policy (epoch 0 and explicit C16 rejections)
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidPolicy.selector);
        new SafeFp4Compact128V2Signer(address(adapter), c64RootHi, c64RootLo, safe9of12PolicyV2(0));
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidPolicy.selector);
        new SafeFp4Compact128V2Signer(address(adapter), c64RootHi, c64RootLo, safe9of12Policy(1));
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidPolicy.selector);
        new SafeFp4Compact128V2Signer(address(adapter), c64RootHi, c64RootLo, _policy(16, 1));
    }

    function testV2SignerWindowTagDelegationAndRevertGuards() public {
        Compact128V2WireProbe probe = new Compact128V2WireProbe();
        Fp4Compact128V2Erc8569Adapter probeAdapter = new Fp4Compact128V2Erc8569Adapter(address(probe));
        uint256 councilPolicy = safe9of12PolicyV2(1);
        SafeFp4Compact128V2Signer signer =
            new SafeFp4Compact128V2Signer(address(probeAdapter), c64RootHi, c64RootLo, councilPolicy);

        bytes32 h = keccak256("safe.v2.tx.hash");

        // actionPreimage rejects validUntil == 0 and validAfter > validUntil
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidWindow.selector);
        signer.actionPreimage(h, 0, 0);
        vm.expectRevert(SafeFp4Compact128V2Signer.InvalidWindow.selector);
        signer.actionPreimage(h, 100, 99);

        // Build a structurally valid Compact128 V2 wire proof for (h, 10, 20)
        bytes memory validProof = _wireProof(signer, h, 10, 20, Wire.TAG_EXECUTE);
        bytes memory sig = abi.encodePacked(uint64(10), uint64(20), validProof);

        // Short envelope (< 16 bytes)
        require(signer.isValidSignature(h, new bytes(15)) == ERC1271_INVALID, "short envelope");

        // Zero validUntil and inverted window return 0xffffffff (no revert)
        require(signer.isValidSignature(h, abi.encodePacked(uint64(0), uint64(0), validProof)) == ERC1271_INVALID);
        require(signer.isValidSignature(h, abi.encodePacked(uint64(20), uint64(10), validProof)) == ERC1271_INVALID);

        // Window boundary checks
        vm.warp(9);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "before window");
        vm.warp(10);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "start boundary");
        vm.warp(20);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "end boundary");
        vm.warp(21);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "after window");

        // Explicit no-expiry approval (validUntil == type(uint64).max)
        vm.warp(1_000_000);
        bytes memory noExpiryProof = _wireProof(signer, h, 0, type(uint64).max, Wire.TAG_EXECUTE);
        require(
            signer.isValidSignature(h, abi.encodePacked(uint64(0), type(uint64).max, noExpiryProof)) == ERC1271_MAGIC,
            "no-expiry window"
        );

        // Non-execute tags (CANCEL 0xb1, ROTATE 0xb2, V1 0x90, v0.6.0 0x80, Single-L2 0xa0, cubic 0x00) rejected
        vm.warp(15);
        uint8[6] memory badTags = [Wire.TAG_CANCEL, Wire.TAG_ROTATE, uint8(0x90), 0x80, 0xa0, 0x00];
        for (uint256 i; i < badTags.length; ++i) {
            bytes memory bad = _wireProof(signer, h, 10, 20, badTags[i]);
            require(
                signer.isValidSignature(h, abi.encodePacked(uint64(10), uint64(20), bad)) == ERC1271_INVALID, "bad tag"
            );
        }

        // Delegatecall into signer returns 0xffffffff
        DelegateProxy proxy = new DelegateProxy();
        (bool ok, bytes memory ret) = proxy.callIsValidSignature(address(signer), h, sig);
        require(ok && ret.length == 32 && abi.decode(ret, (bytes4)) == ERC1271_INVALID, "delegatecall signer");

        // Reverting adapter returns 0xffffffff without reverting
        RevertingErc8569Adapter revAdapter = new RevertingErc8569Adapter();
        SafeFp4Compact128V2Signer revSigner =
            new SafeFp4Compact128V2Signer(address(revAdapter), c64RootHi, c64RootLo, councilPolicy);
        require(revSigner.isValidSignature(h, sig) == ERC1271_INVALID, "reverting adapter");

        // Swapped adapter codehash returns 0xffffffff
        bytes memory savedAdapter = address(probeAdapter).code;
        vm.etch(address(probeAdapter), hex"600160005260206000f3");
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "swapped adapter");
        vm.etch(address(probeAdapter), savedAdapter);
    }

    function testV2SignerBindingRejectsOtherHashSignerChainAndWindow() public {
        address probeAdapter = address(new Fp4Compact128V2Erc8569Adapter(address(new Compact128V2WireProbe())));
        SafeFp4Compact128V2Signer signer =
            new SafeFp4Compact128V2Signer(probeAdapter, c64RootHi, c64RootLo, safe9of12PolicyV2(1));
        SafeFp4Compact128V2Signer other =
            new SafeFp4Compact128V2Signer(probeAdapter, c64RootHi, c64RootLo, safe9of12PolicyV2(1));
        bytes32 h = keccak256("safe.v2.tx.hash");

        // Independent encoding of the 448-byte preimage for chain 1 and window (10, 20)
        bytes memory expected = _expectedPreimage(address(signer), h);
        require(expected.length == Wire.EXECUTE_BYTES, "preimage length");
        require(keccak256(signer.actionPreimage(h, 10, 20)) == keccak256(expected), "preimage encoding");
        require(signer.actionDigest(h, 10, 20) == keccak256(expected), "action digest");

        bytes memory proof = _wireProof(signer, h, 10, 20, Wire.TAG_EXECUTE);
        bytes memory sig = abi.encodePacked(uint64(10), uint64(20), proof);
        vm.warp(15);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "bound proof");
        require(signer.isValidSignature(bytes32(uint256(h) ^ 1), sig) == ERC1271_INVALID, "other hash");
        require(other.isValidSignature(h, sig) == ERC1271_INVALID, "other signer");

        // The unsigned envelope window must equal the window committed in the signed digest
        sig = abi.encodePacked(uint64(10), uint64(21), proof);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "extended validUntil");
        sig = abi.encodePacked(uint64(9), uint64(20), proof);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "earlier validAfter");

        sig = abi.encodePacked(uint64(10), uint64(20), proof);
        vm.chainId(2);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "other chain");
        vm.chainId(1);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "original chain");
    }

    function _expectedPreimage(address signer, bytes32 h) private view returns (bytes memory) {
        bytes memory domain = abi.encode(
            keccak256("glaux.quorum.action.v1"),
            uint256(1),
            signer,
            keccak256("glaux.quorum.stark.zk.v1.fp4.compact128.v2.k320"),
            c64RootHi,
            c64RootLo,
            safe9of12PolicyV2(1)
        );
        bytes memory action = abi.encode(uint256(0), signer, uint256(0), uint256(0), h, uint256(10), uint256(20));
        return bytes.concat(domain, action);
    }

    // ---------------------------------------------------------------- Safe 1.5.0 E2E (9-of-12 C64 wire binding)

    function testV2Safe9of12WireBindingE2E() public {
        Compact128V2WireProbe probe = new Compact128V2WireProbe();
        Fp4Compact128V2Erc8569Adapter probeAdapter = new Fp4Compact128V2Erc8569Adapter(address(probe));
        SafeFp4Compact128V2Signer signer =
            new SafeFp4Compact128V2Signer(address(probeAdapter), c64RootHi, c64RootLo, safe9of12PolicyV2(1));

        ISafe safe = _deploySafe(address(signer));
        bytes32 safeTxHash = _safeHash(safe);
        bytes memory proof = _wireProof(signer, safeTxHash, 1, 3600, Wire.TAG_EXECUTE);
        bytes memory callData = _safeExecCalldata(address(signer), 1, 3600, proof);

        // Wrong timestamp fails before execution
        vm.warp(3601);
        (bool ok,) = address(safe).call(callData);
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "expired Safe tx");

        // Valid window executes Safe 1.5.0 transaction
        vm.warp(100);
        bytes memory result;
        (ok, result) = address(safe).call(callData);
        require(ok && abi.decode(result, (bool)), "Safe 9of12 v2 exec");
        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target called");

        // Replay rejected because Safe nonce incremented
        vm.deal(address(safe), 1);
        (ok,) = address(safe).call(callData);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "replay blocked");
    }

    // ---------------------------------------------------------------- Safe 1.5.0 live V2 C64 & C128 proof benchmarks

    function testV2SafeLiveC64ExecTransactionAndGas() public {
        _runSafeLiveBenchmark(C64_FIXTURE, C64_KECCAK, 120_833, 64);
    }

    function testV2SafeLiveC128ExecTransactionAndGas() public {
        _runSafeLiveBenchmark(C128_FIXTURE, C128_KECCAK, 120_473, 128);
    }

    function _runSafeLiveBenchmark(string memory path, bytes32 expected, uint256 expectedLen, uint256 cap) private {
        bytes memory proof = vm.readFileBinary(path);
        require(keccak256(proof) == expected, "fixture hash");
        require(proof.length == expectedLen && proof.length < 131_072, "fixture wire");

        ISafe safe = _deploySafeUninit();
        (FixtureSafeV2BenchmarkSigner signer, bytes32 safeTxHash) = _setupBenchmarkSigner(safe, proof);
        _checkSafePosture(safe, address(signer));

        // 1. Direct ERC-1271 validation through signer -> adapter -> QuorumCompact128V2RecursiveVerifier
        bytes memory envelope = abi.encodePacked(uint64(1), uint64(3600), proof);
        _checkAndLogErc1271Gas(cap, signer, safeTxHash, envelope);

        require(
            signer.isValidSignature(bytes32(uint256(safeTxHash) ^ 1), envelope) == ERC1271_INVALID, "wrong safeTxHash"
        );

        // 2. Full Safe 1.5.0 execTransaction with real Fp4Compact128 V2 proof
        bytes memory execData = _safeExecCalldata(address(signer), 1, 3600, proof);
        _checkSafeFailsAtOsakaCap(safe, execData);
        bool isolatedCall = _usesIsolatedCalls();
        (bool ok, bytes memory result) = address(safe).call(execData);
        require(ok && abi.decode(result, (bool)), "Safe live execTransaction");
        _logSafeGas(cap, execData, isolatedCall);

        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe post-state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target post-state");

        // 3. Replay rejected on second execution
        vm.deal(address(safe), 1);
        (ok,) = address(safe).call(execData);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "Safe replay rejected");
    }

    function _setupBenchmarkSigner(ISafe safe, bytes memory proof)
        private
        returns (FixtureSafeV2BenchmarkSigner signer, bytes32 safeTxHash)
    {
        safeTxHash = _safeHash(safe);
        (bytes32 rootHi, bytes16 rootLo, bytes32 digest, uint256 policy) = _statement(proof);
        signer = new FixtureSafeV2BenchmarkSigner(address(adapter), rootHi, rootLo, policy, safeTxHash, digest);
        _setupSafe(safe, address(signer));
    }

    function _checkSafePosture(ISafe safe, address expectedOwner) private view {
        address[] memory owners = safe.getOwners();
        require(safe.getThreshold() == 1 && owners.length == 1 && owners[0] == expectedOwner, "owners");
        (address[] memory modules,) = safe.getModulesPaginated(address(1), 1);
        require(modules.length == 0, "modules");
        require(keccak256(bytes(safe.VERSION())) == keccak256("1.5.0"), "Safe version");
        require(safe.nonce() == 0, "initial nonce");
    }

    function _checkAndLogErc1271Gas(
        uint256 cap,
        FixtureSafeV2BenchmarkSigner signer,
        bytes32 safeTxHash,
        bytes memory envelope
    ) private {
        bytes memory data = abi.encodeCall(IERC1271.isValidSignature, (safeTxHash, envelope));
        (uint256 zeros, uint256 tokens) = _calldataTokens(data);
        require(signer.isValidSignature(safeTxHash, envelope) == ERC1271_MAGIC, "ERC-1271 live proof");
        (, uint64 erc1271Gas,,,) = vm.lastCallGas();
        uint256 totalGas = _eip7623Total(erc1271Gas, tokens);
        emit log_named_uint("v2 ERC-1271 capacity", cap);
        emit log_named_uint("v2 ERC-1271 isValidSignature gas", erc1271Gas);
        emit log_named_uint("v2 ERC-1271 calldata bytes", data.length);
        emit log_named_uint("v2 ERC-1271 zero bytes", zeros);
        emit log_named_uint("v2 ERC-1271 EIP-7623 tokens", tokens);
        emit log_named_uint("v2 ERC-1271 EIP-7623 total tx gas", totalGas);
        require(totalGas <= OSAKA_TX_GAS_CAP, "ERC-1271 gas used exceeds Osaka cap");
        // Fits within the Osaka EIP-7825 cap even after EIP-150 63/64 forwarding across nested calls.
        require(
            signer.isValidSignature{gas: _osakaExecutionBudget(tokens)}(safeTxHash, envelope) == ERC1271_MAGIC,
            "ERC-1271 exceeds Osaka gas cap"
        );
    }

    /// @dev EIP-7825 caps the gas limit, not gas used. Proxy -> singleton -> signer -> adapter -> verifier is four
    ///      nested calls, and EIP-150 withholds 1/64 at each one. The caller then runs the same calldata without a
    ///      cap, so gas is the only reason for this failure. If this starts failing, Safe fits: update the docs.
    function _checkSafeFailsAtOsakaCap(ISafe safe, bytes memory execData) private {
        (, uint256 tokens) = _calldataTokens(execData);
        // --isolate runs this CALL as a transaction and charges its calldata from the forwarded gas,
        // so subtracting the calldata cost here as well would test a limit about 1.9M gas below the cap.
        uint256 gasLimit = _usesIsolatedCalls() ? OSAKA_TX_GAS_CAP - 21_000 : _osakaExecutionBudget(tokens);
        (bool ok,) = address(safe).call{gas: gasLimit}(execData);
        require(!ok, "Safe now executes at the Osaka gas limit");
        require(safe.nonce() == 0 && TARGET.balance == 0, "capped Safe state");
    }

    function _usesIsolatedCalls() private returns (bool) {
        // Foundry measures an empty CALL as a 21,000-gas transaction under --isolate.
        (bool ok,) = address(0).call("");
        (, uint64 used,,,) = vm.lastCallGas();
        require(ok && (used == 0 || used == 21_000), "unexpected CALL gas accounting");
        return used == 21_000;
    }

    function _logSafeGas(uint256 cap, bytes memory execData, bool isolatedCall) private {
        (, uint64 used,, int64 refund,) = vm.lastCallGas();
        (uint256 zeros, uint256 tokens) = _calldataTokens(execData);
        require(refund == 0, "unexpected Safe gas refund");
        uint256 execGas = used;
        if (isolatedCall) {
            // The benchmark is above the calldata floor, so isolate reports execution plus intrinsic gas.
            require(used > 21_000 + 10 * tokens, "unexpected Safe calldata floor");
            execGas -= 21_000 + 4 * tokens;
        }
        uint256 totalGas = _eip7623Total(execGas, tokens);
        uint256 worstCaseGas = _eip7623Total(execGas, 4 * execData.length);
        emit log_named_uint("v2 Safe capacity", cap);
        emit log_named_uint("v2 Safe execTransaction execution gas", execGas);
        emit log_named_uint("v2 Safe execTransaction refund", uint64(refund));
        emit log_named_uint("v2 Safe execTransaction calldata bytes", execData.length);
        emit log_named_uint("v2 Safe execTransaction zero bytes", zeros);
        emit log_named_uint("v2 Safe execTransaction EIP-7623 tokens", tokens);
        emit log_named_uint("v2 Safe execTransaction EIP-7623 total tx gas", totalGas);
        emit log_named_uint("v2 Safe execTransaction worst-case nonzero tx gas", worstCaseGas);
        // Regression bound on gas used only. It does not show that the transaction fits the gas limit,
        // see _checkSafeFailsAtOsakaCap.
        require(worstCaseGas <= OSAKA_TX_GAS_CAP, "Safe worst-case gas used exceeds Osaka cap");
    }

    function testV2SafeLiveRejectsCorruptProofAndExpiredWindow() public {
        bytes memory proof = vm.readFileBinary(C64_FIXTURE);
        ISafe safe = _deploySafeUninit();
        (FixtureSafeV2BenchmarkSigner signer,) = _setupBenchmarkSigner(safe, proof);

        // Corrupt last proof byte -> Safe reverts
        proof[proof.length - 1] ^= 0x01;
        (bool ok,) = address(safe).call(_safeExecCalldata(address(signer), 1, 3600, proof));
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "corrupt proof");
        proof[proof.length - 1] ^= 0x01;

        // Expired window -> Safe reverts
        vm.warp(3601);
        (ok,) = address(safe).call(_safeExecCalldata(address(signer), 1, 3600, proof));
        require(!ok && safe.nonce() == 0 && TARGET.balance == 0, "expired window");
    }

    // ---------------------------------------------------------------- helpers

    function _policy(uint256 cap, uint256 epoch) private pure returns (uint256) {
        return (uint256(0x01000700 | cap) << 224) | (1 << 160) | (epoch << 96);
    }

    function _deploySafeUninit() private returns (ISafe safe) {
        bytes memory proxy = vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/SafeProxy.bin");
        safe = ISafe(address(new SafeRuntime(proxy, safeSingleton)));
        require(address(safe).codehash == 0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f, "proxy");
        require(safe.masterCopy() == safeSingleton, "masterCopy");
    }

    function _setupSafe(ISafe safe, address owner) private {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, address(0));
        vm.deal(address(safe), 1);
    }

    function _deploySafe(address owner) private returns (ISafe safe) {
        safe = _deploySafeUninit();
        _setupSafe(safe, owner);
    }

    function _safeHash(ISafe safe) private view returns (bytes32) {
        return safe.getTransactionHash(TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), safe.nonce());
    }

    function _safeExecCalldata(address signerAddr, uint64 validAfter, uint64 validUntil, bytes memory proof)
        private
        pure
        returns (bytes memory)
    {
        bytes memory sig = abi.encodePacked(validAfter, validUntil, proof);
        bytes memory signatures = abi.encodePacked(uint256(uint160(signerAddr)), uint256(65), uint8(0), sig.length, sig);
        return
            abi.encodeCall(ISafe.execTransaction, (TARGET, 1, "quorum", 0, 0, 0, 0, address(0), address(0), signatures));
    }

    function _wireProof(
        SafeFp4Compact128V2Signer signer,
        bytes32 safeTxHash,
        uint64 validAfter,
        uint64 validUntil,
        uint8 tag
    ) private view returns (bytes memory) {
        bytes memory preimage = signer.actionPreimage(safeTxHash, validAfter, validUntil);
        bytes32 digest = keccak256(preimage);
        return abi.encodePacked(
            signer.ROSTER_ROOT_HI(),
            signer.ROSTER_ROOT_LO(),
            digest,
            signer.POLICY_WORD(),
            tag,
            preimage,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _calldataTokens(bytes memory data) private pure returns (uint256 zeros, uint256 tokens) {
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        tokens = 4 * data.length - 3 * zeros;
    }

    function _osakaExecutionBudget(uint256 tokens) private pure returns (uint256) {
        return OSAKA_TX_GAS_CAP - 21_000 - 4 * tokens;
    }

    function _eip7623Total(uint256 execution, uint256 tokens) private pure returns (uint256) {
        uint256 standard = execution + 4 * tokens;
        uint256 floor = 10 * tokens;
        return 21_000 + (standard > floor ? standard : floor);
    }
}
