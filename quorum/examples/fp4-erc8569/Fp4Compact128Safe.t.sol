// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {mockQuorumInterfaces, rejectedCodeTargets} from "../CodePrefixFixtures.sol";
import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {
    Fp4Compact128Erc8569Adapter,
    Fp4VerifierCall,
    IFp4Compact128ProofVerifier
} from "./Fp4Compact128Erc8569Adapter.sol";
import {
    Fp4Compact128Erc1271Core,
    IERC1271,
    SafeFp4Compact128Signer,
    safe9of12Policy
} from "./SafeFp4Compact128Signer.sol";
import {QuorumCompact128RecursiveVerifier} from "../../contracts/src/QuorumCompact128RecursiveVerifier.sol";
import {QuorumCompact128Wire as Wire} from "../../contracts/src/QuorumCompact128Wire.sol";
import {QuorumFp4Wire as BaseWire} from "../../contracts/src/QuorumFp4Wire.sol";
import {QuorumTestBase} from "../../contracts/test/QuorumVerifierWire.t.sol";
import {QuorumActionTarget} from "../../contracts/test/QuorumFullE2E.t.sol";

interface ISafe {
    function VERSION() external view returns (string memory);
    function masterCopy() external view returns (address);
    function setup(address[] memory, uint256, address, bytes memory, address, address, uint256, address) external;
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getModulesPaginated(address, uint256) external view returns (address[] memory, address);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256
    ) external view returns (bytes32);
    function execTransaction(
        address,
        uint256,
        bytes memory,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address,
        bytes memory
    ) external payable returns (bool);
}

/// @dev Deploys vendored Safe 1.5.0 / SafeProxy runtime bytecode with its constructor storage slots initialized.
contract SafeRuntime {
    address private proxySingleton; // slot 0
    uint256[3] private reserved;
    uint256 private safeThreshold; // slot 4

    constructor(bytes memory runtime, address singleton) {
        if (singleton == address(0)) safeThreshold = 1;
        else proxySingleton = singleton;
        assembly ("memory-safe") {
            return(add(runtime, 32), mload(runtime))
        }
    }
}

/// @dev Test-only Safe owner subclass that runs the exact SafeFp4Compact128Signer envelope, window, and digest
///      computation, then binds the single expected Safe tx hash to the committed C16 fixture digest so the
///      real Safe 1.5.0 -> ERC-1271 -> ERC-8569 -> QuorumCompact128RecursiveVerifier path can be benchmarked.
contract FixtureSafeBenchmarkSigner is SafeFp4Compact128Signer {
    bytes32 public immutable EXPECTED_SAFE_TX_HASH;
    bytes32 public immutable FIXTURE_ACTION_DIGEST;

    constructor(
        address verifier,
        bytes32 rosterRootHi,
        bytes16 rosterRootLo,
        uint256 policyWord,
        bytes32 expectedSafeTxHash,
        bytes32 fixtureActionDigest
    ) SafeFp4Compact128Signer(verifier, rosterRootHi, rosterRootLo, policyWord) {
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

/// @dev Test-only verifier running exact QuorumCompact128Wire.parse without the STARK backend,
///      used to verify production SafeFp4Compact128Signer 9-of-12 execute preimage binding end to end.
contract Compact128WireProbe is IFp4Compact128ProofVerifier {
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

contract WrongProgramIdVerifier {
    function PROGRAM_ID() external pure returns (bytes32) {
        return keccak256("wrong.program.id");
    }

    function verifyQuorumProof(bytes32, uint256, bytes calldata) external pure returns (bool) {
        return true;
    }
}

contract RevertingCompactVerifier is IFp4Compact128ProofVerifier {
    error Boom();

    function PROGRAM_ID() external pure override returns (bytes32) {
        return Wire.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, uint256, bytes calldata) external pure override returns (bool) {
        revert Boom();
    }
}

contract MalformedReturnVerifier is IFp4Compact128ProofVerifier {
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

contract AlwaysTrueErc165Stub {
    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

contract RevertingErc8569Adapter is IQuorumVerifier {
    error AdapterBoom();

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IQuorumVerifier).interfaceId;
    }

    function verifyQuorum(bytes32, bytes32, uint256, bytes calldata) external pure override returns (bool) {
        revert AdapterBoom();
    }
}

contract DelegateProxy {
    function callVerify(address adapter, bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        returns (bool ok, bytes memory ret)
    {
        (ok, ret) = adapter.delegatecall(
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (rosterRoot, actionDigest, policy, proof))
        );
    }

    function callIsValidSignature(address signer, bytes32 hash, bytes calldata sig)
        external
        returns (bool ok, bytes memory ret)
    {
        (ok, ret) = signer.delegatecall(abi.encodeCall(IERC1271.isValidSignature, (hash, sig)));
    }
}

contract Fp4Compact128SafeTest is QuorumTestBase {
    string private constant COMPACT_FIXTURE = "quorum/vectors/quorum/fp4-compact128-c16-test.bin";
    string private constant V060_FIXTURE = "quorum/vectors/quorum/fp4-c16-test.bin";
    bytes32 private constant FIXTURE_KECCAK = 0xfd59c17dfcfcef222dd67ddd172a87f8f994762fe777d290ed13cf56d17862a1;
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
    QuorumCompact128RecursiveVerifier private verifier;
    Fp4Compact128Erc8569Adapter private adapter;
    address private safeSingleton;

    bytes32 private fixtureRootHi;
    bytes16 private fixtureRootLo;
    bytes32 private fixtureRosterRoot;
    bytes32 private fixtureDigest;
    uint256 private fixturePolicy;

    event log_named_uint(string key, uint256 value);

    function setUp() public {
        vm.chainId(1);
        vm.warp(1);

        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);
        require(keccak256(proof) == FIXTURE_KECCAK, "fixture hash");
        require(proof.length == 125_985 && proof.length < 131_072, "fixture wire");
        (fixtureRootHi, fixtureRootLo, fixtureDigest, fixturePolicy) = _statement(proof);
        fixtureRosterRoot = keccak256(abi.encodePacked(fixtureRootHi, fixtureRootLo));

        transcript = _deploy("QuorumCompact128TranscriptAndFri");
        binder = _deploy("QuorumFp4WrapBinding");
        wrap = _deploy("QuorumFp4WrapAirEval");
        rec = _deploy("QuorumFp4RecAirEval");
        fold = _deploy("QuorumFp4FoldEval");
        windows = _deploy("QuorumFp4WindowEval");
        verifier = QuorumCompact128RecursiveVerifier(
            _deploy("QuorumCompact128RecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold, windows))
        );
        adapter = new Fp4Compact128Erc8569Adapter(address(verifier));

        safeSingleton =
            address(new SafeRuntime(vm.readFileBinary("quorum/vectors/quorum/safe-1.5.0/Safe.bin"), address(0)));
        require(
            safeSingleton.codehash == 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2, "Safe.bin"
        );
        require(ISafe(safeSingleton).getThreshold() == 1, "singleton threshold");

        vm.etch(TARGET, type(QuorumActionTarget).runtimeCode);
    }

    // ---------------------------------------------------------------- adapter tests

    function testAdapterInterfaceAndConstructorGuards() public {
        require(type(IERC165).interfaceId == 0x01ffc9a7, "ERC-165 id");
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4, "ERC-8569 id");
        require(adapter.supportsInterface(0x01ffc9a7), "supports ERC-165");
        require(adapter.supportsInterface(0xcf61b5e4), "supports IQuorumVerifier");
        require(!adapter.supportsInterface(0xffffffff), "rejects 0xffffffff");
        require(!adapter.supportsInterface(0x12345678), "rejects unknown id");
        require(adapter.PROGRAM_ID() == Wire.PROGRAM_ID, "program id");
        require(adapter.SELF() == address(adapter), "self");
        require(adapter.PROOF_VERIFIER() == address(verifier), "verifier");
        require(adapter.VERIFIER_CODE_HASH() == address(verifier).codehash, "codehash pin");

        address[6] memory targets = rejectedCodeTargets(address(verifier));
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
            new Fp4Compact128Erc8569Adapter(targets[i]);
        }
        address compatibleVerifier = targets[0];
        vm.etch(compatibleVerifier, bytes.concat(address(verifier).code, hex"00ef01"));
        new Fp4Compact128Erc8569Adapter(compatibleVerifier);

        WrongProgramIdVerifier wrongProg = new WrongProgramIdVerifier();
        vm.expectRevert(Fp4Compact128Erc8569Adapter.InvalidProgramId.selector);
        new Fp4Compact128Erc8569Adapter(address(wrongProg));

        vm.expectRevert(Fp4Compact128Erc8569Adapter.InvalidProgramId.selector);
        new Fp4Compact128Erc8569Adapter(address(safeSingleton));
    }

    function testAdapterLiveVerifyQuorumAndGas() public {
        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);
        require(adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "adapter live proof");
        (, uint64 used,,,) = vm.lastCallGas();
        bytes memory data =
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (fixtureRosterRoot, fixtureDigest, fixturePolicy, proof));
        (uint256 zeros, uint256 tokens, uint256 total) = _txGas(used, 0, data);
        emit log_named_uint("adapter wire bytes", proof.length);
        emit log_named_uint("adapter verifyQuorum gas", used);
        emit log_named_uint("adapter calldata bytes", data.length);
        emit log_named_uint("adapter zero bytes", zeros);
        emit log_named_uint("adapter EIP-7623 tokens", tokens);
        emit log_named_uint("adapter EIP-7623 total tx gas", total);
        require(total <= OSAKA_TX_GAS_CAP, "adapter exceeds Osaka cap");
    }

    function testAdapterRejectsMalformedStatementsAndProofs() public view {
        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);

        // Wrong public statement inputs
        require(!adapter.verifyQuorum(bytes32(uint256(fixtureRosterRoot) ^ 1), fixtureDigest, fixturePolicy, proof));
        require(!adapter.verifyQuorum(fixtureRosterRoot, bytes32(uint256(fixtureDigest) ^ 1), fixturePolicy, proof));
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, safe9of12Policy(1), proof));
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, safe9of12Policy(0), proof));

        // Short / padded / truncated proofs
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, ""));
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, new bytes(112)));
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, bytes.concat(proof, hex"00")));
        bytes memory truncated = new bytes(proof.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = proof[i];
        }
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, truncated));

        // Corrupted tags and proof slices
        uint256[5] memory offsets = [
            uint256(112),
            OUTER + Wire.L2_HEADER_BYTES - 1,
            OUTER + Wire.L2_HEADER_BYTES + 22 * 680 + 39,
            OUTER + Wire.L2_HEADER_BYTES,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof));
            proof[offsets[i]] ^= 0x01;
        }
        proof[112] = 0x80;
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "v0.6.0 tag");
        proof[112] = 0x00;
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "cubic tag");
        proof[112] = bytes1(Wire.TAG_EXECUTE);

        // Non-canonical 48-byte roster root (>= Goldilocks P)
        bytes memory nonCanon =
            abi.encodePacked(bytes32(type(uint256).max), bytes16(0), fixtureDigest, fixturePolicy, Wire.TAG_EXECUTE);
        bytes32 nonCanonRoot = keccak256(abi.encodePacked(bytes32(type(uint256).max), bytes16(0)));
        require(!adapter.verifyQuorum(nonCanonRoot, fixtureDigest, fixturePolicy, nonCanon), "non-canonical root");

        // Cross-profile v0.6.0 fixture must be rejected
        bytes memory v060 = vm.readFileBinary(V060_FIXTURE);
        (bytes32 vHi, bytes16 vLo, bytes32 vDigest, uint256 vPolicy) = _statement(v060);
        require(!adapter.verifyQuorum(keccak256(abi.encodePacked(vHi, vLo)), vDigest, vPolicy, v060), "cross-profile");
    }

    function testAdapterIsolatesRevertsAndCodehashDrift() public {
        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);

        // Delegatecall into adapter returns false
        DelegateProxy proxy = new DelegateProxy();
        (bool ok, bytes memory ret) =
            proxy.callVerify(address(adapter), fixtureRosterRoot, fixtureDigest, fixturePolicy, proof);
        require(ok && ret.length == 32 && !abi.decode(ret, (bool)), "delegatecall");

        // Reverting verifier is converted cleanly into false (no revert propagation)
        RevertingCompactVerifier revVerifier = new RevertingCompactVerifier();
        Fp4Compact128Erc8569Adapter revAdapter = new Fp4Compact128Erc8569Adapter(address(revVerifier));
        require(!revAdapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "reverting verifier");

        // Non-canonical return data (empty, word == 2, 64 bytes) is rejected
        for (uint8 mode; mode < 3; ++mode) {
            MalformedReturnVerifier mal = new MalformedReturnVerifier(mode);
            Fp4Compact128Erc8569Adapter malAdapter = new Fp4Compact128Erc8569Adapter(address(mal));
            require(!malAdapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "malformed ret");
        }

        // Swapping one of the 6 pinned helpers causes verifyQuorum to return false without reverting
        bytes memory savedTranscript = transcript.code;
        vm.etch(transcript, hex"60006000fd"); // reverting helper
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "swapped transcript");
        vm.etch(transcript, savedTranscript);

        bytes memory savedWindows = windows.code;
        vm.etch(windows, hex"600160005260206000f3"); // swapped window helper
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "swapped windows");
        vm.etch(windows, savedWindows);

        // Swapping the verifier contract itself is rejected by EXTCODEHASH pin
        bytes memory savedVerifier = address(verifier).code;
        vm.etch(address(verifier), hex"600160005260206000f3");
        require(!adapter.verifyQuorum(fixtureRosterRoot, fixtureDigest, fixturePolicy, proof), "swapped verifier");
        vm.etch(address(verifier), savedVerifier);
    }

    // ---------------------------------------------------------------- signer unit & guard tests

    function testSignerConfigAndConstructorGuards() public {
        uint256 councilPolicy = safe9of12Policy(1);
        require(councilPolicy == 0x0100071000000000000000090000000000000001000000000000000000000000, "9of12 policy");

        SafeFp4Compact128Signer signer =
            new SafeFp4Compact128Signer(address(adapter), fixtureRootHi, fixtureRootLo, councilPolicy);
        require(signer.SELF() == address(signer), "self");
        require(signer.QUORUM_VERIFIER() == address(adapter), "adapter");
        require(signer.QUORUM_VERIFIER_CODE_HASH() == address(adapter).codehash, "adapter pin");
        require(signer.ROSTER_ROOT() == fixtureRosterRoot, "roster root");
        require(signer.POLICY_WORD() == councilPolicy, "policy");
        require(signer.PROGRAM_ID() == Wire.PROGRAM_ID, "program id");
        require(signer.capacity() == 16 && signer.threshold() == 9 && signer.epoch() == 1, "policy fields");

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
            new SafeFp4Compact128Signer(targets[i], fixtureRootHi, fixtureRootLo, councilPolicy);
        }
        address compatibleAdapter = targets[0];
        vm.etch(compatibleAdapter, bytes.concat(address(adapter).code, hex"00ef01"));
        new SafeFp4Compact128Signer(compatibleAdapter, fixtureRootHi, fixtureRootLo, councilPolicy);

        // Raw recursive verifier does not implement ERC-165 IQuorumVerifier
        vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
        new SafeFp4Compact128Signer(address(verifier), fixtureRootHi, fixtureRootLo, councilPolicy);

        // Always-true ERC-165 stub must be rejected
        AlwaysTrueErc165Stub stub = new AlwaysTrueErc165Stub();
        vm.expectRevert(Fp4VerifierCall.InvalidVerifier.selector);
        new SafeFp4Compact128Signer(address(stub), fixtureRootHi, fixtureRootLo, councilPolicy);

        // Zero or non-canonical roster root
        vm.expectRevert(Fp4Compact128Erc1271Core.InvalidRoster.selector);
        new SafeFp4Compact128Signer(address(adapter), bytes32(0), bytes16(0), councilPolicy);
        vm.expectRevert(Fp4Compact128Erc1271Core.InvalidRoster.selector);
        new SafeFp4Compact128Signer(address(adapter), bytes32(type(uint256).max), bytes16(0), councilPolicy);

        // Invalid policy (epoch 0)
        vm.expectRevert(Fp4Compact128Erc1271Core.InvalidPolicy.selector);
        new SafeFp4Compact128Signer(address(adapter), fixtureRootHi, fixtureRootLo, safe9of12Policy(0));
    }

    function testSignerWindowTagDelegationAndRevertGuards() public {
        Compact128WireProbe probe = new Compact128WireProbe();
        Fp4Compact128Erc8569Adapter probeAdapter = new Fp4Compact128Erc8569Adapter(address(probe));
        uint256 councilPolicy = safe9of12Policy(1);
        SafeFp4Compact128Signer signer =
            new SafeFp4Compact128Signer(address(probeAdapter), fixtureRootHi, fixtureRootLo, councilPolicy);

        bytes32 h = keccak256("safe.tx.hash");

        // actionPreimage rejects validUntil == 0 and validAfter > validUntil
        vm.expectRevert(SafeFp4Compact128Signer.InvalidWindow.selector);
        signer.actionPreimage(h, 0, 0);
        vm.expectRevert(SafeFp4Compact128Signer.InvalidWindow.selector);
        signer.actionPreimage(h, 100, 99);

        // Build a structurally valid Compact128 wire proof for (h, 10, 20)
        bytes memory validProof = _wireProof(signer, h, 10, 20, Wire.TAG_EXECUTE);
        bytes memory sig = abi.encodePacked(uint64(10), uint64(20), validProof);

        // Short envelope (< 16 bytes)
        require(signer.isValidSignature(h, new bytes(15)) == ERC1271_INVALID, "short envelope");

        // Zero validUntil and inverted window return 0xffffffff (no revert)
        require(signer.isValidSignature(h, abi.encodePacked(uint64(0), uint64(0), validProof)) == ERC1271_INVALID);
        require(signer.isValidSignature(h, abi.encodePacked(uint64(20), uint64(10), validProof)) == ERC1271_INVALID);

        // Before validAfter
        vm.warp(9);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "before window");
        // Exact start boundary
        vm.warp(10);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "start boundary");
        // Exact end boundary
        vm.warp(20);
        require(signer.isValidSignature(h, sig) == ERC1271_MAGIC, "end boundary");
        // After validUntil
        vm.warp(21);
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "after window");

        // Explicit no-expiry approval (validUntil == type(uint64).max)
        vm.warp(1_000_000);
        bytes memory noExpiryProof = _wireProof(signer, h, 0, type(uint64).max, Wire.TAG_EXECUTE);
        require(
            signer.isValidSignature(h, abi.encodePacked(uint64(0), type(uint64).max, noExpiryProof)) == ERC1271_MAGIC,
            "no-expiry window"
        );

        // Non-execute tags (CANCEL 0x91, ROTATE 0x92, v0.6.0 0x80, cubic 0x00) rejected
        vm.warp(15);
        uint8[4] memory badTags = [Wire.TAG_CANCEL, Wire.TAG_ROTATE, uint8(0x80), uint8(0x00)];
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
        SafeFp4Compact128Signer revSigner =
            new SafeFp4Compact128Signer(address(revAdapter), fixtureRootHi, fixtureRootLo, councilPolicy);
        require(revSigner.isValidSignature(h, sig) == ERC1271_INVALID, "reverting adapter");

        // Swapped adapter codehash returns 0xffffffff
        bytes memory savedAdapter = address(probeAdapter).code;
        vm.etch(address(probeAdapter), hex"600160005260206000f3");
        require(signer.isValidSignature(h, sig) == ERC1271_INVALID, "swapped adapter");
        vm.etch(address(probeAdapter), savedAdapter);
    }

    function testSignerBindingRejectsOtherHashSignerChainAndWindow() public {
        address probeAdapter = address(new Fp4Compact128Erc8569Adapter(address(new Compact128WireProbe())));
        SafeFp4Compact128Signer signer =
            new SafeFp4Compact128Signer(probeAdapter, fixtureRootHi, fixtureRootLo, safe9of12Policy(1));
        SafeFp4Compact128Signer other =
            new SafeFp4Compact128Signer(probeAdapter, fixtureRootHi, fixtureRootLo, safe9of12Policy(1));
        bytes32 h = keccak256("safe.tx.hash");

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
            keccak256("glaux.quorum.stark.zk.v1.fp4.compact128"),
            fixtureRootHi,
            fixtureRootLo,
            safe9of12Policy(1)
        );
        bytes memory action = abi.encode(uint256(0), signer, uint256(0), uint256(0), h, uint256(10), uint256(20));
        return bytes.concat(domain, action);
    }

    // ---------------------------------------------------------------- Safe 1.5.0 E2E (9-of-12 wire binding)

    function testSafe9of12WireBindingE2E() public {
        Compact128WireProbe probe = new Compact128WireProbe();
        Fp4Compact128Erc8569Adapter probeAdapter = new Fp4Compact128Erc8569Adapter(address(probe));
        SafeFp4Compact128Signer signer =
            new SafeFp4Compact128Signer(address(probeAdapter), fixtureRootHi, fixtureRootLo, safe9of12Policy(1));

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
        require(ok && abi.decode(result, (bool)), "Safe 9of12 exec");
        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target called");

        // Replay rejected because Safe nonce incremented
        vm.deal(address(safe), 1);
        (ok,) = address(safe).call(callData);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "replay blocked");
    }

    // ---------------------------------------------------------------- Safe 1.5.0 live Fp4Compact128 proof & benchmark

    function testSafeLiveFp4Compact128ExecTransactionAndGas() public {
        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);
        ISafe safe = _deploySafeUninit();
        bytes32 safeTxHash = _safeHash(safe);

        FixtureSafeBenchmarkSigner signer = new FixtureSafeBenchmarkSigner(
            address(adapter), fixtureRootHi, fixtureRootLo, fixturePolicy, safeTxHash, fixtureDigest
        );
        _setupSafe(safe, address(signer));
        _checkSafePosture(safe, address(signer));

        // 1. Direct ERC-1271 validation through signer -> adapter -> QuorumCompact128RecursiveVerifier
        bytes memory envelope = abi.encodePacked(uint64(1), uint64(3600), proof);
        require(signer.isValidSignature(safeTxHash, envelope) == ERC1271_MAGIC, "ERC-1271 live proof");
        _logErc1271Gas(safeTxHash, envelope);

        require(
            signer.isValidSignature(bytes32(uint256(safeTxHash) ^ 1), envelope) == ERC1271_INVALID, "wrong safeTxHash"
        );

        // 2. Full Safe 1.5.0 execTransaction with real Fp4Compact128 proof
        bytes memory execData = _safeExecCalldata(address(signer), 1, 3600, proof);
        (bool ok, bytes memory result) = address(safe).call(execData);
        require(ok && abi.decode(result, (bool)), "Safe live execTransaction");
        _logSafeGas(execData);

        require(safe.nonce() == 1 && address(safe).balance == 0, "Safe post-state");
        require(TARGET.balance == 1 && QuorumActionTarget(payable(TARGET)).calls() == 1, "target post-state");

        // 3. Replay rejected on second execution
        vm.deal(address(safe), 1);
        (ok,) = address(safe).call(execData);
        require(!ok && safe.nonce() == 1 && TARGET.balance == 1, "Safe replay rejected");
    }

    function _checkSafePosture(ISafe safe, address expectedOwner) private view {
        address[] memory owners = safe.getOwners();
        require(safe.getThreshold() == 1 && owners.length == 1 && owners[0] == expectedOwner, "owners");
        (address[] memory modules,) = safe.getModulesPaginated(address(1), 1);
        require(modules.length == 0, "modules");
        require(keccak256(bytes(safe.VERSION())) == keccak256("1.5.0"), "Safe version");
        require(safe.nonce() == 0, "initial nonce");
    }

    function _logErc1271Gas(bytes32 safeTxHash, bytes memory envelope) private {
        (, uint64 erc1271Gas,,,) = vm.lastCallGas();
        bytes memory data = abi.encodeCall(IERC1271.isValidSignature, (safeTxHash, envelope));
        (uint256 zeros, uint256 tokens, uint256 totalGas) = _txGas(erc1271Gas, 0, data);
        emit log_named_uint("ERC-1271 isValidSignature gas", erc1271Gas);
        emit log_named_uint("ERC-1271 calldata bytes", data.length);
        emit log_named_uint("ERC-1271 zero bytes", zeros);
        emit log_named_uint("ERC-1271 EIP-7623 tokens", tokens);
        emit log_named_uint("ERC-1271 EIP-7623 total tx gas", totalGas);
        require(totalGas <= OSAKA_TX_GAS_CAP, "ERC-1271 exceeds Osaka cap");
    }

    function _logSafeGas(bytes memory execData) private {
        (, uint64 execGas,, int64 refund,) = vm.lastCallGas();
        (uint256 zeros, uint256 tokens, uint256 totalGas) = _txGas(execGas, uint64(refund), execData);
        uint256 worstCaseGas = _eip7623Total(execGas, 4 * execData.length);
        emit log_named_uint("Safe execTransaction execution gas", execGas);
        emit log_named_uint("Safe execTransaction refund", uint64(refund));
        emit log_named_uint("Safe execTransaction calldata bytes", execData.length);
        emit log_named_uint("Safe execTransaction zero bytes", zeros);
        emit log_named_uint("Safe execTransaction EIP-7623 tokens", tokens);
        emit log_named_uint("Safe execTransaction EIP-7623 total tx gas", totalGas);
        emit log_named_uint("Safe execTransaction worst-case nonzero tx gas", worstCaseGas);
    }

    function testSafeLiveFp4Compact128RejectsCorruptProofAndExpiredWindow() public {
        bytes memory proof = vm.readFileBinary(COMPACT_FIXTURE);
        ISafe safe = _deploySafeUninit();
        bytes32 safeTxHash = _safeHash(safe);

        FixtureSafeBenchmarkSigner signer = new FixtureSafeBenchmarkSigner(
            address(adapter), fixtureRootHi, fixtureRootLo, fixturePolicy, safeTxHash, fixtureDigest
        );
        _setupSafe(safe, address(signer));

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
        SafeFp4Compact128Signer signer,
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

    function _txGas(uint256 execGas, uint256 refund, bytes memory data)
        private
        pure
        returns (uint256 zeros, uint256 tokens, uint256 total)
    {
        for (uint256 i; i < data.length; ++i) {
            if (data[i] == 0) ++zeros;
        }
        tokens = 4 * data.length - 3 * zeros;
        total = _eip7623Total(execGas - refund, tokens);
    }

    function _eip7623Total(uint256 execution, uint256 tokens) private pure returns (uint256) {
        uint256 standard = execution + 4 * tokens;
        uint256 floor = 10 * tokens;
        return 21_000 + (standard > floor ? standard : floor);
    }
}
