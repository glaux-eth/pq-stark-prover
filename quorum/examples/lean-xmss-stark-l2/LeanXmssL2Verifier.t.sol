// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../IQuorumVerifier.sol";
import {LeanXmssL2AirEval, LeanXmssL2Constants as C} from "./LeanXmssL2AirEval.sol";
import {ILeanXmssL2Verifier, LeanXmssL2Verifier} from "./LeanXmssL2Verifier.sol";
import {LeanXmssStarkErc8569Adapter, LeanXmssVerifierCall} from "./LeanXmssStarkErc8569Adapter.sol";

interface LeanXmssVm {
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function exists(string calldata path) external view returns (bool);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract RevertingMockVerifier is ILeanXmssL2Verifier {
    function PROGRAM_ID() external pure override returns (bytes32) {
        return C.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, bytes32, uint256, bytes calldata) external pure override returns (bool) {
        revert("boom");
    }
}

contract WrongProgramIdMockVerifier is ILeanXmssL2Verifier {
    function PROGRAM_ID() external pure override returns (bytes32) {
        return keccak256("wrong.program.id");
    }

    function verifyQuorumProof(bytes32, bytes32, uint256, bytes calldata) external pure override returns (bool) {
        return true;
    }
}

contract StubAcceptingVerifier is ILeanXmssL2Verifier {
    function PROGRAM_ID() external pure override returns (bytes32) {
        return C.PROGRAM_ID;
    }

    function verifyQuorumProof(bytes32, bytes32, uint256, bytes calldata) external pure override returns (bool) {
        return true;
    }
}

/// @notice Unit, cross-language vector, pinning, delegation, and fail-closed negative tests.
contract LeanXmssAdapterAndWireTest {
    LeanXmssVm internal constant vm = LeanXmssVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    LeanXmssL2AirEval internal airEval;
    LeanXmssL2Verifier internal verifier;
    LeanXmssStarkErc8569Adapter internal adapter;

    function setUp() public {
        airEval = new LeanXmssL2AirEval();
        verifier = new LeanXmssL2Verifier(address(airEval));
        adapter = new LeanXmssStarkErc8569Adapter(address(verifier));
    }

    function _policy(uint256 k, uint256 policyEpoch) internal pure returns (uint256) {
        return (uint256(0x01000710) << 224) | (k << 160) | (policyEpoch << 96);
    }

    function testErc165AndErc8569Selector() public view {
        require(type(IQuorumVerifier).interfaceId == bytes4(0xcf61b5e4), "ERC-8569 selector");
        require(adapter.supportsInterface(bytes4(0x01ffc9a7)), "IERC165");
        require(adapter.supportsInterface(bytes4(0xcf61b5e4)), "IQuorumVerifier");
        require(!adapter.supportsInterface(bytes4(0xffffffff)), "0xffffffff must be false");
        require(!adapter.supportsInterface(bytes4(0x00000000)), "0x00000000 must be false");
        require(adapter.PROGRAM_ID() == keccak256("glaux.quorum.leanxmss.l2.v1"), "PROGRAM_ID");
        require(verifier.PROGRAM_ID() == adapter.PROGRAM_ID(), "verifier PROGRAM_ID");
    }

    function testPinningRejectsEmptyEip7702AndWrongProgramId() public {
        // Verifier constructor rejects EOA, 0xef0100 delegation indicator, and wrong runtime code.
        vm.expectRevert(LeanXmssL2Verifier.InvalidAirEval.selector);
        new LeanXmssL2Verifier(address(0xBEEF));

        address delegatedEval = address(0x770201);
        vm.etch(delegatedEval, hex"ef01001122334455667788990011223344556677889900");
        vm.expectRevert(LeanXmssL2Verifier.InvalidAirEval.selector);
        new LeanXmssL2Verifier(delegatedEval);

        vm.expectRevert(LeanXmssL2Verifier.InvalidAirEval.selector);
        new LeanXmssL2Verifier(address(this));

        // Adapter constructor rejects EOA, 0xef0100 delegation indicator, and wrong PROGRAM_ID.
        vm.expectRevert(LeanXmssVerifierCall.InvalidVerifier.selector);
        new LeanXmssStarkErc8569Adapter(address(0xCAFE));

        address delegatedVerifier = address(0x770202);
        vm.etch(delegatedVerifier, hex"ef0100aabbccddeeff00112233445566778899aabbccdd");
        vm.expectRevert(LeanXmssVerifierCall.InvalidVerifier.selector);
        new LeanXmssStarkErc8569Adapter(delegatedVerifier);

        WrongProgramIdMockVerifier wrongPid = new WrongProgramIdMockVerifier();
        vm.expectRevert(LeanXmssStarkErc8569Adapter.InvalidProgramId.selector);
        new LeanXmssStarkErc8569Adapter(address(wrongPid));
    }

    function testDelegatecallGuardAndRevertIsolationAndCodehashDrift() public {
        RevertingMockVerifier rev = new RevertingMockVerifier();
        LeanXmssStarkErc8569Adapter revAdapter = new LeanXmssStarkErc8569Adapter(address(rev));
        bytes memory dummy = new bytes(285 + 10520);
        require(!revAdapter.verifyQuorum(bytes32(uint256(1)), bytes32(uint256(2)), _policy(1, 1), dummy), "isolated");

        // Delegatecall into adapter must fail closed (`address(this) != SELF`).
        StubAcceptingVerifier stub = new StubAcceptingVerifier();
        LeanXmssStarkErc8569Adapter stubAdapter = new LeanXmssStarkErc8569Adapter(address(stub));
        require(stubAdapter.verifyQuorum(bytes32(uint256(1)), bytes32(uint256(2)), _policy(1, 1), dummy), "direct ok");
        (bool dcSuccess, bytes memory dcData) = address(stubAdapter)
            .delegatecall(
                abi.encodeCall(
                    IQuorumVerifier.verifyQuorum, (bytes32(uint256(1)), bytes32(uint256(2)), _policy(1, 1), dummy)
                )
            );
        require(dcSuccess && dcData.length == 32 && !abi.decode(dcData, (bool)), "delegatecall must return false");

        // Runtime codehash drift on pinned verifier fails closed.
        vm.etch(address(stub), hex"60006000fd");
        require(!stubAdapter.verifyQuorum(bytes32(uint256(1)), bytes32(uint256(2)), _policy(1, 1), dummy), "drift");
    }

    function testPolicyValidationRejectsMalformedWords() public view {
        require(verifier.thresholdOf(_policy(1, 1)) == 1, "k=1");
        require(verifier.thresholdOf(_policy(16, 42)) == 16, "k=16");
        require(verifier.thresholdOf(_policy(0, 1)) == 0, "k=0");
        require(verifier.thresholdOf(_policy(17, 1)) == 0, "k=17");
        require(verifier.thresholdOf(_policy(1, 0)) == 0, "epoch=0");
        // Weight mode (mode = 1) rejected.
        require(verifier.thresholdOf(_policy(4, 1) | (uint256(1) << 240)) == 0, "weight mode");
        // Wrong capacity (64) rejected.
        uint256 cap64Policy = (uint256(0x01000740) << 224) | (uint256(4) << 160) | (uint256(1) << 96);
        require(verifier.thresholdOf(cap64Policy) == 0, "C=64");
        // Reserved bits nonzero rejected.
        require(verifier.thresholdOf(_policy(4, 1) | 1) == 0, "low reserved");
        require(verifier.thresholdOf(_policy(4, 1) | (uint256(1) << 200)) == 0, "mid reserved");
    }

    function testCanonicalLittleEndianMessageWordsAndK384QuarticSqueezeVector() public view {
        // Cross-check messageWords against `lean_xmss_poseidon::message_words` for 0x000102...1f.
        bytes32 seq = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
        uint64[5] memory w = verifier.messageWords(seq);
        require(w[0] == 0x0006050403020100, "limb 0");
        require(w[1] == 0x000d0c0b0a090807, "limb 1");
        require(w[2] == 0x0014131211100f0e, "limb 2");
        require(w[3] == 0x001b1a1918171615, "limb 3");
        require(w[4] == 0x000000001f1e1d1c, "limb 4");

        // Cross-check K384 quartic squeeze with leading 0x0f domain transition against
        // `crates/pq-hash/src/k384.rs::solidity_draws_and_quartic_squeeze_domain`.
        bytes32 initHi = 0xd75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0;
        uint128 initLo = 0xaa568e2452c92bf70c9161a36e750ad2;
        (uint256 challenge, bytes32 nextHi, uint128 nextLo) = verifier.squeezeQuarticForTest(initHi, initLo);
        uint256 expected = (uint256(0x290b0dd859b1e61f) << 192) | (uint256(0x3e7dab8e8d9e4e9e) << 128)
            | (uint256(0xba2143250fb277a9) << 64) | uint256(0x8683442af2a2a689);
        require(challenge == expected, "K384 0x0f quartic challenge mismatch");
        require(nextHi == 0x8683442af2a2a6893f27afcef02d340bf8bcd3c89d989c8b907098cc2a69ffba, "K384 nextHi");
        require(nextLo == 0xc20298c6a079428976f5ac64f6164377, "K384 nextLo");
    }
}

/// @notice Real distinct-key `C = 16` (`H = 32`) L2 STARK fixture verification, Prague/Osaka `--isolate`
///         gas benchmark, and full wire tampering suite.
contract LeanXmssL2FixtureBenchmarkTest {
    event log_named_uint(string key, uint256 val);

    LeanXmssVm internal constant vm = LeanXmssVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string internal constant FIXTURE_PATH = "./quorum/vectors/quorum/lean-xmss-l2-c16.bin";
    bytes32 internal constant FIXTURE_ACTION_DIGEST = keccak256("glaux.quorum.leanxmss.l2.c16.action.v1");
    uint256 internal constant FIXTURE_POLICY = (uint256(0x01000710) << 224) | (uint256(16) << 160) | (uint256(1) << 96);
    uint256 internal constant RECORD_BYTES = 285;

    LeanXmssL2AirEval internal airEval;
    LeanXmssL2Verifier internal verifier;
    LeanXmssStarkErc8569Adapter internal adapter;

    function setUp() public {
        airEval = new LeanXmssL2AirEval();
        verifier = new LeanXmssL2Verifier(address(airEval));
        adapter = new LeanXmssStarkErc8569Adapter(address(verifier));
    }

    function _rosterRootFromRecord0(bytes memory wire) internal pure returns (bytes32 node) {
        uint256 index = uint8(wire[0]);
        bytes memory pk = new bytes(56);
        assembly ("memory-safe") {
            mcopy(add(pk, 32), add(add(wire, 32), 1), 56)
        }
        node = keccak256(abi.encodePacked(bytes1(0x00), pk));
        for (uint256 h; h < 7; ++h) {
            bytes32 sib;
            uint256 off = 57 + h * 32;
            assembly ("memory-safe") {
                sib := mload(add(add(wire, 32), off))
            }
            if ((index & 1) == 0) {
                node = keccak256(abi.encodePacked(node, sib));
            } else {
                node = keccak256(abi.encodePacked(sib, node));
            }
            index >>= 1;
        }
    }

    function testLeanXmssC16DirectVerifyQuorumProofGasBenchmark() public {
        require(vm.exists(FIXTURE_PATH), "missing C16 fixture");
        bytes memory wire = vm.readFileBinary(FIXTURE_PATH);
        bytes32 rosterRoot = _rosterRootFromRecord0(wire);

        bool directOk = verifier.verifyQuorumProof(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire);
        (, uint64 directGas,,,) = vm.lastCallGas();
        require(directOk, "C16 leanXMSS direct verifyQuorumProof rejected");
        emit log_named_uint("leanXMSS C=16 direct verifyQuorumProof gas", directGas);
    }

    function testLeanXmssC16FixtureVerifyAndGasBenchmark() public {
        require(vm.exists(FIXTURE_PATH), "missing C16 fixture");
        bytes memory wire = vm.readFileBinary(FIXTURE_PATH);
        bytes32 rosterRoot = _rosterRootFromRecord0(wire);

        bool ok = adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire);
        (, uint64 callGas,,,) = vm.lastCallGas();
        require(ok, "C16 leanXMSS STARK L2 fixture rejected");
        emit log_named_uint("leanXMSS C=16 ERC-8569 verifyQuorum gas", callGas);
        emit log_named_uint("leanXMSS C=16 wire bytes", wire.length);
    }

    function testLeanXmssC16RejectsAllTamperingClasses() public view {
        require(vm.exists(FIXTURE_PATH), "missing C16 fixture");
        bytes memory wire = vm.readFileBinary(FIXTURE_PATH);
        bytes32 rosterRoot = _rosterRootFromRecord0(wire);

        // 1. Zero or wrong roster root.
        require(!adapter.verifyQuorum(bytes32(0), FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "zero root");
        require(
            !adapter.verifyQuorum(rosterRoot ^ bytes32(uint256(1)), FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire),
            "wrong root"
        );

        // 2. Wrong actionDigest (tests canonical messageWords + statementHash binding).
        require(
            !adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST ^ bytes32(uint256(1)), FIXTURE_POLICY, wire),
            "wrong digest"
        );

        // 3. Wrong policy epoch or threshold.
        uint256 wrongEpochPolicy = (uint256(0x01000710) << 224) | (uint256(16) << 160) | (uint256(2) << 96);
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, wrongEpochPolicy, wire), "wrong policy");

        // 4. Aliased roster index (>= 128) on last signer.
        uint256 lastRec = 15 * RECORD_BYTES;
        wire[lastRec] = bytes1(uint8(wire[lastRec]) | 0x80);
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "aliased index");
        wire[lastRec] = bytes1(uint8(wire[lastRec]) & 0x7f);

        // 5. Non-canonical Goldilocks word (>= P = 0xffffffff00000001) in public key.
        bytes8 savedLimb;
        assembly ("memory-safe") {
            savedLimb := mload(add(wire, 33))
            mstore8(add(wire, 33), 0xff)
            mstore8(add(wire, 34), 0xff)
            mstore8(add(wire, 35), 0xff)
            mstore8(add(wire, 36), 0xff)
            mstore8(add(wire, 37), 0x00)
            mstore8(add(wire, 38), 0x00)
            mstore8(add(wire, 39), 0x00)
            mstore8(add(wire, 40), 0x01)
        }
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "non-canonical pk");
        for (uint256 b; b < 8; ++b) {
            wire[1 + b] = savedLimb[b];
        }

        // 6. Tampered signer XMSS epoch.
        wire[RECORD_BYTES - 1] ^= 0x01;
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "tampered epoch");
        wire[RECORD_BYTES - 1] ^= 0x01;

        // 7. Tampered L2 OOD word.
        uint256 oodByte = 16 * RECORD_BYTES + 256;
        wire[oodByte] ^= 0x01;
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "tampered OOD");
        wire[oodByte] ^= 0x01;

        // 8. Tampered K320 multiproof suffix byte.
        uint256 tailByte = wire.length - 13;
        wire[tailByte] ^= 0x01;
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "tampered K320");
        wire[tailByte] ^= 0x01;

        // 9. Appended trailing byte rejected.
        bytes memory extra = abi.encodePacked(wire, bytes1(0x00));
        require(!adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, extra), "trailing byte");

        // Control: restored wire still verifies cleanly.
        require(adapter.verifyQuorum(rosterRoot, FIXTURE_ACTION_DIGEST, FIXTURE_POLICY, wire), "restored C16");
    }
}
