// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IERC165, IQuorumVerifier} from "../../examples/IQuorumVerifier.sol";
import {ZeroDkgQuorumVerifierAdapter} from "../../examples/ZeroDkgQuorumVerifierAdapter.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../src/generated/QuorumRuntime.sol";
import {IQuorumProofVerifier, ZeroDkgQuorumController as Controller} from "../src/ZeroDkgQuorumController.sol";
import {QuorumTestBase, StatementVerifier} from "./QuorumVerifierWire.t.sol";

contract QuorumRotationE2ETest is QuorumTestBase {
    uint256 private constant STEP = 1 << 96;
    uint256 private constant NEXT = POLICY + STEP;
    bytes32 private constant B = bytes32(uint256(0x5678));
    uint256 private constant P = 0xffffffff00000001;

    Controller private controller;
    bool private targetCalled;
    IQuorumProofVerifier private verifier;

    function setUp() public {
        vm.chainId(1);
        vm.warp(100);
        // Synthetic proofs use the actual wire parser but skip the recursive STARK.
        verifier = IQuorumProofVerifier(_deployArtifact("SafeQuorumErc1271Signer.t.sol:SafeTxWireProbe", ""));
        controller = Controller(payable(_deploy("ZeroDkgQuorumController", abi.encode(verifier, ROOT, LO, POLICY))));
    }

    function _rotation() private pure returns (Controller.Rotation memory) {
        return Controller.Rotation(0, B, bytes16(uint128(42)), NEXT, 100, 200);
    }

    function _lo(bytes32 root) private pure returns (bytes16) {
        return root == B ? bytes16(uint128(42)) : LO;
    }

    function _wire(bytes32 root, uint256 policy, uint8 tag, bytes memory preimage) private pure returns (bytes memory) {
        return abi.encodePacked(
            root,
            _lo(root),
            keccak256(preimage),
            policy,
            tag,
            preimage,
            new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
    }

    function _domain(bytes32 tag, bytes32 root, uint256 policy) private view returns (bytes memory) {
        return abi.encode(tag, block.chainid, address(controller), Runtime.PROGRAM_ID, root, _lo(root), policy);
    }

    function _proof(bytes32 root, uint256 policy, Controller.Rotation memory r) private view returns (bytes memory) {
        return _wire(root, policy, 2, bytes.concat(_domain(Wire.ROTATE_TAG, root, policy), abi.encode(r)));
    }

    function _state(bytes32 root, uint256 policy, uint64 nonce) private view {
        require(
            abi.decode(_staticResult(address(controller), abi.encodeWithSignature("rosterRootHi()"), 32), (bytes32))
                == root,
            "root"
        );
        require(controller.rosterRootLo() == _lo(root), "low root");
        require(
            abi.decode(_staticResult(address(controller), abi.encodeWithSignature("policyWord()"), 32), (uint256))
                == policy,
            "policy"
        );
        require(
            abi.decode(_staticResult(address(controller), abi.encodeWithSignature("rotationNonce()"), 32), (uint64))
                == nonce,
            "nonce"
        );
    }

    function testRotateInvalidatesOldApprovalsAndPreservesActionNonces() public {
        Controller.Action memory a = Controller.Action(1, address(0x123456), 0, 100_000, keccak256(""), 0, 200);
        bytes memory execute =
            _wire(ROOT, POLICY, 0, bytes.concat(_domain(Wire.ACTION_TAG, ROOT, POLICY), abi.encode(a)));
        bytes memory domain = _domain(Wire.CANCEL_TAG, ROOT, POLICY);
        bytes memory cancel = _wire(ROOT, POLICY, 1, bytes.concat(domain, abi.encode(uint64(2), uint64(200))));
        _checkWire(execute, true);
        _checkWire(cancel, true);
        controller.cancelNonce(0, 200, _wire(ROOT, POLICY, 1, bytes.concat(domain, abi.encode(uint64(0), uint64(200)))));
        Controller.Rotation memory r = _rotation();
        controller.rotateRoster(r, _proof(ROOT, POLICY, r));
        _state(B, NEXT, 1);
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.execute(a, "", execute);
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.cancelNonce(2, 200, cancel);
        require(_nonceUsed(controller, 0) && !_nonceUsed(controller, 1) && !_nonceUsed(controller, 2));
        controller.cancelNonce(
            1,
            200,
            _wire(B, NEXT, 1, bytes.concat(_domain(Wire.CANCEL_TAG, B, NEXT), abi.encode(uint64(1), uint64(200))))
        );
    }

    function testTerminalEpochFreezesOnlyRotation() public {
        uint256 terminal = POLICY | (uint256(type(uint64).max) << 96);
        Controller.Rotation memory r = _rotation();
        r.newPolicyWord = terminal;
        controller.rotateRoster(r, _proof(ROOT, POLICY, r));
        r = Controller.Rotation(1, ROOT, LO, terminal, 100, 200);
        bytes memory proof = _proof(B, terminal, r);
        vm.expectRevert(Controller.InvalidEpoch.selector);
        controller.rotateRoster(r, proof);

        Controller.Action memory a = Controller.Action(1, address(0x123456), 0, 100_000, keccak256(""), 0, 200);
        controller.execute(
            a, "", _wire(B, terminal, 0, bytes.concat(_domain(Wire.ACTION_TAG, B, terminal), abi.encode(a)))
        );
        bytes memory cancel = bytes.concat(_domain(Wire.CANCEL_TAG, B, terminal), abi.encode(uint64(2), uint64(200)));
        controller.cancelNonce(2, 200, _wire(B, terminal, 1, cancel));
        require(_nonceUsed(controller, 1) && _nonceUsed(controller, 2));
        _state(B, terminal, 1);
    }

    function testExecutedTargetCannotReenterAnyAuthorization() public {
        bytes memory data = abi.encodeCall(this.reenter, ());
        Controller.Action memory a = Controller.Action(1, address(this), 0, 500_000, keccak256(data), 0, 200);
        bytes memory preimage = bytes.concat(_domain(Wire.ACTION_TAG, ROOT, POLICY), abi.encode(a));
        controller.execute(a, data, _wire(ROOT, POLICY, 0, preimage));
        require(targetCalled, "target skipped");
        require(_nonceUsed(controller, 1) && !_nonceUsed(controller, 2));
        _state(ROOT, POLICY, 0);
    }

    function reenter() external {
        require(msg.sender == address(controller));
        targetCalled = true;
        Controller.Action memory a = Controller.Action(2, address(0x123456), 0, 100_000, keccak256(""), 0, 200);
        vm.expectRevert(Controller.Reentrant.selector);
        controller.rotateRoster(_rotation(), "");
        vm.expectRevert(Controller.Reentrant.selector);
        controller.cancelNonce(2, 200, "");
        vm.expectRevert(Controller.Reentrant.selector);
        controller.execute(a, "", "");
    }

    function testCycleRejectsOriginalRotationAndReboundReplay() public {
        Controller.Rotation memory r = _rotation();
        bytes memory first = _proof(ROOT, POLICY, r);
        controller.rotateRoster(r, first);
        Controller.Rotation memory back = Controller.Rotation(1, ROOT, LO, NEXT + STEP, 100, 200);
        controller.rotateRoster(back, _proof(B, NEXT, back));
        vm.expectRevert(Controller.InvalidRotationNonce.selector);
        controller.rotateRoster(r, first);
        r.rotationNonce = 2;
        vm.expectRevert(Controller.InvalidEpoch.selector);
        controller.rotateRoster(r, first);
        r.newPolicyWord = NEXT + 2 * STEP;
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, first);
        _state(ROOT, NEXT + STEP, 2);
    }

    function testInclusiveRotationWindow() public {
        Controller.Rotation memory r = _rotation();
        bytes memory proof = _proof(ROOT, POLICY, r);
        vm.warp(99);
        vm.expectRevert(Controller.OutsideValidityWindow.selector);
        controller.rotateRoster(r, proof);
        vm.warp(201);
        vm.expectRevert(Controller.OutsideValidityWindow.selector);
        controller.rotateRoster(r, proof);
        vm.warp(200);
        controller.rotateRoster(r, proof);
        _state(B, NEXT, 1);
    }

    function testRotationBindsChainSuccessorAndWindow() public {
        Controller.Rotation memory r = _rotation();
        bytes memory proof = _proof(ROOT, POLICY, r);
        vm.chainId(2);
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, proof);
        vm.chainId(1);
        r.newRosterRootLo ^= bytes16(uint128(1));
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, proof);
        r = _rotation();
        r.newRosterRootHi = ROOT;
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, proof);
        r.newRosterRootHi = B;
        r.validUntil++;
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, proof);
        r = _rotation();
        r.newPolicyWord += STEP;
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.rotateRoster(r, proof);
        _state(ROOT, POLICY, 0);
    }

    function testRejectInvalidNoncePolicyAndEpoch() public {
        Controller.Rotation memory r = _rotation();
        r.rotationNonce = 1;
        bytes memory proof = _proof(ROOT, POLICY, r);
        vm.expectRevert(Controller.InvalidRotationNonce.selector);
        controller.rotateRoster(r, proof);
        r.rotationNonce = 0;
        r.newPolicyWord = NEXT | 1;
        _reject(r, Controller.InvalidPolicy.selector);
        r.newPolicyWord = POLICY - STEP;
        _reject(r, Controller.InvalidPolicy.selector);
        r.newPolicyWord = POLICY;
        _reject(r, Controller.InvalidEpoch.selector);
        _state(ROOT, POLICY, 0);
    }

    function _reject(Controller.Rotation memory r, bytes4 error) private {
        bytes memory proof = _proof(ROOT, POLICY, r);
        _checkWire(proof, false);
        vm.expectRevert(error);
        controller.rotateRoster(r, proof);
    }

    function testRejectZeroAndNoncanonicalSuccessor() public {
        Controller.Rotation memory r = _rotation();
        r.newRosterRootHi = bytes32(0);
        r.newRosterRootLo = bytes16(0);
        _reject(r, Controller.InvalidRoster.selector);
        for (uint256 i; i < 2; ++i) {
            r.newRosterRootLo = bytes16(uint128(P << (64 * i)));
            _reject(r, Controller.InvalidRoster.selector);
            r.newRosterRootLo = bytes16(uint128((P - 1) << (64 * i)));
            _checkWire(_proof(ROOT, POLICY, r), true);
        }
        r.newRosterRootLo = bytes16(0);
        for (uint256 i; i < 4; ++i) {
            r.newRosterRootHi = bytes32(P << (64 * i));
            _reject(r, Controller.InvalidRoster.selector);
            r.newRosterRootHi = bytes32((P - 1) << (64 * i));
            _checkWire(_proof(ROOT, POLICY, r), true);
        }
        _state(ROOT, POLICY, 0);
    }

    function _checkWire(bytes memory proof, bool expected) private view {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        require(verifier.verifyQuorumProof(_statementHash(root, lo, digest, policy), policy, proof) == expected, "wire");
    }

    function parse(bytes32 hash, uint256 policy, bytes calldata proof) external pure returns (uint256, uint256) {
        return Wire.parse(hash, policy, proof);
    }

    function testRotationWireVector() public view {
        // Same ABI words as Rust's sample(ROTATE), changing mode and capacity.
        bytes32 root = 0x0707070707070707070707070707070707070707070707070707070707070707;
        uint256 weighted = (uint256(0x01010740) << 224) | (3 << 160) | (2 << 96);
        Controller.Rotation memory r =
            Controller.Rotation(1, bytes32(uint256(5)), bytes16(0), weighted, 1, type(uint64).max);
        bytes memory preimage =
            abi.encode(Wire.ROTATE_TAG, uint256(1), address(0x11), Runtime.PROGRAM_ID, root, LO, POLICY, r);
        bytes32 digest = 0x58bcca0b693054af71f81463ad23c0cf74fdb40409e76f8b11b62c306d7ac956;
        require(keccak256(preimage) == digest, "Rust rotation digest");
        (uint256 m, uint256 end) =
            this.parse(_statementHash(root, LO, digest, POLICY), POLICY, _wire(root, POLICY, 2, preimage));
        require(m == 4 && end == 529, "rotation layout and current capacity");
    }

    function testRejectCrossTagsWithMatchingDigests() public view {
        Controller.Rotation memory r = _rotation();
        _checkWire(_proof(ROOT, POLICY, r), true);
        bytes memory domain = _domain(Wire.ROTATE_TAG, ROOT, POLICY);
        Controller.Action memory a;
        _checkWire(_wire(ROOT, POLICY, 0, bytes.concat(domain, abi.encode(a))), false);
        _checkWire(_wire(ROOT, POLICY, 1, bytes.concat(domain, abi.encode(uint64(1), uint64(200)))), false);
        _checkWire(_wire(ROOT, POLICY, 2, bytes.concat(_domain(Wire.ACTION_TAG, ROOT, POLICY), abi.encode(r))), false);
        _checkWire(_wire(ROOT, POLICY, 2, bytes.concat(_domain(Wire.CANCEL_TAG, ROOT, POLICY), abi.encode(r))), false);
    }

    function testRejectDirtyRotationWordsAndReversedWindow() public view {
        Controller.Rotation memory r = _rotation();
        r.validAfter = 201;
        _checkWire(_proof(ROOT, POLICY, r), false);
        r.validAfter = 200;
        _checkWire(_proof(ROOT, POLICY, r), true);
        uint256[5] memory indices = [uint256(5), 7, 9, 11, 12];
        for (uint256 i; i < indices.length; ++i) {
            bytes memory preimage = bytes.concat(_domain(Wire.ROTATE_TAG, ROOT, POLICY), abi.encode(r));
            require(preimage.length == 416);
            preimage[indices[i] * 32 + 23] = 0x01;
            _checkWire(_wire(ROOT, POLICY, 2, preimage), false);
        }
    }

    function testERC8569RotationParity() public {
        address adapter = address(new ZeroDkgQuorumVerifierAdapter(verifier));
        require(type(IQuorumVerifier).interfaceId == 0xcf61b5e4);
        bytes memory input = abi.encodeCall(IERC165.supportsInterface, (0xcf61b5e4));
        require(abi.decode(_staticResult(adapter, input, 32), (bool)));
        Controller.Rotation memory r = _rotation();
        bytes memory proof = _proof(ROOT, POLICY, r);
        bytes32 digest = keccak256(
            abi.encode(Wire.ROTATE_TAG, block.chainid, address(controller), Runtime.PROGRAM_ID, ROOT, LO, POLICY, r)
        );
        input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (COMMITMENT, digest, POLICY, proof));
        require(abi.decode(_staticResult(adapter, input, 32), (bool)), "rotation");
        input = abi.encodeCall(IQuorumVerifier.verifyQuorum, (COMMITMENT, bytes32(0), POLICY, proof));
        require(!abi.decode(_staticResult(adapter, input, 32), (bool)), "wrong digest");
        input =
            abi.encodeCall(IQuorumVerifier.verifyQuorum, (keccak256(abi.encodePacked(B, _lo(B))), digest, NEXT, proof));
        require(!abi.decode(_staticResult(adapter, input, 32), (bool)), "successor authorized itself");
        controller.rotateRoster(r, proof);
    }

    function testRealVerifierRejectsExecuteStarkUnderRotationEnvelope() public {
        bytes memory execute = vm.readFileBinary("quorum/vectors/quorum/controller-execute.bin");
        (bytes32 root, bytes16 lo,, uint256 policy) = _statement(execute);
        Controller.Rotation memory r = _rotation();
        bytes memory preimage =
            abi.encode(Wire.ROTATE_TAG, block.chainid, address(controller), Runtime.PROGRAM_ID, root, lo, policy, r);
        bytes memory proof = abi.encodePacked(root, lo, keccak256(preimage), policy, uint8(2), preimage);
        uint256 offset = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
        bytes memory tail = new bytes(execute.length - offset);
        assembly ("memory-safe") {
            mcopy(add(tail, 32), add(add(execute, 32), offset), mload(tail))
        }
        proof = bytes.concat(proof, tail);
        _checkWire(proof, true);
        address transcript = _deploy("QuorumTranscriptAndFri");
        address binder = _deploy("QuorumWrapBinding");
        address wrap = _deploy("QuorumWrapAirEval");
        address rec = _deploy("QuorumRecAirEval");
        address fold = _deploy("QuorumFoldEval");
        verifier =
            IQuorumProofVerifier(_deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold)));
        _checkWire(execute, true);
        _checkWire(proof, false);
    }
}

contract QuorumRotationConstructorTest is QuorumTestBase {
    function testRejectInvalidInitialRootAndEmptyVerifier() public {
        address verifier = address(new StatementVerifier());
        vm.expectRevert(Controller.InvalidRoster.selector);
        new Controller(verifier, bytes32(0), bytes16(0), POLICY);
        vm.expectRevert(Controller.InvalidRoster.selector);
        new Controller(verifier, bytes32(uint256(0xffffffff00000001)), LO, POLICY);
        vm.expectRevert(Controller.InvalidVerifier.selector);
        new Controller(address(0x123456), ROOT, LO, POLICY);
    }
}
