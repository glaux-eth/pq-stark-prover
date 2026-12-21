// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    IQuorumTranscriptAndFri,
    IQuorumRecAirEval,
    IQuorumFoldEval,
    IQuorumWrapBinding,
    IQuorumWrapAirEval,
    QuorumTranscript
} from "../src/IQuorumEvaluator.sol";
import {QuorumRecursiveVerifier} from "../src/QuorumRecursiveVerifier.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../src/generated/QuorumRuntime.sol";
import {ZeroDkgQuorumController as Controller} from "../src/ZeroDkgQuorumController.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";

contract QuorumActionTarget {
    uint256 public calls;

    fallback() external payable {
        require(msg.value == 1 && keccak256(msg.data) == keccak256("quorum"), "incorrect action");
        ++calls;
    }
}

contract QuorumTestFunding {
    constructor(address payable recipient) payable {
        selfdestruct(recipient);
    }
}

contract QuorumFullE2ETest is QuorumTestBase {
    string private constant FIXTURE = "quorum/vectors/quorum/controller-execute.bin";
    address private constant TARGET = address(0x1000);
    address private constant FIXTURE_CONTROLLER = 0x1d1499e622D69689cdf9004d05Ec547d650Ff211;
    uint256 private constant CONTEXT_START = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
    uint256 private constant L2_START = CONTEXT_START + Wire.CONTEXT_BYTES;
    uint256 private constant MULTIPROOF_START = L2_START + Wire.L2_HEADER_BYTES;

    event log_named_uint(string key, uint256 value);

    address private transcript;
    address private binder;
    address private wrap;
    address private rec;
    address private fold;
    QuorumRecursiveVerifier private verifier;
    Controller private controller;
    bytes32 private statementHash;
    uint256 private policy;

    function setUp() public {
        vm.chainId(1);
        vm.warp(1);
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(proof.length == 103_993, "controller fixture length");
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policyWord) = _statement(proof);
        policy = policyWord;
        require(Wire.capacity(policyWord) == 16, "fixture capacity");
        statementHash = _statementHash(root, lo, digest, policyWord);

        transcript = _deploy("QuorumTranscriptAndFri");
        binder = _deploy("QuorumWrapBinding");
        wrap = _deploy("QuorumWrapAirEval");
        rec = _deploy("QuorumRecAirEval");
        fold = _deploy("QuorumFoldEval");
        verifier = QuorumRecursiveVerifier(
            _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold))
        );
        controller = Controller(payable(_deploy("ZeroDkgQuorumController", abi.encode(verifier, root, lo, policyWord))));
        require(address(controller) == FIXTURE_CONTROLLER, "fixture controller address");
        vm.etch(TARGET, type(QuorumActionTarget).runtimeCode);
        new QuorumTestFunding{value: 1}(payable(address(controller)));
    }

    function testRealProofVerificationGas() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(verifier.verifyQuorumProof(statementHash, policy, proof), "valid proof rejected");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        emit log_named_uint("verifyQuorumProof execution gas", gasUsed);
        emit log_named_uint("wire bytes", proof.length);
    }

    function testControllerExecuteGasAndReplay() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        Controller.Action memory action = _action();
        this.probe();
        (, uint64 probeGas,,,) = vm.lastCallGas();
        controller.execute(action, "quorum", proof);
        (, uint64 gasUsed,, int64 gasRefunded,) = vm.lastCallGas();
        _logTransactionGas(action, proof, gasUsed, uint64(gasRefunded), probeGas >= 21_000);

        require(_nonceUsed(controller, action.nonce), "nonce was not consumed");
        require(!_nonceUsed(controller, action.nonce + 1), "next nonce was consumed");
        require(address(controller).balance == 0 && TARGET.balance == 1 && _calls() == 1, "action did not settle");
        vm.expectRevert(Controller.NonceUsed.selector);
        controller.execute(action, "quorum", proof);
        require(TARGET.balance == 1 && _calls() == 1, "replay changed the target");
    }

    function probe() external {
        require(msg.sender == address(this), "caller must be the test contract");
        emit log_named_uint("gas isolation probe", 0);
    }

    function testControllerRejectsProofOnWrongChain() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        Controller.Action memory action = _action();
        vm.chainId(11155111);

        vm.expectRevert(Controller.InvalidProof.selector);
        controller.execute(action, "quorum", proof);
        require(!_nonceUsed(controller, action.nonce), "wrong chain consumed nonce");
        require(address(controller).balance == 1 && TARGET.balance == 0 && _calls() == 0, "wrong chain changed state");
    }

    function testControllerRejectsExecuteProofForCancellation() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        Controller.Action memory action = _action();
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.cancelNonce(action.nonce, action.validUntil, proof);

        // Keep the proof layers and replace the envelope with the cancellation statement.
        (bytes32 root, bytes16 lo,,) = _statement(proof);
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG,
            block.chainid,
            address(controller),
            Runtime.PROGRAM_ID,
            root,
            lo,
            policy,
            action.nonce,
            action.validUntil
        );
        bytes memory cancelProof = bytes.concat(
            abi.encodePacked(root, lo, keccak256(preimage), policy),
            hex"01",
            preimage,
            _slice(proof, CONTEXT_START, proof.length - CONTEXT_START)
        );
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.cancelNonce(action.nonce, action.validUntil, cancelProof);
        require(!_nonceUsed(controller, action.nonce), "invalid cancellation consumed nonce");

        controller.execute(action, "quorum", proof);
        vm.expectRevert(Controller.NonceUsed.selector);
        controller.cancelNonce(action.nonce, action.validUntil, proof);
    }

    function testTargetRevertRollsBackNonceAndValue() public {
        vm.etch(TARGET, hex"60006000fd");
        bytes memory proof = vm.readFileBinary(FIXTURE);
        Controller.Action memory action = _action();
        vm.expectRevert(Controller.TargetCallFailed.selector);
        controller.execute(action, "quorum", proof);
        require(!_nonceUsed(controller, action.nonce), "nonce was consumed on failure");
        require(address(controller).balance == 1 && TARGET.balance == 0, "value changed on failure");
    }

    function testRejectCorruptedTruncatedAndTrailingProof() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        proof[MULTIPROOF_START + 7] ^= bytes1(uint8(1));
        _rejectProof(proof);
        proof[MULTIPROOF_START + 7] ^= bytes1(uint8(1));

        _rejectProof(_slice(proof, 0, proof.length - 1));
        _rejectProof(bytes.concat(proof, hex"00"));
    }

    function testRejectCorruptedEvaluatorOpenings() public view {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        uint256 l1 = CONTEXT_START + Wire.L1_OOD_START;
        uint256 l2 = L2_START + Wire.L2_OOD_START;
        // Change one limb in a live Fold opening, a WrapAir tap and a quotient chunk.
        uint256[3] memory offsets = [l1 + 24 * 130 + 23, l2 + 24 * 12 + 23, l2 + 24 * 70 + 23];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyQuorumProof(statementHash, policy, proof), "corrupted opening accepted");
            proof[offsets[i]] ^= 0x01;
        }
    }

    function testRejectCrossTagExecuteAndModexpTarget() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        bytes32 hash = _replacePreimageWord(proof, 0, Wire.ROTATE_TAG);
        require(!verifier.verifyQuorumProof(hash, policy, proof), "rotate under execute");

        hash = _replacePreimageWord(proof, 0, Wire.ACTION_TAG);
        require(hash == statementHash, "fixture statement mismatch");
        hash = _replacePreimageWord(proof, 8, bytes32(uint256(5)));
        require(!verifier.verifyQuorumProof(hash, policy, proof), "MODEXP target accepted");

        Controller.Action memory action = _action();
        action.target = address(5);
        vm.expectRevert(Controller.InvalidTarget.selector);
        controller.execute(action, "quorum", proof);
        require(!_nonceUsed(controller, action.nonce), "invalid target consumed nonce");
    }

    function testControllerPinsVerifier() public {
        bytes memory getter = abi.encodeWithSignature("VERIFIER_CODE_HASH()");
        bytes32 pin = abi.decode(_staticResult(address(controller), getter, 32), (bytes32));
        require(pin == address(verifier).codehash, "incorrect verifier pin");
        vm.etch(address(verifier), hex"00");
        bytes memory proof = vm.readFileBinary(FIXTURE);
        vm.expectRevert(Controller.InvalidVerifier.selector);
        controller.execute(_action(), "quorum", proof);
    }

    function testAllHelperReturnSizesOnValidProof() public view {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        bytes memory ctx = _slice(proof, CONTEXT_START, Wire.CONTEXT_BYTES);
        bytes memory l2 = _slice(proof, L2_START, proof.length - L2_START);
        bytes memory input = abi.encodeCall(
            IQuorumTranscriptAndFri.run, (statementHash, _slice(proof, 0, Wire.STATEMENT_BYTES), 4, ctx, l2)
        );
        QuorumTranscript memory t = abi.decode(_staticResult(transcript, input, 1376), (QuorumTranscript));
        require(t.ok, "transcript rejected proof");
        _checkL1Identity(ctx, t);

        input = abi.encodeCall(IQuorumWrapBinding.evaluate, (ctx, 4, t.z2, t.derived));
        uint256[119] memory binding = abi.decode(_staticResult(binder, input, 3808), (uint256[119]));
        bytes memory l2Ood = _slice(l2, Wire.L2_OOD_START, Wire.L2_OOD_END - Wire.L2_OOD_START);
        input = abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, l2Ood, t.z2, t.alpha2));
        require(abi.decode(_staticResult(wrap, input, 32), (bool)), "wrap identity failed");
    }

    function _checkL1Identity(bytes memory ctx, QuorumTranscript memory t) private view {
        bytes memory input =
            abi.encodeCall(IQuorumRecAirEval.evaluate, (ctx, 4, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval));
        (uint256 base, uint256 rhs) = abi.decode(_staticResult(rec, input, 64), (uint256, uint256));
        input = abi.encodeCall(
            IQuorumFoldEval.evaluate, (ctx, 4, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval, base, rhs)
        );
        require(abi.decode(_staticResult(fold, input, 32), (bool)), "fold identity failed");
    }

    function _rejectProof(bytes memory proof) private {
        require(!verifier.verifyQuorumProof(statementHash, policy, proof), "invalid proof accepted");
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.execute(_action(), "quorum", proof);
        require(!_nonceUsed(controller, _action().nonce) && _calls() == 0, "invalid proof changed state");
    }

    function _replacePreimageWord(bytes memory proof, uint256 index, bytes32 value) private view returns (bytes32) {
        bytes32 root;
        bytes16 lo;
        bytes32 digest;
        uint256 offset = Wire.PREFIX_BYTES;
        uint256 size = Wire.EXECUTE_BYTES;
        assembly ("memory-safe") {
            let body := add(proof, 32)
            let preimage := add(body, offset)
            mstore(add(preimage, mul(index, 32)), value)
            digest := keccak256(preimage, size)
            mstore(add(body, 48), digest)
            lo := mload(add(body, 32))
            root := mload(body)
        }
        return _statementHash(root, lo, digest, policy);
    }

    function _action() private pure returns (Controller.Action memory) {
        return Controller.Action(1, TARGET, 1, 100_000, keccak256("quorum"), 0, 3600);
    }

    function _calls() private view returns (uint256) {
        return abi.decode(_staticResult(TARGET, abi.encodeWithSignature("calls()"), 32), (uint256));
    }

    function _slice(bytes memory input, uint256 start, uint256 size) private pure returns (bytes memory output) {
        require(start + size <= input.length, "fixture slice out of bounds");
        output = new bytes(size);
        assembly ("memory-safe") {
            mcopy(add(output, 32), add(add(input, 32), start), size)
        }
    }

    function _logTransactionGas(
        Controller.Action memory action,
        bytes memory proof,
        uint256 gasUsed,
        uint256 refund,
        bool isolated
    ) private {
        bytes memory data = abi.encodeCall(Controller.execute, (action, "quorum", proof));
        uint256 tokens;
        for (uint256 i; i < data.length; ++i) {
            tokens += data[i] == 0 ? 1 : 4;
        }
        uint256 intrinsic = 21_000 + 4 * tokens;
        uint256 floor = 21_000 + 10 * tokens;
        emit log_named_uint("ZeroDkgQuorumController.execute gas refund", refund);
        emit log_named_uint("execute calldata bytes", data.length);
        if (isolated) {
            emit log_named_uint("ZeroDkgQuorumController.execute isolated gas", gasUsed);
        } else {
            uint256 standard = intrinsic + gasUsed - refund;
            emit log_named_uint("ZeroDkgQuorumController.execute execution gas", gasUsed);
            emit log_named_uint("execute transaction gas estimate", standard > floor ? standard : floor);
        }
    }
}
