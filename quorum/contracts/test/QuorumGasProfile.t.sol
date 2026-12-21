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
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";

contract QuorumGasProfileTest is QuorumTestBase {
    string private constant FIXTURE = "quorum/vectors/quorum/controller-execute.bin";
    uint256 private constant VERIFY_GAS = 3_685_169;
    uint256 private constant EIP170_LIMIT = 24_576;
    uint256 private constant CTX_START = Wire.PREFIX_BYTES + Wire.EXECUTE_BYTES;
    uint256 private constant L2_START = CTX_START + Wire.CONTEXT_BYTES;

    address private transcript;
    address private rec;
    address private fold;
    address private binder;
    address private wrap;
    QuorumRecursiveVerifier private verifier;
    address private controller;
    bytes32 private statementHash;
    uint256 private policy;

    event log_named_uint(string key, uint256 value);
    event log_string(string value);

    function setUp() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(keccak256(proof) == 0x52384683f890f4b54049b1f15486ffcbaed164562ed6f5cc2990705027e56f25, "fixture");
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 word) = _statement(proof);
        require(Wire.capacity(word) == 16, "capacity");
        policy = word;
        statementHash = _statementHash(root, lo, digest, word);

        transcript = _deploy("QuorumTranscriptAndFri");
        binder = _deploy("QuorumWrapBinding");
        wrap = _deploy("QuorumWrapAirEval");
        rec = _deploy("QuorumRecAirEval");
        fold = _deploy("QuorumFoldEval");
        verifier = QuorumRecursiveVerifier(
            _deploy("QuorumRecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold))
        );
        controller = _deploy("ZeroDkgQuorumController", abi.encode(verifier, root, lo, word));
        require(controller == 0x1d1499e622D69689cdf9004d05Ec547d650Ff211, "fixture controller");
    }

    function testRuntimeSizes() public {
        emit log_string(vm.getEvmVersion());
        _size("QuorumRecursiveVerifier", address(verifier), 5_849);
        _size("QuorumTranscriptAndFri", transcript, 14_690);
        _size("QuorumRecAirEval", rec, 21_794);
        _size("QuorumFoldEval", fold, 4_674);
        _size("QuorumWrapBinding", binder, 11_699);
        _size("QuorumWrapAirEval", wrap, 18_317);
        _size("ZeroDkgQuorumController", controller, 5_822);
    }

    function _size(string memory name, address target, uint256 expected) private {
        uint256 size = target.code.length;
        emit log_named_uint(string.concat(name, " runtime bytes"), size);
        require(size == expected && size <= EIP170_LIMIT, name);
        emit log_named_uint(string.concat(name, " EIP-170 spare bytes"), EIP170_LIMIT - size);
    }

    /// Use --match-test testVerifyQuorumProofGas -vvvv --decode-internal for the original call tree.
    /// Sum inclusive frames within run only. WrapBinding separately calls finalValue 28 times.
    function testVerifyQuorumProofGas() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        require(verifier.verifyQuorumProof(statementHash, policy, proof), "proof rejected");
        _gas("verifyQuorumProof", VERIFY_GAS);
    }

    function _gas(string memory name, uint256 expected) private returns (uint256) {
        (, uint64 cost,,,) = vm.lastCallGas();
        emit log_named_uint(name, cost);
        require(cost == expected, name);
        return cost;
    }

    // Replay the verifier's calldata slices and pass each result to the next helper.
    // lastCallGas measures only the callee. Call setup and copying stay in verifier overhead.
    function testHelperGas() public {
        bytes memory proof = vm.readFileBinary(FIXTURE);
        bytes memory ctx = _slice(proof, CTX_START, Wire.CONTEXT_BYTES);
        bytes memory l2 = _slice(proof, L2_START, proof.length - L2_START);
        uint256 m = Wire.capacity(policy) / 4;
        bytes memory input = abi.encodeCall(
            IQuorumTranscriptAndFri.run, (statementHash, _slice(proof, 0, Wire.STATEMENT_BYTES), m, ctx, l2)
        );
        QuorumTranscript memory t = abi.decode(_staticResult(transcript, input, 1376), (QuorumTranscript));
        require(t.ok, "transcript");
        uint256 helpers = _gas("QuorumTranscriptAndFri", 1_789_114);
        helpers += _l1Gas(ctx, m, t);

        input = abi.encodeCall(IQuorumWrapBinding.evaluate, (ctx, m, t.z2, t.derived));
        uint256[119] memory binding = abi.decode(_staticResult(binder, input, 3808), (uint256[119]));
        helpers += _gas("QuorumWrapBinding", 875_935);
        bytes memory ood = _slice(l2, Wire.L2_OOD_START, Wire.L2_OOD_END - Wire.L2_OOD_START);
        input = abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, ood, t.z2, t.alpha2));
        require(abi.decode(_staticResult(wrap, input, 32), (bool)), "wrap identity");
        helpers += _gas("QuorumWrapAirEval", 401_156);

        uint256 overhead = VERIFY_GAS - helpers;
        emit log_named_uint("QuorumRecursiveVerifier own gas", overhead);
        require(overhead == 90_863, "verifier overhead");
    }

    function _l1Gas(bytes memory ctx, uint256 m, QuorumTranscript memory t) private returns (uint256 gasUsed) {
        bytes memory input =
            abi.encodeCall(IQuorumRecAirEval.evaluate, (ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval));
        (uint256 base, uint256 rhs) = abi.decode(_staticResult(rec, input, 64), (uint256, uint256));
        gasUsed = _gas("QuorumRecAirEval", 445_269);
        input = abi.encodeCall(
            IQuorumFoldEval.evaluate, (ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval, base, rhs)
        );
        require(abi.decode(_staticResult(fold, input, 32), (bool)), "L1 identity");
        gasUsed += _gas("QuorumFoldEval", 82_832);
    }

    function _slice(bytes memory data, uint256 start, uint256 length) private pure returns (bytes memory out) {
        require(start + length <= data.length, "fixture slice");
        out = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), start), length)
        }
    }
}
