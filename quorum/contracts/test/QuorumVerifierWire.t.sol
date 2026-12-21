// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {
    IQuorumTranscriptAndFri,
    IQuorumWrapBinding,
    IQuorumWrapAirEval,
    L1Derived,
    QuorumTranscript
} from "../src/IQuorumEvaluator.sol";
import {QuorumRecursiveVerifier} from "../src/QuorumRecursiveVerifier.sol";
import {QuorumWire as Wire} from "../src/QuorumWire.sol";
import {QuorumRuntime as Runtime} from "../src/generated/QuorumRuntime.sol";
import {ZeroDkgQuorumController as Controller} from "../src/ZeroDkgQuorumController.sol";

interface QuorumVm {
    function getCode(string calldata artifact) external view returns (bytes memory);
    function exists(string calldata path) external view returns (bool);
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function skip(bool) external;
    function etch(address target, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
    function chainId(uint256 id) external;
    function warp(uint256 time) external;
    function getEvmVersion() external view returns (string memory);
    function lastCallGas() external view returns (uint64, uint64, uint64, int64, uint64);
}

interface QuorumJsonVm {
    function parseJsonBytes(string calldata doc, string calldata key) external pure returns (bytes memory);
    function parseJsonString(string calldata doc, string calldata key) external pure returns (string memory);
}

abstract contract QuorumTestBase {
    QuorumVm internal constant vm = QuorumVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 internal constant ROOT = bytes32(uint256(0x1234));
    bytes16 internal constant LO = 0x07070707070707070707070707070707;
    bytes32 internal constant COMMITMENT = keccak256(abi.encodePacked(ROOT, LO));
    uint256 internal constant POLICY = (uint256(0x01000710) << 224) | (1 << 160) | (1 << 96);

    function _deploy(string memory name) internal returns (address deployed) {
        return _deploy(name, "");
    }

    function _deploy(string memory name, bytes memory args) internal returns (address deployed) {
        return _deployArtifact(string.concat(name, ".sol:", name), args);
    }

    function _deployArtifact(string memory artifact, bytes memory args) internal returns (address deployed) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
        }
        require(deployed != address(0), "deployment failed");
    }

    function _statement(bytes memory proof)
        internal
        pure
        returns (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy)
    {
        require(proof.length >= Wire.STATEMENT_BYTES);
        assembly ("memory-safe") {
            root := mload(add(proof, 32))
            lo := mload(add(proof, 64))
            digest := mload(add(proof, 80))
            policy := mload(add(proof, 112))
        }
    }

    function _statementHash(bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(Runtime.PROGRAM_ID, root, lo, digest, policy));
    }

    function _staticResult(address verifier, bytes memory input, uint256 expectedSize)
        internal
        view
        returns (bytes memory output)
    {
        bool success;
        uint256 size;
        assembly ("memory-safe") {
            success := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 0)
            size := returndatasize()
        }
        require(success && size == expectedSize, "unexpected static call result");
        output = new bytes(size);
        assembly ("memory-safe") {
            returndatacopy(add(output, 32), 0, size)
        }
    }

    function _nonceUsed(Controller controller, uint64 nonce) internal view returns (bool) {
        bytes memory input = abi.encodeWithSignature("nonceUsed(uint64)", nonce);
        return abi.decode(_staticResult(address(controller), input, 32), (bool));
    }
}

contract QuorumVerifierWireTest is QuorumTestBase {
    QuorumJsonVm private constant json = QuorumJsonVm(address(vm));

    event log_string(string value);

    function testHardfork() public {
        string memory version = vm.getEvmVersion();
        bytes32 fork = keccak256(bytes(version));
        require(fork == keccak256("prague") || fork == keccak256("osaka"), "unexpected hardfork");
        emit log_string(version);
    }

    function parse(bytes32 hash, uint256 policy, bytes calldata proof) external pure returns (uint256, uint256) {
        return Wire.parse(hash, policy, proof);
    }

    function _wire(uint8 tag, bytes memory preimage) private pure returns (bytes32, bytes memory) {
        bytes32 digest = keccak256(preimage);
        bytes memory proof = abi.encodePacked(ROOT, LO, digest, POLICY, tag, preimage, new bytes(8984 + 4664));
        return (_statementHash(ROOT, LO, digest, POLICY), proof);
    }

    function _executePreimage(bytes32 tag, address target) private pure returns (bytes memory) {
        return abi.encode(
            tag,
            uint256(1),
            address(0x11),
            Runtime.PROGRAM_ID,
            ROOT,
            LO,
            POLICY,
            uint64(1),
            target,
            uint256(0),
            uint64(100_000),
            keccak256(""),
            uint64(0),
            uint64(3600)
        );
    }

    function testWireDiscriminantsAndTypedPreimages() public view {
        require(Runtime.PROGRAM_ID == 0xffdeeeeb3449936c0291c21100b7e37b248a49ec0aabda321c48168d56925390);
        require(Wire.ACTION_TAG == 0xd754825837949296fc2a810984ff06f931e3b91763e229cf77c7b3bd8b44e0b3);
        require(Wire.CANCEL_TAG == 0x9aaa94110850c6ae194bb71b6cd7e40526b4f06d2250c7697ea0a9ec950830d2);
        require(Wire.ROTATE_TAG == 0xbd75aa47e101fd4e9cdd95144319e40f4e7a79481a9bc3e1727bccbb89dbe522);
        (bytes32 hash, bytes memory proof) = _wire(0, _executePreimage(Wire.ACTION_TAG, address(0x22)));
        (uint256 m, uint256 start) = this.parse(hash, POLICY, proof);
        require(m == 4 && start == 561, "execute layout");
        proof[112] = bytes1(uint8(3));
        (m,) = this.parse(hash, POLICY, proof);
        require(m == 0, "unknown discriminant");
        bytes memory cancel = abi.encode(
            Wire.CANCEL_TAG, uint256(1), address(0x11), Runtime.PROGRAM_ID, ROOT, LO, POLICY, uint64(1), uint64(3600)
        );
        (hash, proof) = _wire(1, cancel);
        (m, start) = this.parse(hash, POLICY, proof);
        require(m == 4 && start == 401, "cancel layout");
        (m,) = this.parse(hash, POLICY ^ 1, proof);
        require(m == 0, "policy mismatch");
    }

    function _parseCancelRoot(bytes32 hi, bytes16 lo) private view returns (bool) {
        bytes memory preimage = abi.encode(
            Wire.CANCEL_TAG, uint256(1), address(0x11), Runtime.PROGRAM_ID, hi, lo, POLICY, uint64(1), uint64(3600)
        );
        bytes32 digest = keccak256(preimage);
        bytes memory proof = abi.encodePacked(
            hi, lo, digest, POLICY, uint8(1), preimage, new bytes(Wire.CONTEXT_BYTES + Wire.L2_HEADER_BYTES)
        );
        (uint256 m,) = this.parse(_statementHash(hi, lo, digest, POLICY), POLICY, proof);
        return m == 4;
    }

    function testCurrentRootRequiresSixCanonicalLimbs() public view {
        uint256 p = 0xffffffff00000001;
        require(!_parseCancelRoot(0, 0), "zero root");
        for (uint256 i; i < 4; ++i) {
            require(_parseCancelRoot(bytes32((p - 1) << (64 * i)), LO));
            require(!_parseCancelRoot(bytes32(p << (64 * i)), LO), "noncanonical hi");
        }
        for (uint256 i; i < 2; ++i) {
            require(_parseCancelRoot(ROOT, bytes16(uint128((p - 1) << (64 * i)))));
            require(!_parseCancelRoot(ROOT, bytes16(uint128(p << (64 * i)))), "noncanonical lo");
        }
    }

    function testRejectModexpTarget() public view {
        (bytes32 hash, bytes memory proof) = _wire(0, _executePreimage(Wire.ACTION_TAG, address(5)));
        (uint256 m,) = this.parse(hash, POLICY, proof);
        require(m == 0, "modexp accepted");
    }

    function testRejectUnpinnedHelpers() public {
        address helper = _deploy("QuorumWrapAirEval");
        vm.expectRevert(QuorumRecursiveVerifier.InvalidHelper.selector);
        new QuorumRecursiveVerifier(helper, helper, helper, helper, helper);
    }

    function testTranscriptReturnsExactly1344Bytes() public {
        address transcript = _deploy("QuorumTranscriptAndFri");
        bytes memory out = _staticResult(
            transcript,
            abi.encodeCall(
                IQuorumTranscriptAndFri.run, (bytes32(0), new bytes(112), 4, new bytes(8984), new bytes(4664))
            ),
            1344
        );
        require(!abi.decode(out, (QuorumTranscript)).ok, "accepted invalid grinding");
    }

    function testTranscriptReplaysRustInnerContext() public {
        address transcript = _deploy("QuorumTranscriptAndFri");
        uint256 weightedPolicy = POLICY | (uint256(1) << 240);
        bytes memory statement = abi.encodePacked(bytes32(0), bytes16(0), bytes32(0), weightedPolicy);
        bytes memory context = new bytes(8984);
        // The Rust wire fixture has one nonzero quotient limb and a valid L1b nonce.
        assembly ("memory-safe") {
            mstore8(add(add(context, 32), add(add(336, mul(251, 24)), 7)), 1)
            let last := add(add(context, 32), 8952)
            mstore(last, 19470178)
        }
        bytes memory input =
            abi.encodeCall(IQuorumTranscriptAndFri.run, (bytes32(0), statement, 4, context, new bytes(4664)));
        QuorumTranscript memory result = abi.decode(_staticResult(transcript, input, 1344), (QuorumTranscript));
        require(!result.ok, "accepted invalid L2 grinding");
        require(result.gamma == 0x838008174668172898b42d5223c524e6b9beecd3dba5b64a, "gamma");
        require(result.beta == 0xea569b65ee79a2e37944f71d238167948665b9ef5932caf4, "beta");
        require(result.alpha == 0x83d22ae085bbc689bbeaedfb5d97ec5d0e3dc076b03f62d3, "alpha");
        require(result.derived.z == 0x31be621f5820b93a35c447ac4dd5fa80bf87c33fce431d3b, "OOD point");
        require(result.derived.rho == 0x1f7ab64ad55b0313927226a5eabb8fc89a75d332d37ab66b, "rho");
        require(result.derived.beta[2] == 0x0f4d99a589adab3170528fe0923aa34f34c84d1f0ce5e7be, "FRI challenge");
        require(result.derived.beta[3] == 0, "unused FRI round");
        require(result.derived.draws[0] == 1783337 && result.derived.draws[27] == 753020, "query draws");
    }

    function testWrapHelpersReturnExactStaticSizes() public {
        address binder = _deploy("QuorumWrapBinding");
        address air = _deploy("QuorumWrapAirEval");
        L1Derived memory derived;
        derived.z = 1;
        derived.rho = 1 << 128;
        bytes memory out =
            _staticResult(binder, abi.encodeCall(IQuorumWrapBinding.evaluate, (new bytes(8984), 4, 1, derived)), 3712);
        uint256[116] memory binding = abi.decode(out, (uint256[116]));
        _staticResult(air, abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, new bytes(2880), 1, 1 << 128)), 32);
    }

    function testWrapBindingsAndIdentityMatchRust() public {
        IQuorumWrapBinding binder = IQuorumWrapBinding(_deploy("QuorumWrapBinding"));
        IQuorumWrapAirEval air = IQuorumWrapAirEval(_deploy("QuorumWrapAirEval"));
        _checkWrapVector(
            binder,
            air,
            4,
            0xaa029de141e56597bac3498c97f1c7a8ec9e024e580b63d11e2b2d4d5216670a,
            0x03c0ce40a36832c1959a19934916d376b1db7f05d867b6b8
        );
        _checkWrapVector(
            binder,
            air,
            16,
            0x0d2b4a19253b079253721f7150aa9a4783706b683272e4c7a48bf39f71f561e7,
            0x54f811af359f5e3be3569b411621d4cba952b694457502fe
        );
        _checkWrapVector(
            binder,
            air,
            32,
            0x8daefe5e25a2f87664ef9b20824474679183ec45dc8b10af3f4444cc8f4906da,
            0x51ae7bd530dd8c41743da5fae9dde3982553c4e7b7610ea9
        );
    }

    function _cubic(uint256 a, uint256 b, uint256 c) private pure returns (uint256) {
        return (a << 128) | (b << 64) | c;
    }

    /// Binding hash and constant quotient from the Rust wrap Table::eval and AIR residuals.
    function _checkWrapVector(
        IQuorumWrapBinding binder,
        IQuorumWrapAirEval air,
        uint256 m,
        bytes32 expected,
        uint256 quotient
    ) private view {
        bytes memory ctx = new bytes(8984);
        for (uint256 i; i < 1122; ++i) {
            uint256 limb = m == 4 && i >= 36 && i < 42 ? 0 : i + 1;
            assembly ("memory-safe") {
                mstore(add(add(ctx, 32), mul(i, 8)), shl(192, limb))
            }
        }
        L1Derived memory d;
        d.z = _cubic(3, 5, 7);
        d.rho = _cubic(11, 13, 17);
        d.linear = _cubic(19, 23, 29);
        for (uint256 i; i < (m == 4 ? 3 : 4); ++i) {
            d.beta[i] = _cubic(31 + i, 37 + i, 41 + i);
        }
        uint256 mask = (uint256(1) << (m == 4 ? 21 : m == 16 ? 23 : 24)) - 1;
        for (uint256 i; i < 28; ++i) {
            d.draws[i] = ((i + 1) * 1_234_567) & mask;
        }
        bytes memory input = abi.encodeCall(IQuorumWrapBinding.evaluate, (ctx, m, _cubic(43, 47, 53), d));
        uint256[116] memory binding = abi.decode(_staticResult(address(binder), input, 3712), (uint256[116]));
        require(keccak256(abi.encode(binding)) == expected, "Rust wrap binding mismatch");
        _checkWrapIdentity(air, binding, quotient);
    }

    function _checkWrapIdentity(IQuorumWrapAirEval air, uint256[116] memory binding, uint256 quotient) private view {
        bytes memory ood = new bytes(2880);
        for (uint256 i; i < 120; ++i) {
            uint256 value;
            if (i < 69 || i >= 76) value = _cubic(3 * i + 1, 3 * i + 2, 3 * i + 3);
            else if (i == 69) value = quotient;
            assembly ("memory-safe") {
                let dst := add(add(ood, 32), mul(i, 24))
                mstore(sub(dst, 8), or(and(mload(sub(dst, 8)), shl(192, 0xffffffffffffffff)), value))
            }
        }
        uint256 point = _cubic(43, 47, 53);
        uint256 alpha = _cubic(59, 61, 67);
        bytes memory input = abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, ood, point, alpha));
        require(abi.decode(_staticResult(address(air), input, 32), (bool)), "Rust wrap identity mismatch");
        ood[0] = bytes1(uint8(1));
        input = abi.encodeCall(IQuorumWrapAirEval.evaluate, (binding, ood, point, alpha));
        require(!abi.decode(_staticResult(address(air), input, 32), (bool)), "accepted altered wrap opening");
    }

    function _artifactPath(string memory profile, string memory name) private pure returns (string memory) {
        return string.concat("quorum/", profile, "/", name, ".sol/", name, ".json");
    }

    function _runtime(string memory path) private view returns (bytes memory) {
        return json.parseJsonBytes(vm.readFile(path), ".deployedBytecode.object");
    }

    function _verifierNames() private pure returns (string[6] memory) {
        return [
            "QuorumRecursiveVerifier",
            "QuorumTranscriptAndFri",
            "QuorumWrapBinding",
            "QuorumWrapAirEval",
            "QuorumRecAirEval",
            "QuorumFoldEval"
        ];
    }

    function _scanOpcodes(bytes memory code, bytes memory sourceMap) private pure returns (uint256 staticCalls) {
        // As in check_runtime.py, each source-map entry covers one instruction, including INVALID.
        uint256 instructions = 1;
        for (uint256 i; i < sourceMap.length; ++i) {
            if (sourceMap[i] == ";") ++instructions;
        }
        uint256 pc;
        for (uint256 i; i < instructions; ++i) {
            uint8 op = uint8(code[pc++]);
            require(op != 0x54 && op != 0x55 && op != 0x5c && op != 0x5d, "storage opcode");
            require(
                op != 0x1e && op != 0xf0 && op != 0xf1 && op != 0xf2 && op != 0xf4 && op != 0xf5 && op != 0xff,
                "forbidden opcode"
            );
            if (op == 0xfa) ++staticCalls;
            if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
        }
        // Solc may append unmapped constant data behind an INVALID delimiter.
        require(pc == code.length || (pc < code.length && code[pc] == 0xfe), "incomplete source map");
    }

    function testOpcodeScanContinuesPastInvalid() public pure {
        // INVALID, PUSH1 0x54, STATICCALL, then the unmapped data section.
        require(_scanOpcodes(hex"fe6054fafe54", "0:1:0;;") == 1, "missed staticcall");
    }

    function testVerifierRuntimeSizesAndOpcodes() public view {
        string[6] memory names = _verifierNames();
        for (uint256 i; i < names.length; ++i) {
            string memory path = _artifactPath("out", names[i]);
            string memory artifact = vm.readFile(vm.exists(path) ? path : _artifactPath("out-osaka", names[i]));
            bytes memory code = json.parseJsonBytes(artifact, ".deployedBytecode.object");
            require(code.length > 23 && code.length <= 24_576, names[i]);
            bytes memory sourceMap = bytes(json.parseJsonString(artifact, ".deployedBytecode.sourceMap"));
            uint256 staticCalls = _scanOpcodes(code, sourceMap);
            require(staticCalls == (i == 0 ? 5 : 0), "staticcall count");
        }
    }

    function testPragueOsakaBytecodeParity() public {
        string[6] memory names = _verifierNames();
        vm.skip(!vm.exists(_artifactPath("out", names[0])) || !vm.exists(_artifactPath("out-osaka", names[0])));
        for (uint256 i; i < names.length; ++i) {
            bytes memory prague = _runtime(_artifactPath("out", names[i]));
            bytes memory osaka = _runtime(_artifactPath("out-osaka", names[i]));
            require(keccak256(prague) == keccak256(osaka), names[i]);
        }
    }
}

contract StatementVerifier {
    function verifyQuorumProof(bytes32 sh, uint256, bytes calldata proof) external pure returns (bool) {
        return sh == abi.decode(proof, (bytes32));
    }
}

contract ReturnWordVerifier {
    uint256 private immutable size;
    uint256 private immutable word;

    constructor(uint256 size_, uint256 word_) {
        size = size_;
        word = word_;
    }

    fallback() external {
        uint256 n = size;
        uint256 v = word;
        assembly ("memory-safe") {
            mstore(0, v)
            return(0, n)
        }
    }
}

contract QuorumControllerTest is QuorumTestBase {
    function testRejectDelegatedVerifier() public {
        address delegate = address(new StatementVerifier());
        address delegated = address(0x123456);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", delegate));
        require(delegated.code.length == 23, "delegation length");
        vm.expectRevert(Controller.InvalidVerifier.selector);
        new Controller(delegated, ROOT, LO, POLICY);
    }

    function testVerifierReturnMustBeExactlyOneWordWithValueOne() public {
        _rejectReturn(31, 1);
        _rejectReturn(33, 1);
        _rejectReturn(32, 0);
        _rejectReturn(32, 2);
        Controller controller = new Controller(address(new ReturnWordVerifier(32, 1)), ROOT, LO, POLICY);
        controller.cancelNonce(1, type(uint64).max, "");
        require(_nonceUsed(controller, 1), "nonce not consumed");
    }

    function _rejectReturn(uint256 size, uint256 word) private {
        Controller controller = new Controller(address(new ReturnWordVerifier(size, word)), ROOT, LO, POLICY);
        vm.expectRevert(Controller.InvalidProof.selector);
        controller.cancelNonce(1, type(uint64).max, "");
        require(!_nonceUsed(controller, 1), "nonce consumed on rejection");
    }

    function testExecuteRejectsModexpAndSelf() public {
        Controller controller = new Controller(address(new StatementVerifier()), ROOT, LO, POLICY);
        Controller.Action memory a;
        a.target = address(5);
        vm.expectRevert(Controller.InvalidTarget.selector);
        controller.execute(a, "", "");
        a.target = address(controller);
        vm.expectRevert(Controller.InvalidTarget.selector);
        controller.execute(a, "", "");
    }

    function testExecuteBindsTypedPreimageAndConsumesNonce() public {
        Controller controller = new Controller(address(new StatementVerifier()), ROOT, LO, POLICY);
        Controller.Action memory a =
            Controller.Action(2, address(0x123456), 0, 100_000, keccak256(""), 0, type(uint64).max);
        bytes32 digest = keccak256(
            abi.encode(
                Wire.ACTION_TAG,
                block.chainid,
                address(controller),
                Runtime.PROGRAM_ID,
                ROOT,
                LO,
                POLICY,
                a.nonce,
                a.target,
                a.value,
                a.gasLimit,
                a.calldataHash,
                a.validAfter,
                a.validUntil
            )
        );
        controller.execute(a, "", abi.encode(_statementHash(ROOT, LO, digest, POLICY)));
        require(_nonceUsed(controller, a.nonce), "nonce not consumed");
        vm.expectRevert(Controller.NonceUsed.selector);
        controller.cancelNonce(a.nonce, type(uint64).max, "");
    }

    function testVerifierCodeHash() public {
        address verifier = address(new StatementVerifier());
        Controller controller = new Controller(verifier, ROOT, LO, POLICY);
        vm.etch(verifier, hex"00");
        vm.expectRevert(Controller.InvalidVerifier.selector);
        controller.cancelNonce(1, type(uint64).max, "");
    }

    function testGasGuardPreservesNonceOnFailure() public {
        Controller controller = new Controller(address(new ReturnWordVerifier(32, 1)), ROOT, LO, POLICY);
        Controller.Action memory a =
            Controller.Action(2, address(0x123456), 0, type(uint64).max, keccak256(""), 0, type(uint64).max);
        vm.expectRevert(Controller.InsufficientGas.selector);
        controller.execute(a, "", "");
        require(!_nonceUsed(controller, a.nonce), "nonce consumed on gas failure");
    }
}
