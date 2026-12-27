// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumRecursiveVerifier} from "../src/QuorumRecursiveVerifier.sol";
import {QuorumTestBase} from "./QuorumVerifierWire.t.sol";
import {QuorumFp4Field as F} from "../src/QuorumFp4Field.sol";
import {QuorumFp4RecursiveVerifier as Verifier} from "../src/QuorumFp4RecursiveVerifier.sol";
import {QuorumFp4K384 as K, QuorumFp4TranscriptAndFri} from "../src/QuorumFp4TranscriptAndFri.sol";
import {QuorumFp4Wire as Wire} from "../src/QuorumFp4Wire.sol";
import {QuorumFp4Runtime as Runtime} from "../src/generated/QuorumFp4Runtime.sol";
import {
    IQuorumFp4RecAirEval,
    IQuorumFp4FoldEval,
    IQuorumFp4WrapAirEval,
    Fp4Derived,
    IQuorumFp4WrapBinding,
    IQuorumFp4WindowEval,
    QuorumFp4Transcript
} from "../src/IQuorumFp4Evaluator.sol";
import {QuorumFp4SaltedFri as Fri} from "../src/QuorumFp4SaltedFri.sol";
import {QuorumFp4Precomputed as C} from "../src/generated/QuorumFp4Precomputed.sol";
import {K384Multiproof as Merkle} from "stark-lib/K384Multiproof.sol";
import {K384} from "stark-lib/K384.sol";

/// Only the reduced L2 key differs. L1b, both identities and all 26 queries
/// still run through the same production verification code.
contract Fp4FixtureTranscript is QuorumFp4TranscriptAndFri {
    function _outerKey() internal pure override returns (bytes memory, uint8, uint8) {
        return
            (
                hex"f56ff7a8fbe266e1bec1872cc5685e51e77977dd6dc8cd16b0cf0615d267087d23ba81b46c369dcfc6bd1bba6eaea4c3",
                16,
                0
            );
    }
}

contract Fp4FixtureVerifier is Verifier {
    constructor(address t, address wb, address wa, address rec, address fold, address w)
        Verifier(t, wb, wa, rec, fold, w)
    {}

    // The committed wire still embeds the production statement domain.
    function PROGRAM_ID() public pure override returns (bytes32) {
        return keccak256("glaux.test.fp4.wrap");
    }

    function _transcriptHash() internal pure override returns (bytes32) {
        return 0x835bf36bca0871802a18432033f320ac921928cda765a06a6b89cf8996538de6;
    }
}

contract Fp4ReplayProbe is Fp4FixtureTranscript {
    function replay(bytes calldata proof, bytes32 sh) external pure returns (uint256) {
        bytes calldata l2 = proof[14857:];
        K384.State memory state = K384.prefix(C.QUORUM_L1B_VK_DIGEST_4);
        QuorumFp4Transcript memory t;
        require(_l1Transcript(proof[561:14857], 4, _statementWords(proof[:112]), state, t));
        Fri.Challenges memory c;
        require(_l2Transcript(l2, sh, state, c));
        Merkle.Level[5] memory levels;
        require(Fri.authenticate(l2, c, levels), "multiproof");
        require(Fri.verify(l2, c), "DEEP or fold");
        uint256 eta = c.eta;
        c.eta = 0;
        require(!Fri.verify(l2, c), "zero eta");
        c.eta = eta;
        c.linear ^= 1;
        require(!Fri.verify(l2, c), "DEEP mismatch with authenticated leaves");
        c.linear ^= 1;
        c.beta[0] ^= 1;
        require(!Fri.verify(l2, c), "changed fold challenge");
        Fri.Challenges memory bad;
        require(!_l2Transcript(l2, sh ^ bytes32(uint256(1)), state, bad) || !Fri.verify(l2, bad), "publicInputsHash");
        return 14857 + levels[2].start + 32;
    }
}

abstract contract Fp4TestBase is QuorumTestBase {
    uint256 constant INNER = 561;
    uint256 constant OUTER = INNER + 14296;
    uint256 constant LEAVES = OUTER + 6136;
    string constant FILE = "quorum/vectors/quorum/fp4-c16-test.bin";
    Verifier internal verifier;
    Verifier internal production;
    address internal fixtureTranscript;
    address internal transcript;
    address internal binder;
    address internal windows;
    address internal wrap;
    address internal rec;
    address internal fold;
    event log_named_uint(string key, uint256 value);

    function setUp() public {
        transcript = _deploy("QuorumFp4TranscriptAndFri");
        windows = _deploy("QuorumFp4WindowEval");
        binder = _deploy("QuorumFp4WrapBinding");
        wrap = _deploy("QuorumFp4WrapAirEval");
        rec = _deploy("QuorumFp4RecAirEval");
        fold = _deploy("QuorumFp4FoldEval");
        production =
            Verifier(_deploy("QuorumFp4RecursiveVerifier", abi.encode(transcript, binder, wrap, rec, fold, windows)));
        fixtureTranscript = _deployArtifact("QuorumFp4Verifier.t.sol:Fp4FixtureTranscript", "");
        verifier = Verifier(
            _deployArtifact(
                "QuorumFp4Verifier.t.sol:Fp4FixtureVerifier",
                abi.encode(fixtureTranscript, binder, wrap, rec, fold, windows)
            )
        );
    }

    function _evaluate(bytes memory ctx, uint256 m, uint256 z, Fp4Derived memory d)
        internal
        view
        returns (uint256[86] memory)
    {
        bytes memory values = IQuorumFp4WindowEval(windows).evaluate(ctx, m, z, d);
        IQuorumFp4WrapBinding binding = IQuorumFp4WrapBinding(binder);
        return binding.evaluate(ctx, m, d.rho, values);
    }

    function _ext(uint64 i) internal pure returns (uint256) {
        return F.pack(i, i + 1, i + 2, i + 3);
    }

    function _hash(bytes memory proof) internal pure returns (bytes32) {
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        return keccak256(abi.encodePacked(keccak256("glaux.quorum.stark.zk.v1.fp4"), root, lo, digest, policy));
    }
}

contract QuorumFp4VerifierTest is Fp4TestBase {
    function testRuntimeSizes() public {
        emit log_named_uint("recursive", address(production).code.length);
        emit log_named_uint("transcript", transcript.code.length);
        emit log_named_uint("window eval", windows.code.length);
        emit log_named_uint("wrap binding", binder.code.length);
        emit log_named_uint("wrap AIR", wrap.code.length);
        emit log_named_uint("recursive AIR", rec.code.length);
        emit log_named_uint("fold", fold.code.length);
    }

    function testTranscript() public view {
        K384.State memory state = K384.prefix(
            hex"d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2"
        );
        require(K.squeeze(state) == 0x290b0dd859b1e61f3e7dab8e8d9e4e9eba2143250fb277a98683442af2a2a689);
        require(
            state.hi == 0x8683442af2a2a6893f27afcef02d340bf8bcd3c89d989c8b907098cc2a69ffba
                && state.lo == 0xc20298c6a079428976f5ac64f6164377
        );
        bytes memory data = new bytes(96);
        for (uint256 i; i < 96; ++i) {
            data[i] = bytes1(uint8(i));
        }
        this.absorptions(data);
    }

    function absorptions(bytes calldata data) external pure {
        K384.State memory state = K384.init("quartic");
        K.absorbFp4(state, data[:32]);
        require(
            state.hi == 0xc7d0d3b332e887c7f9aea4073dbc00f00be6a0c2d9b954533b64d776a7e889f6
                && state.lo == 0x687e1c4dd1f918b9873c20eabbb08371
        );
        K.absorbSlice(state, data);
        require(
            state.hi == 0xbd21540c8ac980ace247049b7ca4cb0d7c781332be4ac60d0f8c0d73d0b2439a
                && state.lo == 0xed427401d006e932b763d7c83b250f98
        );
    }

    function _binding(uint256 m, bool nonzero, bytes32 expected) private view {
        bytes memory ctx = new bytes(14296);
        if (nonzero) {
            for (uint256 i; i < (m == 4 ? 36 : 42); ++i) {
                uint256 limb = i + (i < 6 ? 1 : 7); // Tree 1 is the fixed VK.
                assembly ("memory-safe") { mstore(add(add(ctx, 32), mul(i, 8)), shl(192, limb)) }
            }
        }
        for (uint256 i; i < 436; ++i) {
            uint256 x = _ext(uint64(i < 307 ? i + 1 : i - 306));
            assembly ("memory-safe") { mstore(add(add(ctx, 368), mul(i, 32)), x) }
        }
        Fp4Derived memory d;
        d.z = _ext(3);
        d.rho = _ext(11);
        d.linear = _ext(17);
        d.eta = _ext(23);
        for (uint64 i; i < 4; ++i) {
            d.beta[i] = _ext(31 + i);
        }
        for (uint256 i; i < 49; ++i) {
            d.draws[i] = (i * 713993 + 12345) % (m * 1048576);
        }
        bytes memory values = IQuorumFp4WindowEval(windows).evaluate(ctx, m, _ext(123), d);
        // Full helper bytes captured from the pre-optimization runtime.
        if (m == 16) {
            require(
                keccak256(values) == 0xc7f3249444bf746cef61fa0ee7a8c075f4ce6f973020a3623de0d8d4c83319e5, "C64 window"
            );
        }
        if (m == 32) {
            require(
                keccak256(values) == 0x5976e592c5127dfe9b12b2daec23c7bf22f3b8116e8e0fe345b62cea79b2dc13, "C128 window"
            );
        }
        IQuorumFp4WrapBinding binding = IQuorumFp4WrapBinding(binder);
        uint256[86] memory vals = binding.evaluate(ctx, m, d.rho, values);

        require(keccak256(abi.encode(vals)) == expected, "binding");
    }

    function testBindingC16() public view {
        _binding(4, true, 0xcca6cda5544c1b510246a55c8000a84a76bb7a0ceafa8271ee16df95944c8956);
    }

    function testBindingC16ZeroRoots() public view {
        _binding(4, false, 0x7618c677fe8b5852b0c05f338e0b1b16b9f02967bba0dc66e5de664c05b0aac2);
    }

    function testBindingC64() public view {
        _binding(16, true, 0x9ac080f24a6ee5ab076b6c391b964b5aa5b5e4c0ae2ca696c4488d2768717feb);
    }

    function testBindingC64ZeroRoots() public view {
        _binding(16, false, 0x49547f1e826ade50e636f43f8e972edefd3a35c20e27363b686e8747119a9592);
    }

    function testBindingC128() public view {
        _binding(32, true, 0x33b8c43e23c01d6fd295b35e62158465aff6f8baffa47718cf7305308f9d0f3b);
    }

    function testBindingC128ZeroRoots() public view {
        _binding(32, false, 0xe659ef3f9938687a30fa5248ef14110e3afa1809a4d0b30f11c3216e596197c1);
    }

    // Reference output from the original full 16,384-slot interpolator.
    // C64 also exercises the radix-four final round. Zero rho and beta
    // are valid, and deliberately repeated draws exercise both endpoints.
    function testBindingBoundary() public view {
        bytes memory ctx = new bytes(14296);
        uint64 max = uint64(F.P - 1);
        uint256 v = F.pack(max, max, max, max);
        for (uint256 i; i < 446; ++i) {
            assembly ("memory-safe") { mstore(add(add(ctx, 32), mul(i, 32)), v) }
        }
        Fp4Derived memory d;
        d.z = v;
        d.eta = v;
        for (uint256 i; i < 49; ++i) {
            d.draws[i] = (i % 2) * (16777216 - 1);
        }
        uint256[86] memory values = _evaluate(ctx, 16, v, d);
        require(keccak256(abi.encode(values)) == 0x58d73824953fef634d66d5b0a196e81fbbc199e15a0b138b041837b1b9f3cbc4);
    }

    function testVerifyQuorumProofGas() public {
        bytes memory proof = vm.readFileBinary(FILE);
        require(verifier.verifyQuorumProof(_hash(proof), POLICY, proof), "fixture");
        (, uint64 gasUsed,,,) = vm.lastCallGas();
        emit log_named_uint("verifyQuorumProof", gasUsed);
        // Direct ABI intrinsic cost of the committed C16 wire, with no access list.
        require(uint256(gasUsed) + 1_815_936 + 1_000_000 <= 16_777_216, "Osaka margin");
        require(!production.verifyQuorumProof(_hash(proof), POLICY, proof), "production accepted test domain");
    }

    function parse(bytes calldata proof, bytes32 sh) external pure returns (uint256) {
        (uint256 m, uint256 at) = Wire.parse(sh, POLICY, proof);
        return m == 4 ? at : 0;
    }

    function testPreimageProfiles() public view {
        require(production.PROGRAM_ID() == Runtime.PROGRAM_ID);
        require(verifier.PROGRAM_ID() == keccak256("glaux.test.fp4.wrap"));
        require(verifier.PROGRAM_ID() != production.PROGRAM_ID());
        require(Runtime.PROGRAM_ID == keccak256("glaux.quorum.stark.zk.v1.fp4"));
        for (uint8 tag = 0x80; tag <= 0x82; ++tag) {
            bytes32 typeTag = tag == 0x80 ? Wire.ACTION_TAG : tag == 0x81 ? Wire.CANCEL_TAG : Wire.ROTATE_TAG;
            bytes memory head =
                abi.encode(typeTag, uint256(1), address(17), Runtime.PROGRAM_ID, ROOT, LO, POLICY, uint256(0));
            bytes memory tail;
            if (tag == 0x80) {
                tail = abi.encode(address(34), uint256(0), uint256(0), bytes32(0), uint256(0), uint256(2));
            }
            if (tag == 0x81) tail = abi.encode(uint256(2));
            if (tag == 0x82) tail = abi.encode(ROOT, LO, POLICY + (1 << 96), uint256(0), uint256(2));
            bytes memory preimage = bytes.concat(head, tail);
            bytes memory proof =
                abi.encodePacked(ROOT, LO, keccak256(preimage), POLICY, tag, preimage, new bytes(14296 + 6136));
            require(this.parse(proof, _hash(proof)) == 113 + preimage.length);
            proof[112] = bytes1(tag & 0x7f);
            require(this.parse(proof, _hash(proof)) == 0);
            proof[112] = bytes1(tag);
            bytes32 cubic = keccak256("glaux.quorum.stark.zk.v1");
            assembly ("memory-safe") {
                mstore(add(proof, 241), cubic)
                mstore(add(proof, 80), keccak256(add(proof, 145), mload(preimage)))
            }
            require(this.parse(proof, _hash(proof)) == 0);
        }
    }

    function testCubicRejected() public view {
        bytes memory proof = vm.readFileBinary("quorum/vectors/quorum/controller-execute.bin");
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        require(!production.verifyQuorumProof(_statementHash(root, lo, digest, policy), policy, proof));
        require(!production.verifyQuorumProof(_hash(proof), policy, proof));
    }

    function testStatementAndLength() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        require(!verifier.verifyQuorumProof(sh ^ bytes32(uint256(1)), POLICY, proof));
        require(!verifier.verifyQuorumProof(sh, POLICY ^ 1, proof));
        require(!verifier.verifyQuorumProof(sh, POLICY, bytes.concat(proof, hex"00")));
        assembly ("memory-safe") { mstore(proof, sub(mload(proof), 1)) }
        require(!verifier.verifyQuorumProof(sh, POLICY, proof));
        assembly ("memory-safe") { mstore(proof, 112) }
        require(!verifier.verifyQuorumProof(sh, POLICY, proof));
    }

    function testReplayAndTampering() public {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        Fp4ReplayProbe probe = Fp4ReplayProbe(_deployArtifact("QuorumFp4Verifier.t.sol:Fp4ReplayProbe", ""));
        uint256 fri = probe.replay(proof, sh);
        uint256[15] memory offsets = [
            INNER + 7,
            INNER + 55,
            INNER + 103,
            OUTER + 7,
            OUTER + 55,
            INNER + 335,
            INNER + 367,
            OUTER - 1,
            OUTER + 127,
            OUTER + 3904,
            OUTER + 4079,
            LEAVES - 1,
            LEAVES,
            fri + 31,
            proof.length - 1
        ];
        for (uint256 i; i < offsets.length; ++i) {
            proof[offsets[i]] ^= 0x01;
            require(!verifier.verifyQuorumProof(sh, POLICY, proof), "tampered proof");
            proof[offsets[i]] ^= 0x01;
        }
    }

    function testCanonicalLimbs() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        uint256[5] memory offsets = [INNER + 336, OUTER - 40, OUTER + 96, LEAVES - 40, LEAVES + 32];
        for (uint256 i; i < offsets.length; ++i) {
            for (uint256 j; j < 4; ++j) {
                uint256 ptr = offsets[i] + 8 * j;
                uint256 saved;
                assembly ("memory-safe") {
                    ptr := add(add(proof, 32), ptr)
                    saved := mload(ptr)
                    mstore(ptr, or(shl(192, 0xffffffff00000001), shr(64, shl(64, saved))))
                }
                require(!verifier.verifyQuorumProof(sh, POLICY, proof), "noncanonical");
                assembly ("memory-safe") { mstore(ptr, saved) }
            }
        }
    }

    function testCapacitySwap() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        uint256 policy = POLICY ^ (uint256(16 ^ 64) << 224);
        assembly ("memory-safe") {
            mstore(add(proof, 112), policy)
            mstore(add(proof, 337), policy)
            mstore(add(proof, 80), keccak256(add(proof, 145), 448))
        }
        bytes32 sh = _hash(proof);
        require(this.parseCapacity(proof, sh, policy) == 16);
        require(!verifier.verifyQuorumProof(sh, policy, proof));
    }

    function parseCapacity(bytes calldata proof, bytes32 sh, uint256 policy) external pure returns (uint256 m) {
        (m,) = Wire.parse(sh, policy, proof);
    }

    function testFp4RejectedByCubic() public {
        bytes memory args = abi.encode(
            _deploy("QuorumTranscriptAndFri"),
            _deploy("QuorumWrapBinding"),
            _deploy("QuorumWrapAirEval"),
            _deploy("QuorumRecAirEval"),
            _deploy("QuorumFoldEval")
        );
        QuorumRecursiveVerifier cubic = QuorumRecursiveVerifier(_deploy("QuorumRecursiveVerifier", args));
        bytes memory proof = vm.readFileBinary(FILE);
        (bytes32 root, bytes16 lo, bytes32 digest, uint256 policy) = _statement(proof);
        require(!cubic.verifyQuorumProof(_hash(proof), policy, proof));
        require(!cubic.verifyQuorumProof(_statementHash(root, lo, digest, policy), policy, proof));
    }

    function _rejectConstructor(address[6] memory helpers) private {
        bytes memory init =
            bytes.concat(vm.getCode("QuorumFp4RecursiveVerifier.sol:QuorumFp4RecursiveVerifier"), abi.encode(helpers));
        vm.expectRevert(Verifier.InvalidHelper.selector);
        assembly ("memory-safe") { pop(create(0, add(init, 32), mload(init))) }
    }

    function testHelperPins() public {
        bytes memory proof = vm.readFileBinary(FILE);
        bytes32 sh = _hash(proof);
        require(verifier.verifyQuorumProof(sh, POLICY, proof));
        address[6] memory helpers = [transcript, binder, wrap, rec, fold, windows];
        for (uint256 i; i < 6; ++i) {
            address original = helpers[i];
            helpers[i] = helpers[(i + 1) % 6];
            _rejectConstructor(helpers);
            helpers[i] = original;
            address target = i == 0 ? fixtureTranscript : original;
            bytes memory saved = target.code;
            vm.etch(target, hex"00");
            require(!verifier.verifyQuorumProof(sh, POLICY, proof));
            vm.etch(target, saved);
        }
        require(verifier.verifyQuorumProof(sh, POLICY, proof));
    }

    function testDelegationDesignator() public {
        address delegate = _deploy("QuorumFp4FoldEval");
        vm.etch(fold, abi.encodePacked(hex"ef0100", delegate));
        _rejectConstructor([transcript, binder, wrap, rec, fold, windows]);
        bytes memory proof = vm.readFileBinary(FILE);
        require(!verifier.verifyQuorumProof(_hash(proof), POLICY, proof));
    }
}

contract QuorumFp4EvaluatorTest is Fp4TestBase {
    function testArithmetic() public pure {
        uint64 max = uint64(F.P - 1);
        uint256 x = F.pack(max, max, max, max);
        require(F.isCanonical(x));
        require(F.square(x) == F.pack(22, 16, 10, 4));
        require(F.mul(x, x) == F.square(x));
        require(F.mul(F.inverse(x), x) == F.ONE);
        require(F.pow(F.W, 4) == F.fromBase(7));
        for (uint256 i; i < 4; ++i) {
            require(!F.isCanonical(F.P << (64 * i)));
        }
    }

    function _rec(bytes memory ctx, uint256 m, QuorumFp4Transcript memory t) private view returns (uint256, uint256) {
        return IQuorumFp4RecAirEval(rec).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval);
    }

    function _fold(bytes memory ctx, uint256 m, QuorumFp4Transcript memory t, uint256 base, uint256 rhs)
        private
        view
        returns (bool)
    {
        return IQuorumFp4FoldEval(fold).evaluate(ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, t.publicEval, base, rhs);
    }

    // solidity_identity_vectors computes the two sides independently.
    // These synthetic OOD words give a valid composition and an unrelated
    // quotient, so FOLD must accept the former and reject the latter.
    function _identity(uint256 m, uint256 expectedBase, uint256 expectedRhs, uint256 composition) private view {
        bytes memory ctx = new bytes(14296);
        for (uint64 i; i < 307; ++i) {
            uint256 x = _ext(i + 1);
            assembly ("memory-safe") { mstore(add(add(ctx, 368), mul(i, 32)), x) }
        }
        QuorumFp4Transcript memory t;
        t.derived.z = _ext(3);
        t.gamma = _ext(11);
        t.beta = _ext(17);
        t.alpha = _ext(23);
        t.publicEval = _ext(31);
        (uint256 base, uint256 rhs) = _rec(ctx, m, t);
        require(base == expectedBase && rhs == expectedRhs);
        require(_fold(ctx, m, t, base, composition));
        require(!_fold(ctx, m, t, base, rhs));
    }

    function testIdentityC64() public view {
        _identity(
            16,
            0x56b114406c4a8f8d6afb5a61b88723131777ce880b7ac77b8924c75e8c78adf6,
            0xf253bfb72a7c56755881f37c502550df746a46c9886a664c0f3ed2d1e82b88f1,
            0x191b5b41322f78fb9f670cda387e48cdef551462646cb3d566249b23e40bae06
        );
    }

    function testIdentityC128() public view {
        _identity(
            32,
            0x4da2c3e66da00b07435e8a76ffcd5a0db3e38e3d4771c65900c1dd6a5948c794,
            0x385acae3e50d28f0bbc9df443d5857bc25d8701c5d23dda44983603c2b87fd2e,
            0x72adf4cd0c4ae733f229b36a2be469e2f05715ae9726b9c6e3e3c585e1fddffb
        );
    }

    function testDirectEvaluators() public view {
        bytes memory proof = vm.readFileBinary(FILE);
        this.checkEvaluators(proof, _hash(proof));
    }

    function checkEvaluators(bytes calldata proof, bytes32 sh) external view {
        bytes calldata ctx = proof[INNER:OUTER];
        QuorumFp4Transcript memory t =
            Fp4FixtureTranscript(fixtureTranscript).run(sh, proof[:112], 4, ctx, proof[OUTER:]);
        require(t.ok);
        _checkInner(ctx, t);
        uint256[86] memory vals = _evaluate(ctx, 4, t.z2, t.derived);
        bytes memory ood = proof[OUTER + 96:OUTER + 3904];
        IQuorumFp4WrapAirEval eval = IQuorumFp4WrapAirEval(wrap);
        require(eval.evaluate(vals, ood, t.z2, t.alpha2));
        require(!eval.evaluate(vals, ood, t.z2 ^ 1, t.alpha2));
        require(!eval.evaluate(vals, ood, t.z2, t.alpha2 ^ 1));
        ood[31] ^= 0x01;
        require(!eval.evaluate(vals, ood, t.z2, t.alpha2));
        ood[31] ^= 0x01;
        for (uint256 i; i < 86; ++i) {
            vals[i] ^= 1;
            require(!eval.evaluate(vals, ood, t.z2, t.alpha2), "binding mutation");
            vals[i] ^= 1;
        }
    }

    function _checkInner(bytes memory ctx, QuorumFp4Transcript memory t) private view {
        (uint256 base, uint256 rhs) = _rec(ctx, 4, t);
        require(_fold(ctx, 4, t, base, rhs));
        require(!_fold(ctx, 4, t, base ^ 1, rhs));
        require(!_fold(ctx, 4, t, base, rhs ^ 1));
        for (uint256 i; i < 6; ++i) {
            _mutate(ctx, t, i);
            (uint256 b, uint256 r) = _rec(ctx, 4, t);
            require(b != base || r != rhs, "unchanged REC");
            require(!_fold(ctx, 4, t, b, r), "L1b identity");
            _mutate(ctx, t, i);
        }
    }

    function _mutate(bytes memory ctx, QuorumFp4Transcript memory t, uint256 i) private pure {
        if (i == 0) ctx[367] ^= 0x01;
        if (i == 1) t.alpha ^= 1;
        if (i == 2) t.derived.z ^= 1;
        if (i == 3) t.gamma ^= 1;
        if (i == 4) t.beta ^= 1;
        if (i == 5) t.publicEval ^= 1;
    }

    function _rejectInnerPoint(bytes memory ctx, uint256 bad) private view {
        {
            IQuorumFp4RecAirEval eval = IQuorumFp4RecAirEval(rec);
            try eval.evaluate(ctx, 4, 0, 0, 0, bad, 0) {
                revert("REC z.d");
            } catch {}
        }
        {
            IQuorumFp4FoldEval eval = IQuorumFp4FoldEval(fold);
            try eval.evaluate(ctx, 4, 0, 0, 0, bad, 0, 0, 0) {
                revert("FOLD z.d");
            } catch {}
        }
    }

    function testInvalidChallenges() public view {
        bytes memory ctx = new bytes(14296);
        Fp4Derived memory d;
        d.z = _ext(3);
        d.eta = F.ONE;
        uint256 z = _ext(4);
        uint256 bad = z & ~F.MASK;
        // A valid challenge reaches the arithmetic on the same buffers.
        uint256[86] memory vals = _evaluate(ctx, 4, z, d);
        bytes memory ood = new bytes(3808);
        IQuorumFp4WrapAirEval eval = IQuorumFp4WrapAirEval(wrap);
        eval.evaluate(vals, ood, z, F.ONE);
        try eval.evaluate(vals, ood, bad, F.ONE) {
            revert("WRAP_AIR z.d");
        } catch {}
        _rejectInnerPoint(ctx, bad);
        IQuorumFp4WindowEval binding = IQuorumFp4WindowEval(windows);
        try binding.evaluate(ctx, 4, bad, d) {
            revert("L2 z.d");
        } catch {}
        d.z = bad;
        try binding.evaluate(ctx, 4, z, d) {
            revert("L1b z.d");
        } catch {}
        d.z = _ext(3);
        d.eta = 0;
        try binding.evaluate(ctx, 4, z, d) {
            revert("zero eta");
        } catch {}
    }
}

contract QuorumFp4CanonicalTest is QuorumTestBase {
    function canonical(bytes calldata data) external pure returns (bool) {
        return Merkle.canonical(data);
    }

    function canonicalLeaf(bytes calldata data, uint256 tree) external pure returns (bool) {
        Merkle.Level memory l = Merkle.Level(new uint256[](1), 1, 48, 1, data.length - 48);
        return Fri.read(data, l, tree, 0) == data.length;
    }

    // One-leaf trees let us recompute the matching root even for invalid
    // encodings. Authentication alone cannot reject these mutations.
    function _leaf(uint256 tree, uint256 lane, uint256 value, bool ok) private view {
        uint64 n = tree == 1 ? 36 : 32;
        bytes memory leaf = new bytes(32 + 8 * n);
        assembly ("memory-safe") { mstore(add(add(leaf, 40), mul(lane, 8)), value) }
        uint32 tag = tree == 1 ? 0x52060300 : 0x52060400;
        bytes memory body = abi.encodePacked(hex"01", tag, uint32(0), n, leaf);
        bytes32 hi = keccak256(bytes.concat(hex"80", body));
        bytes16 lo = bytes16(keccak256(bytes.concat(hex"81", body)));
        require(this.canonicalLeaf(abi.encodePacked(hi, lo, leaf), tree) == ok, "leaf");
    }

    function testDecoderBoundaries() public view {
        for (uint256 i; i < 3; ++i) {
            uint256 value = i == 0 ? F.P - 1 : i == 1 ? F.P : F.MASK;
            bool ok = i == 0;
            for (uint256 lane; lane < 4; ++lane) {
                uint256 word = value << (64 * lane);
                require(F.isCanonical(word) == ok);
                require(this.canonical(abi.encode(word)) == ok);
            }
            for (uint256 lane; lane < 6; ++lane) {
                for (uint256 tree; tree < 7; ++tree) {
                    bytes memory roots = new bytes(336);
                    uint256 pos = tree * 48 + lane * 8;
                    for (uint256 j; j < 8; ++j) {
                        roots[pos + j] = bytes8(uint64(value))[j];
                    }
                    require(this.canonical(roots) == ok, "L1b root");
                    if (tree == 0) {
                        (bytes32 hi, bytes16 lo) = abi.decode(roots, (bytes32, bytes16));
                        require(Wire.isCanonicalDigest48(hi, lo) == ok, "statement");
                    }
                }
            }
            for (uint256 lane; lane < 36; ++lane) {
                _leaf(1, lane, value, ok);
                if (lane < 32) _leaf(2, lane, value, ok);
            }
        }
    }
}
