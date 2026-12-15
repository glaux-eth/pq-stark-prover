// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {RecursiveBase, RecAirEval, WrapBindingAndAir, Verifier} from "./RecursiveVerifierVectors.t.sol";
import {P2SpxBatchVerifier} from "../src/P2SpxBatchVerifier.sol";
import {P2SpxPrecomputed as V1} from "../src/generated/P2SpxPrecomputed.sol";
import {V1VectorMeta as Meta} from "./generated/V1VectorMeta.sol";
import {BatchBridgeV2 as Bridge} from "../src/lib/BatchBridgeV2.sol";
import {K384Multiproof as Merkle} from "../src/lib/K384Multiproof.sol";
import {RecursiveAir as A} from "../src/lib/RecursiveAir.sol";
import {RecursiveTranscript} from "../src/P2SpxRecursiveBatchVerifier.sol";
import {K384} from "../src/lib/K384.sol";
import {P2SpxRecursivePrecomputed as C} from "../src/generated/P2SpxRecursivePrecomputed.sol";

abstract contract NegativeBase is RecursiveBase, RecursiveTranscript {
    uint256 constant CTX = 352 + 16 * 66;
    uint256 constant OUTER = CTX + 8504;

    function reject(bytes memory p) internal view {
        require(!recursive.verifyProof(publicHash(p), p), "accepted mutation");
    }

    function flip(uint256 at) internal view {
        bytes memory p = vector(16);
        p[at] ^= 0x01;
        reject(p);
    }

    function replace(uint256 at, uint256 value) internal view {
        bytes memory p = vector(16);
        require(value <= type(uint64).max);
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes8 v = bytes8(uint64(value));
        for (uint256 i; i < 8; ++i) {
            p[at + i] = v[i];
        }
        reject(p);
    }
}

contract RecursiveVerifierNegative is NegativeBase {
    function cut(uint256 length) private view {
        bytes memory p = vector(16);
        require(length < p.length);
        bytes32 h = publicHash(p);
        assembly ("memory-safe") { mstore(p, length) }
        require(!recursive.verifyProof(h, p));
    }

    function testPublicHash() public view {
        require(!recursive.verifyProof(bytes32(0), vector(16)));
    }

    // Each change preserves the bridge shape. reject() hashes the modified header.
    function testChangedValidUntil() public view {
        flip(287);
    }

    function testChangedBatchSeq() public view {
        replace(152, 2);
    }

    function testChangedPrevHeaderHash() public view {
        flip(191);
    }

    function testChangedDaCommitment() public view {
        flip(351);
    }

    function testChangedChainId() public view {
        replace(56, 2);
    }

    function testChangedEntryPoint() public view {
        flip(95);
    }

    function testChangedAggregator() public view {
        flip(127);
    }

    function testV1InV2() public view {
        Meta.Vector memory v = Meta.get(1);
        bytes memory p = vm.readFileBinary(string.concat("../vectors/v1/", v.name, ".bin"));
        require(!recursive.verifyProof(v.publicInputsHash, p));
        reject(p);
    }

    function testV2InV1() public {
        address evaluator = deploy("P2SpxAirEval.sol:P2SpxAirEval", "");
        bytes32[3] memory roots = [V1.PREPROCESSED_ROOT_V1_N1, V1.PREPROCESSED_ROOT_V1_N2, V1.PREPROCESSED_ROOT_V1_N4];
        address v1 = deploy(
            "P2SpxBatchVerifier.sol:P2SpxBatchVerifier",
            abi.encode(recursive.PROGRAM_ID(), 3, 16, 19, 24, roots, evaluator)
        );
        bytes memory p = vector(16);
        require(!P2SpxBatchVerifier(v1).verifyProof(publicHash(p), p));
    }

    function testRepeatedKeyTag() public view {
        flip(352 + 66 + 33);
    }

    function testRepeatedKeyChanges() public view {
        flip(352 + 66 + 34);
    }

    function testTrailingByte() public view {
        reject(bytes.concat(vector(16), hex"00"));
    }

    function testTruncatedSibling() public view {
        cut(vector(16).length - 1);
    }

    function testFinalSibling() public view {
        flip(vector(16).length - 1);
    }

    function testMissingSibling() public view {
        cut(vector(16).length - 48);
    }

    function testSwappedEvaluators() public {
        bytes memory init = bytes.concat(
            vm.getCode("P2SpxRecursiveBatchVerifier.sol:P2SpxRecursiveBatchVerifier"),
            abi.encode(recursive.REC(), recursive.WRAP())
        );
        address deployed;
        assembly ("memory-safe") { deployed := create(0, add(init, 32), mload(init)) }
        require(deployed == address(0));
    }

    function testCodeHashRec() public {
        vm.etch(recursive.REC(), hex"00");
        reject(vector(16));
    }

    function testCodeHashWrap() public {
        vm.etch(recursive.WRAP(), hex"00");
        reject(vector(16));
    }

    function testV1VersionWord() public view {
        replace(24, 1);
    }

    function testMissingVersion() public view {
        replace(24, 0);
    }

    function testZeroSeq() public view {
        replace(152, 0);
    }

    function testZeroOps() public view {
        replace(216, 0);
    }

    function testOversizeOps() public view {
        replace(216, 129);
    }

    function testZeroExpiry() public view {
        replace(280, 0);
    }

    function testExpiryPadding() public view {
        replace(280, 1 << 48);
    }

    function testZeroKeyCount() public view {
        flip(384);
    }

    function testThreeKeys() public view {
        bytes memory p = vector(16);
        p[384] = 0x03;
        reject(p);
    }

    function testDuplicateKeys() public view {
        bytes memory p = vector(16);
        p[384] = 0x02;
        assembly ("memory-safe") { mcopy(add(p, 450), add(p, 417), 33) }
        reject(p);
    }

    function testNonCanonicalContext() public view {
        replace(CTX, P);
    }

    function testNonCanonicalContextEnd() public view {
        replace(CTX + 8488, P);
    }

    function testNonCanonicalContextOod() public view {
        replace(CTX + 336, P);
    }

    function testNonceUpper() public view {
        flip(CTX + 8496);
    }

    function testNonceLower() public view {
        flip(CTX + 8503);
    }

    function malformed(bytes calldata proof, uint256 a, uint256 b) external pure returns (uint256) {
        uint256[] memory ids = new uint256[](2);
        ids[0] = a;
        ids[1] = b;
        return Merkle.read(proof, Merkle.Level(ids, 2, 48, 8, 8), 0);
    }

    function canonical(bytes calldata data) external pure returns (bool) {
        return Merkle.canonical(data);
    }

    function testCanonicalLanesAndTail() public view {
        // One unrolled group, one word and three trailing limbs.
        bytes memory data = new bytes(55 * 8);
        require(this.canonical(data));
        for (uint256 i; i < 55; ++i) {
            uint256 index = i * 8;
            for (uint256 j; j < 8; ++j) {
                data[index + j] = bytes8(0xffffffff00000000)[j];
            }
            require(this.canonical(data));
            data[index + 7] = 0x01;
            require(!this.canonical(data));
            data[index + 7] = 0x00;
        }
        require(!this.canonical(new bytes(7)));
    }

    function testUnsorted() public view {
        require(this.malformed(new bytes(512), 2, 1) == 0);
    }

    function testRepeated() public view {
        require(this.malformed(new bytes(512), 1, 1) == 0);
    }

    function testOutOfRange() public view {
        require(this.malformed(new bytes(512), 1, 8) == 0);
    }

    function testVersionPadding() public view {
        flip(0);
    }

    function testChainPadding() public view {
        flip(32);
    }

    function testEntryPadding() public view {
        flip(64);
    }

    function testAggregatorPadding() public view {
        flip(96);
    }

    function testSeqPadding() public view {
        flip(128);
    }

    function testCountPadding() public view {
        flip(192);
    }

    function testRoot() public view {
        flip(224);
    }

    function testDirtyExpiry() public view {
        flip(256);
    }

    function testProgram() public view {
        flip(288);
    }

    function testOpHash() public view {
        flip(352);
    }

    function testKeyTag() public view {
        flip(385);
    }

    function testKeySeed() public view {
        flip(386);
    }

    function testKeyRoot() public view {
        flip(402);
    }

    function testFinalOp() public view {
        flip(1342);
    }

    function testLastKey() public view {
        flip(1407);
    }

    function testSeedHigh() public view {
        replace(386, P);
    }

    function testSeedLow() public view {
        replace(394, P);
    }

    function testRootHigh() public view {
        replace(402, P);
    }

    function testRootLow() public view {
        replace(410, P);
    }

    function testMissingHeader() public view {
        cut(351);
    }

    function testMissingCount() public view {
        cut(384);
    }

    function testMissingKey() public view {
        cut(410);
    }

    function testMissingBridge() public view {
        cut(1407);
    }

    function testMissingContext() public view {
        cut(OUTER - 1);
    }

    function testMissingOod() public view {
        cut(OUTER + 96);
    }

    function testMissingNonce() public view {
        cut(OUTER + 4663);
    }

    function testPaddingSource() public view {
        bytes memory p = vector(5);
        // Final byte of the second key in the last real operation.
        p[352 + 3 * 66 + 98] ^= 0x01;
        reject(p);
    }
}

contract RecursiveAirNegative is NegativeBase {
    struct Bound {
        Inner inner;
        bytes ctx;
        bytes ood;
        bytes pairs;
        uint256 z;
        uint256 alpha;
    }

    function _rec(uint256 at, uint256 m) private view {
        A.reservePoly();
        Bound memory b = this.binding(vector(16));
        require(_identity(b, 4));
        if (m == 4) {
            if (at == 48) b.inner.gamma ^= 1;
            else if (at == 72) b.inner.beta ^= 1;
            else if (at == 96) b.inner.alpha ^= 1;
            else if (at == 120) b.inner.derived.z ^= 1;
            else b.ctx[at] ^= 0x01;
        }
        require(!_identity(b, m));
    }

    function _identity(Bound memory b, uint256 m) private view returns (bool) {
        RecAirEval eval = RecAirEval(recursive.REC());
        Inner memory t = b.inner;
        return eval.evaluate(b.ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, _publicRlc(b.pairs, t.beta));
    }

    function testRecPublicEvaluation() public view {
        A.reservePoly();
        Bound memory b = this.binding(vector(16));
        require(_identity(b, 4));
        Inner memory t = b.inner;
        uint256 changed = _publicRlc(b.pairs, t.beta) ^ 1;
        RecAirEval eval = RecAirEval(recursive.REC());
        require(!eval.evaluate(b.ctx, 4, t.gamma, t.beta, t.alpha, t.derived.z, changed));
    }

    function testRecWrongKey() public view {
        _rec(0, 16);
    }

    function testRecUnsupported() public view {
        _rec(0, 2);
    }

    function testRecOversized() public view {
        _rec(0, 32);
    }

    function binding(bytes calldata p) external view returns (Bound memory b) {
        Bridge.Statement memory st;
        bytes32 program = recursive.PROGRAM_ID();
        require(Bridge.parse(p, program, keccak256(p[:352]), st));
        uint256 outer = st.end + 8504;
        require(_l1Transcript(p[st.end:outer], st, b.inner));
        b.pairs = st.data;
        b.ctx = p[st.end:outer];
        b.ood = p[outer + 96:outer + 2976];
        K384.State memory state = K384.prefix(C.L2_PREFIX);
        K384.absorb(state, abi.encodePacked(keccak256(p[:352])));
        K384.absorbFpSlice(state, K384.stateToFp12(b.inner.state));
        K384.absorb(state, p[outer:outer + 48]);
        b.alpha = K384.squeezeFp3(state);
        K384.absorb(state, p[outer + 48:outer + 96]);
        do {
            b.z = K384.squeezeFp3(state);
        } while ((b.z & MASK) == 0);
    }

    function _wrap(uint256 n, uint256 at, bool opening) private view {
        Bound memory b = this.binding(vector(n));
        uint256 m = n == 5 ? 4 : n / 4;
        WrapBindingAndAir eval = WrapBindingAndAir(recursive.WRAP());
        require(eval.evaluate(b.ctx, m, b.ood, b.z, b.alpha, b.inner.derived));
        if (opening) b.ood[at] ^= 0x01;
        else if (at == 8504) b.alpha ^= 1;
        else if (at == 8505) b.z ^= 1;
        else if (at == 8506) b.inner.derived.draws[0] ^= 1;
        else if (at == 8507) b.inner.derived.rho ^= 1;
        else if (at == 8508) b.inner.derived.beta[3] ^= 1;
        else b.ctx[at] ^= 0x01;
        require(!eval.evaluate(b.ctx, m, b.ood, b.z, b.alpha, b.inner.derived));
    }

    function testL1Main() public view {
        flip(CTX + 0);
    }

    function testL1MainLow() public view {
        flip(CTX + 47);
    }

    function testL1Aux() public view {
        flip(CTX + 48);
    }

    function testL1AuxLow() public view {
        flip(CTX + 95);
    }

    function testL1Quotient() public view {
        flip(CTX + 96);
    }

    function testL1QuotientLow() public view {
        flip(CTX + 143);
    }

    function testL1Fri() public view {
        flip(CTX + 144);
    }

    function testL1FriSecond() public view {
        flip(CTX + 192);
    }

    function testL1FriThird() public view {
        flip(CTX + 240);
    }

    function testL1UnusedRoot() public view {
        flip(CTX + 288);
    }

    function testL1UnusedRootLow() public view {
        flip(CTX + 335);
    }

    function testL1Ood() public view {
        flip(CTX + 336);
    }

    function testL1Prep() public view {
        flip(CTX + 4584);
    }

    function testL1AuxOod() public view {
        flip(CTX + 5904);
    }

    function testL1PublicAccumulator() public view {
        flip(CTX + 6048);
    }

    function testL1QuotientOod() public view {
        flip(CTX + 6072);
    }

    function testL1Shift() public view {
        flip(CTX + 6240);
    }

    function testL1ShiftedAccumulator() public view {
        flip(CTX + 6936);
    }

    function testL1Final() public view {
        flip(CTX + 6960);
    }

    function testL1FinalTail() public view {
        flip(CTX + 8495);
    }

    function testL1Nonce() public view {
        flip(CTX + 8502);
    }

    function testL1NonceMid() public view {
        flip(CTX + 8500);
    }

    function testMain() public view {
        flip(OUTER + 0);
    }

    function testMainLow() public view {
        flip(OUTER + 47);
    }

    function testQuotient() public view {
        flip(OUTER + 48);
    }

    function testQuotientLow() public view {
        flip(OUTER + 95);
    }

    function testOod() public view {
        flip(OUTER + 96);
    }

    function testDeepQuotient() public view {
        flip(OUTER + 1752);
    }

    function testDeepShift() public view {
        flip(OUTER + 1920);
    }

    function testFriFirst() public view {
        flip(OUTER + 2976);
    }

    function testFriSecond() public view {
        flip(OUTER + 3024);
    }

    function testFriThird() public view {
        flip(OUTER + 3072);
    }

    function testFinalFirst() public view {
        flip(OUTER + 3120);
    }

    function testFinalTail() public view {
        flip(OUTER + 4655);
    }

    function testNonce() public view {
        flip(OUTER + 4663);
    }

    function testMainLeaf() public view {
        flip(OUTER + 4664);
    }

    function testLastMainLeaf() public view {
        flip(OUTER + 14047);
    }

    function testMainSibling() public view {
        flip(OUTER + 14048);
    }

    function testOodA() public view {
        replace(OUTER + 96, P);
    }

    function testOodB() public view {
        replace(OUTER + 104, P);
    }

    function testOodC() public view {
        replace(OUTER + 112, P);
    }

    function testDeepNext() public view {
        replace(OUTER + 1920, P);
    }

    function testFinalCoeff() public view {
        replace(OUTER + 3120, P);
    }

    function testFinalLimb() public view {
        replace(OUTER + 4648, P);
    }

    function testMainWord() public view {
        replace(OUTER + 4664, P);
    }

    function testMainLast() public view {
        replace(OUTER + 14040, P);
    }

    function testRecGamma() public view {
        _rec(48, 4);
    }

    function testRecBeta() public view {
        _rec(72, 4);
    }

    function testRecAlpha() public view {
        _rec(96, 4);
    }

    function testRecPoint() public view {
        _rec(120, 4);
    }

    function testRecMain() public view {
        _rec(336, 4);
    }

    function testRecPrep() public view {
        _rec(4584, 4);
    }

    function testRecAux() public view {
        _rec(5904, 4);
    }

    function testRecQuotient() public view {
        _rec(6072, 4);
    }

    function testRecShift() public view {
        _rec(6240, 4);
    }

    function _fourthRound(uint256 n) private view {
        bytes memory p = vector(n);
        uint256 ctx = 352 + n * 66;
        _wrap(n, 8508, false);
        _wrap(n, 288, false);
        _wrap(n, 24 * 59, true);
        p[ctx + 335] ^= 0x01;
        reject(p);
        p[ctx + 335] ^= 0x01;
        p[ctx + 288] ^= 0x01;
        reject(p);
        p[ctx + 288] ^= 0x01;
        p[ctx + 8504 + 96 + 24 * 59] ^= 0x01;
        reject(p);
    }

    function test64FourthRoundArityFour() public view {
        _fourthRound(64);
    }

    function test128FourthRoundArityEight() public view {
        _fourthRound(128);
    }

    function testWrapPaddedCopy() public view {
        A.reservePoly();
        Bound memory b = this.binding(vector(5));
        require(_identity(b, 4));
        b.pairs[15 * 96 + 7] ^= 0x01;
        require(!_identity(b, 4));
    }

    function testWrapTwoKeyDigest() public view {
        A.reservePoly();
        Bound memory b = this.binding(vector(5));
        require(_identity(b, 4));
        b.pairs[4 * 96 + 39] ^= 0x01;
        require(!_identity(b, 4));
    }

    function testWrapDraw() public view {
        _wrap(16, 8506, false);
    }

    function testWrapCommittedRoot() public view {
        _wrap(16, 7, false);
    }

    function testWrapFinalCoefficient() public view {
        _wrap(16, 6967, false);
    }

    function testWrapDeep() public view {
        _wrap(16, 8507, false);
    }

    function testWrapAlpha() public view {
        _wrap(16, 8504, false);
    }

    function testWrapPoint() public view {
        _wrap(16, 8505, false);
    }

    function testWrapCurrent() public view {
        _wrap(16, 0, true);
    }

    function testWrapQuotient() public view {
        _wrap(16, 1656, true);
    }

    function testWrapNext() public view {
        _wrap(16, 1824, true);
    }

    function testWrapLane() public view {
        _wrap(16, 24 * 59, true);
    }

    function testWrapInverse() public view {
        _wrap(16, 24 * 68, true);
    }
}
