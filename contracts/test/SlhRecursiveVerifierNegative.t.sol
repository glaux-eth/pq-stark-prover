// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {SlhRecursiveBase} from "./SlhRecursiveVerifierVectors.t.sol";
import {P2SpxBatchVerifier} from "../src/P2SpxBatchVerifier.sol";
import {P2SpxPrecomputed as V1} from "../src/generated/P2SpxPrecomputed.sol";
import {V1VectorMeta as Meta} from "./generated/V1VectorMeta.sol";
import {BatchBridgeSlh as Bridge} from "../src/lib/BatchBridgeSlh.sol";
import {SlhRecAirEval} from "../src/SlhRecAirEval.sol";
import {SlhWrapBindingAndAir} from "../src/SlhWrapBindingAndAir.sol";
import {P2SpxRecursiveBatchVerifier as V2} from "../src/P2SpxRecursiveBatchVerifier.sol";
import {RecursiveAir as A} from "../src/lib/RecursiveAir.sol";
import {SlhRecursiveTranscript} from "../src/SlhRecursiveBatchVerifier.sol";
import {K384} from "../src/lib/K384.sol";
import {SlhRecursivePrecomputed as C} from "../src/generated/SlhRecursivePrecomputed.sol";
import {StarkBatchAggregatorSlh as Aggregator} from "./StarkBatchAggregatorSlh.sol";

abstract contract SlhNegativeBase is SlhRecursiveBase, SlhRecursiveTranscript {
    uint256 constant CTX = 352 + 65;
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

contract SlhRecursiveVerifierNegative is SlhNegativeBase {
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

    function testV1InSlh() public view {
        Meta.Vector memory v = Meta.get(1);
        bytes memory p = vm.readFileBinary(string.concat("../vectors/v1/", v.name, ".bin"));
        require(!recursive.verifyProof(v.publicInputsHash, p));
        reject(p);
        patch(p, recursive.PROGRAM_ID());
        reject(p);
    }

    function testSlhInV1() public {
        address evaluator = deploy("P2SpxAirEval.sol:P2SpxAirEval", "");
        bytes32[3] memory roots = [V1.PREPROCESSED_ROOT_V1_N1, V1.PREPROCESSED_ROOT_V1_N2, V1.PREPROCESSED_ROOT_V1_N4];
        address v1 = deploy(
            "P2SpxBatchVerifier.sol:P2SpxBatchVerifier", abi.encode(Meta.PROGRAM_ID, 3, 16, 19, 24, roots, evaluator)
        );
        bytes memory p = vector(16);
        require(!P2SpxBatchVerifier(v1).verifyProof(publicHash(p), p));
        p[31] = 0x01;
        patch(p, Meta.PROGRAM_ID);
        require(!P2SpxBatchVerifier(v1).verifyProof(publicHash(p), p));
    }

    function patch(bytes memory p, bytes32 program) private pure {
        assembly ("memory-safe") { mstore(add(p, 320), program) }
    }

    function testBidirectionalV2Replay() public {
        address wrap = deploy("WrapBindingAndAir.sol:WrapBindingAndAir", "");
        address rec = deploy("RecAirEval.sol:RecAirEval", "");
        V2 verifier = V2(deploy("P2SpxRecursiveBatchVerifier.sol:P2SpxRecursiveBatchVerifier", abi.encode(wrap, rec)));
        bytes memory spx = vm.readFileBinary("../vectors/v2/n16.bin");
        bytes memory slh = vector(16);
        require(verifier.verifyProof(publicHash(spx), spx));
        require(!verifier.verifyProof(publicHash(slh), slh));
        reject(spx);
        // Keep a fully valid target bridge and swap only the proof suffix.
        uint256 v2End = 352 + 16 * 66;
        bytes memory a = new bytes(CTX + spx.length - v2End);
        bytes memory b = new bytes(v2End + slh.length - CTX);
        assembly ("memory-safe") {
            mcopy(add(a, 32), add(slh, 32), CTX)
            mcopy(add(a, add(32, CTX)), add(spx, add(32, v2End)), sub(mload(spx), v2End))
            mcopy(add(b, 32), add(spx, 32), v2End)
            mcopy(add(b, add(32, v2End)), add(slh, add(32, CTX)), sub(mload(slh), CTX))
        }
        reject(a);
        require(!verifier.verifyProof(publicHash(b), b));
        patch(spx, recursive.PROGRAM_ID());
        reject(spx);
        patch(slh, keccak256("glaux.p2spx.stark.v2.scheme3"));
        require(!verifier.verifyProof(publicHash(slh), slh));
    }

    function testDuplicateUserOpHash() public view {
        for (uint256 i; i < 2; ++i) {
            (bool ok,) = this.parse(twoOps(i == 0, false));
            require(ok);
            bytes memory bad = twoOps(i == 0, true);
            (ok,) = this.parse(bad);
            require(!ok);
            reject(bad);
        }
    }

    function testDirtyHeaderPadding() public view {
        uint256[7] memory offsets = [uint256(0), 32, 64, 96, 128, 192, 256];
        for (uint256 i; i < offsets.length; ++i) {
            bytes memory p = vector(16);
            p[offsets[i]] = 0x01;
            (bool ok,) = this.parse(p);
            require(!ok);
            reject(p);
        }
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
            vm.getCode("SlhRecursiveBatchVerifier.sol:SlhRecursiveBatchVerifier"),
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

    function testDuplicateKeysInProof() public view {
        bytes memory p = vector(5);
        assembly ("memory-safe") { mcopy(add(p, 449), add(p, 417), 32) }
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

    function testChangedBridge() public view {
        flip(224);
        flip(288);
        flip(352);
        flip(385);
        flip(416);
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
        cut(CTX - 1);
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
        // Last real slot follows a two-key record and three single-key records.
        p[352 + 97 + 3 * 65 - 1] ^= 0x01;
        reject(p);
    }
}

contract SlhBridgeNegative is SlhRecursiveBase {
    function _orderedKeys() private pure returns (bytes32 first, bytes32 second) {
        first = keccak256("first");
        second = keccak256("second");
        if (keccak256(abi.encode(first)) > keccak256(abi.encode(second))) (first, second) = (second, first);
    }

    // Hash the supplied key IDs in wire order, even when that order is invalid.
    // The operation hashes remain distinct when the single-key records repeat.
    function _bridge(uint32 count, bytes32 first, bytes32 second) private pure returns (bytes memory) {
        bytes32[] memory ids = new bytes32[](second == 0 ? 1 : 2);
        ids[0] = keccak256(abi.encode(first));
        bytes memory records = abi.encodePacked(bytes32(0), uint8(ids.length), first);
        if (second != 0) {
            ids[1] = keccak256(abi.encode(second));
            records = bytes.concat(records, second);
        }
        bytes32[] memory nodes = new bytes32[](count);
        nodes[0] = node(0, ids);
        for (uint256 i = 1; i < count; ++i) {
            records = bytes.concat(records, abi.encodePacked(bytes32(i), uint8(1), first));
            nodes[i] = node(bytes32(i), first);
        }
        for (uint256 width = count; width > 1; width >>= 1) {
            for (uint256 i; i < width; i += 2) {
                nodes[i / 2] = keccak256(abi.encodePacked(hex"01", nodes[i], nodes[i + 1]));
            }
        }
        Aggregator.BatchHeader memory h;
        h.version = 2;
        h.programId = Bridge.SLH_PROGRAM_ID;
        h.batchSeq = 1;
        h.opCount = count;
        h.validUntil = 1;
        h.merkleBatchRoot = nodes[0];
        return bytes.concat(abi.encode(h), records);
    }

    function testDuplicateKeys() public view {
        (bytes32 first, bytes32 second) = _orderedKeys();
        (bool ok,) = this.parse(_bridge(1, first, second));
        require(ok);
        (ok,) = this.parse(_bridge(1, first, first));
        require(!ok);
    }

    function testDescendingKeyIds() public view {
        (bytes32 first, bytes32 second) = _orderedKeys();
        (bool ok,) = this.parse(_bridge(1, first, second));
        require(ok);
        (ok,) = this.parse(_bridge(1, second, first));
        require(!ok);
    }

    function testTooManySignatureSlots() public view {
        (bytes32 first, bytes32 second) = _orderedKeys();
        (bool ok,) = this.parse(_bridge(128, first, 0));
        require(ok);
        (ok,) = this.parse(_bridge(128, first, second));
        require(!ok);
    }
}

contract SlhRecursiveAirNegative is SlhNegativeBase {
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
        SlhRecAirEval eval = SlhRecAirEval(recursive.REC());
        Inner memory t = b.inner;
        return eval.evaluate(b.ctx, m, t.gamma, t.beta, t.alpha, t.derived.z, _publicRlc(b.pairs, t.beta));
    }

    function testRecPublicEvaluation() public view {
        A.reservePoly();
        Bound memory b = this.binding(vector(16));
        require(_identity(b, 4));
        Inner memory t = b.inner;
        uint256 changed = _publicRlc(b.pairs, t.beta) ^ 1;
        SlhRecAirEval eval = SlhRecAirEval(recursive.REC());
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
        K384.State memory state = K384.prefix(C.SLH_L2_PREFIX);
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
        SlhWrapBindingAndAir eval = SlhWrapBindingAndAir(recursive.WRAP());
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
        uint256 ctx = 352 + n * 65;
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
        // Replace the final padded pair with a different real pair.
        bytes memory data = b.pairs;
        assembly ("memory-safe") { mcopy(add(data, 1472), add(data, 32), 96) }
        require(!_identity(b, 4));
    }

    function testWrapTwoKeyDigest() public view {
        A.reservePoly();
        Bound memory b = this.binding(vector(5));
        require(_identity(b, 4));
        b.pairs[96 + 55] ^= 0x01;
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
