// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {GoldilocksExt4 as F, GoldilocksExt4Bench} from "./GoldilocksExt4.sol";

contract Fp4SliceHarness {
    function absorb(uint256[] memory values) external pure returns (bytes32, uint128) {
        F.K384State memory t = F.K384State(0, 0);
        F.k384AbsorbFp4Slice(t, values);
        return (t.hi, t.lo);
    }
}

/// Bit-for-bit parity with the golden vectors in fp4/src/lib.rs, plus isolated gas probes through
/// GoldilocksExt4Bench. Run with -vv to print the gas and runtime-size logs.
contract GoldilocksExt4Test {
    event log_named_uint(string key, uint256 value);

    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MAX64 = 0xffffffffffffffff;

    GoldilocksExt4Bench private bench;
    uint64 private rng;

    function setUp() public {
        bench = new GoldilocksExt4Bench();
    }

    // Deterministic inputs: the xorshift64 generator from the Rust tests, reduced with Fp::new.

    function _word() private returns (uint64 w) {
        w = rng;
        w ^= w << 13;
        w ^= w >> 7;
        w ^= w << 17;
        rng = w;
    }

    function _fp() private returns (uint256) {
        return uint256(_word()) % P;
    }

    function _fp4() private returns (uint256) {
        uint256 a = _fp();
        uint256 b = _fp();
        uint256 c = _fp();
        return (a << 192) | (b << 128) | (c << 64) | _fp();
    }

    function _splat(uint256 limb) private pure returns (uint256) {
        return (limb << 192) | (limb << 128) | (limb << 64) | limb;
    }

    function _digest(bytes memory digest) private pure returns (bytes32 hi, uint128 lo) {
        require(digest.length == 48, "digest length");
        bytes32 tail;
        assembly ("memory-safe") {
            hi := mload(add(digest, 32))
            tail := mload(add(digest, 64))
        }
        lo = uint128(bytes16(tail));
    }

    function _state(bytes memory digest) private pure returns (F.K384State memory s) {
        (s.hi, s.lo) = _digest(digest);
    }

    function _expectState(F.K384State memory s, bytes memory digest, string memory what) private pure {
        (bytes32 hi, uint128 lo) = _digest(digest);
        require(s.hi == hi && s.lo == lo, what);
    }

    function _expectHash(uint8 tag, bytes memory message, bytes memory digest) private pure {
        (bytes32 hi, uint128 lo) = F.k384Hash(tag, message);
        (bytes32 expectedHi, uint128 expectedLo) = _digest(digest);
        require(hi == expectedHi && lo == expectedLo, "k384 hash vector");
    }

    function _prefix(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }

    function _expectRevert(bytes memory callData, bytes4 selector) private view {
        _expectRevert(address(bench), callData, selector);
    }

    function _expectRevert(address target, bytes memory callData, bytes4 selector) private view {
        (bool ok, bytes memory ret) = target.staticcall(callData);
        require(!ok, "call should revert");
        require(keccak256(ret) == keccak256(abi.encodePacked(selector)), "revert selector");
    }

    function _naiveCanonical(uint256 x) private pure returns (bool) {
        return (x >> 192) < P && uint64(x >> 128) < P && uint64(x >> 64) < P && uint64(x) < P;
    }

    function _evaluate(uint256[] memory coeffs, uint256 z) private pure returns (uint256 acc) {
        for (uint256 i = coeffs.length; i != 0; --i) {
            acc = F.add(F.mul(acc, z), coeffs[i - 1]);
        }
    }

    // Field

    function testConstantsAndEulerCriterion() public pure {
        require(F.P == 0xffffffff00000001 && P % 4 == 1, "p");
        uint256 i = F.fpPow(7, (P - 1) / 4);
        require(i == 1 << 48 && i == F.FROBENIUS_FACTOR, "7^((p - 1) / 4) = 2^48");
        require(mulmod(i, i, P) == P - 1, "i^2 = -1");
        require(F.fpPow(7, (P - 1) / 2) == P - 1, "7 is a nonsquare");
        require(F.fpPow(P - 7, (P - 1) / 2) == P - 1, "-7 is a nonsquare");
        require(F.pow(F.W, 4) == F.fromBase(F.NONRESIDUE), "w^4 = 7");
        require(F.fpPow(0, 0) == 1 && F.pow(0, 0) == F.ONE, "x^0 = 1");
    }

    function testBasisProductsAndSquareGolden() public pure {
        uint256[4] memory basis = [F.ONE, F.W, F.pow(F.W, 2), F.pow(F.W, 3)];
        for (uint256 i; i < 4; ++i) {
            for (uint256 j; j < 4; ++j) {
                uint256 coefficient = i + j < 4 ? 1 : 7;
                uint256 expected = coefficient << (192 - 64 * ((i + j) % 4));
                require(F.mul(basis[i], basis[j]) == expected, "basis product");
            }
        }
        uint256 last = _splat(P - 1);
        require(F.square(last) == F.pack(22, 16, 10, 4), "Fp4([p - 1; 4]).square()");
        require(F.mul(last, last) == F.pack(22, 16, 10, 4), "Fp4([p - 1; 4]) squared by mul");
    }

    function testBaseFieldEdgesAndInverses() public {
        require(F.fromBase(P) == 0 && F.fromBase(MAX64) == F.pack((1 << 32) - 2, 0, 0, 0), "Fp::new");
        uint256 last = F.fromBase(P - 1);
        require(F.add(last, last) == F.fromBase(P - 2) && F.mul(last, last) == F.ONE, "p - 1");
        require(F.neg(F.ONE) == F.fromBase(P - 1) && F.neg(0) == 0, "negation");
        (bool ok, uint256 r) = F.fpInv(0);
        require(!ok && r == 0, "Fp::inv(0)");
        (ok, r) = F.fpInv(P);
        require(!ok && r == 0, "Fp::inv(p)");
        rng = 0x4a2d6c79ac03b7f1;
        for (uint256 k; k < 130; ++k) {
            uint256 value = k == 0 ? uint256(1) : k == 1 ? P - 1 : _fp();
            (ok, r) = F.fpInv(value);
            require(ok && mulmod(value, r, P) == 1, "Fp inverse");
            require(F.fpPow(value, P) == value, "Fermat");
        }
    }

    function testFrobeniusNormInverseGolden() public pure {
        require(F.frobenius(F.W) == F.pack(0, 1 << 48, 0, 0), "W.frobenius()");
        require(F.norm(F.W) == P - 7, "W.norm() = -7");
        require(F.norm(0) == 0 && F.norm(F.ONE) == 1, "norm(0), norm(1)");
        (bool ok, uint256 r) = F.inv(0);
        require(!ok && r == 0, "ZERO.inv() is None");
        (ok, r) = F.inv(F.ONE);
        require(ok && r == F.ONE, "ONE.inv() = ONE");
        (ok, r) = F.inv(F.W);
        require(ok && F.mul(F.W, r) == F.ONE, "W.inv()");
    }

    function testQuarticFieldAxiomsFrobeniusNormAndInverses() public {
        rng = 0xbb67ae8584caa73b;
        for (uint256 k; k < 32; ++k) {
            uint256 x = _fp4();
            uint256 y = _fp4();
            uint256 z = _fp4();
            require(F.add(x, 0) == x && F.mul(x, F.ONE) == x && F.mul(x, 0) == 0, "identities");
            require(F.add(x, F.neg(x)) == 0 && F.add(F.sub(x, y), y) == x, "additive inverse");
            require(F.add(x, y) == F.add(y, x) && F.mul(x, y) == F.mul(y, x), "commutativity");
            require(F.add(F.add(x, y), z) == F.add(x, F.add(y, z)), "additive associativity");
            require(F.mul(F.mul(x, y), z) == F.mul(x, F.mul(y, z)), "multiplicative associativity");
            require(F.mul(x, F.add(y, z)) == F.add(F.mul(x, y), F.mul(x, z)), "distributivity");
            require(F.square(x) == F.mul(x, x) && F.pow(x, 0) == F.ONE, "square and pow");
            _checkConjugates(x, y);
        }
    }

    function _checkConjugates(uint256 x, uint256 y) private pure {
        uint256 xp = F.frobenius(x);
        uint256 xp2 = F.frobenius(xp);
        uint256 xp3 = F.frobenius(xp2);
        require(xp == F.pow(x, P) && F.frobenius(xp3) == x, "frobenius cycle");
        require(F.frobenius(F.add(x, y)) == F.add(xp, F.frobenius(y)), "frobenius additive");
        require(F.frobenius(F.mul(x, y)) == F.mul(xp, F.frobenius(y)), "frobenius multiplicative");
        require(F.mul(F.mul(F.mul(x, xp), xp2), xp3) == F.fromBase(F.norm(x)), "norm of conjugates");
        require(F.norm(F.mul(x, y)) == mulmod(F.norm(x), F.norm(y), P), "norm multiplicative");
        (bool ok, uint256 inverse) = F.inv(x);
        require(ok && F.norm(x) != 0 && F.mul(x, inverse) == F.ONE, "inverse");
        require(F.isCanonical(x) && F.isCanonical(inverse), "canonical outputs");
    }

    function testArithmeticReducesNoncanonicalLimbs() public pure {
        uint256[3] memory edges = [P, P + 1, MAX64];
        uint256 y = F.pack(uint64(MAX64), uint64(P), 7, uint64(P + 1));
        uint256 reducedY = F.pack(uint64(MAX64 - P), 0, 7, 1);
        for (uint256 i; i < edges.length; ++i) {
            uint256 x = _splat(edges[i]);
            uint256 reducedX = _splat(edges[i] % P);
            _checkReducedArithmetic(x, reducedX, y, reducedY);
            _checkReducedArithmetic(y, reducedY, x, reducedX);
        }
        (bool ok, uint256 inverse) = F.inv(_splat(P));
        require(!ok && inverse == 0, "inverse of unreduced zero");
    }

    function _checkReducedArithmetic(uint256 x, uint256 rx, uint256 y, uint256 ry) private pure {
        _expectCanonical(F.add(x, y), F.add(rx, ry));
        _expectCanonical(F.sub(x, y), F.sub(rx, ry));
        _expectCanonical(F.neg(x), F.neg(rx));
        _expectCanonical(F.mul(x, y), F.mul(rx, ry));
        _expectCanonical(F.square(x), F.square(rx));
        _expectCanonical(F.scale(x, type(uint256).max), F.scale(rx, type(uint256).max % P));
        _expectCanonical(F.frobenius(x), F.frobenius(rx));
        uint256 n = F.norm(x);
        require(n < P && n == F.norm(rx), "reduced norm");
        (bool ok, uint256 inverse) = F.inv(x);
        (bool expectedOk, uint256 expected) = F.inv(rx);
        require(ok == expectedOk && ok == (rx != 0), "reduced inverse status");
        _expectCanonical(inverse, expected);
        _expectCanonical(F.pow(x, 13), F.pow(rx, 13));
    }

    function _expectCanonical(uint256 actual, uint256 expected) private pure {
        require(_naiveCanonical(actual) && actual == expected, "canonical arithmetic result");
    }

    // Encoding

    function testBigEndianEvmWordGoldenVector() public pure {
        uint256 value = F.pack(0x0102030405060708, 0x1112131415161718, 0x2122232425262728, 0x3132333435363738);
        require(value == 0x0102030405060708111213141516171821222324252627283132333435363738, "packing");
        require(F.isCanonical(value), "golden word is canonical");
        (uint256 a, uint256 b, uint256 c, uint256 d) = F.unpack(value);
        require(a == 0x0102030405060708 && b == 0x1112131415161718, "unpack a, b");
        require(c == 0x2122232425262728 && d == 0x3132333435363738, "unpack c, d");
    }

    function testBigEndianEncodingRejectsEachNoncanonicalLimb() public view {
        uint256 value = _splat(P - 1);
        require(F.isCanonical(value), "[p - 1; 4] is canonical");
        uint256[3] memory noncanonical = [P, P + 1, MAX64];
        for (uint256 offset; offset < 32; offset += 8) {
            uint256 shift = 192 - 8 * offset;
            for (uint256 k; k < 3; ++k) {
                uint256 mutated = (value & ~(MAX64 << shift)) | (noncanonical[k] << shift);
                require(!F.isCanonical(mutated), "noncanonical limb accepted");
                bytes memory data = abi.encodeCall(GoldilocksExt4Bench.absorbFp4, (bytes32(0), 0, mutated));
                _expectRevert(data, F.NoncanonicalFp4.selector);
            }
        }
    }

    function testIsCanonicalMatchesLimbwiseCheck() public {
        uint256[9] memory edges = [uint256(0), 1, 0xffffffff, 1 << 32, 0xffffffff00000000, P - 1, P, P + 1, MAX64];
        rng = 0x3c6ef372fe94f82b;
        for (uint256 shift; shift < 256; shift += 64) {
            for (uint256 k; k < 9; ++k) {
                uint256 word = (_fp4() & ~(MAX64 << shift)) | (edges[k] << shift);
                require(F.isCanonical(word) == _naiveCanonical(word), "edge limb");
            }
        }
        for (uint256 k; k < 64; ++k) {
            uint256 word = (uint256(_word()) << 192) | (uint256(_word()) << 128) | (uint256(_word()) << 64);
            word |= _word();
            require(F.isCanonical(word) == _naiveCanonical(word), "random word");
        }
        require(F.isCanonical(0) && !F.isCanonical(type(uint256).max), "extremes");
    }

    // K384

    function testK384AbsorbFp4SliceRejectsNoncanonicalLimbs() public {
        Fp4SliceHarness harness = new Fp4SliceHarness();
        uint256[] memory values = new uint256[](3);
        for (uint256 i; i < values.length; ++i) {
            values[i] = P << (64 * i);
            bytes memory data = abi.encodeCall(Fp4SliceHarness.absorb, (values));
            _expectRevert(address(harness), data, F.NoncanonicalFp4.selector);
            values[i] = F.ONE;
        }
    }

    function testK384SolidityHashVectorsAndRateBoundaries() public pure {
        bytes memory input = new bytes(192);
        for (uint256 i; i < 192; ++i) {
            input[i] = bytes1(uint8(i));
        }
        bytes memory d;
        d = hex"dbf0c0669c552aae7309f1f8a841fe1bdb94fcaaaeff0db3dd722d38b129662e41e04a0dcba072ec01a24eb76f2d735e";
        _expectHash(F.TAG_LEAF, "", d);
        d = hex"e8fc9e722493d466b573504b11037784461efc2601c8183ac2a3017591877527463c4f9082877d092764093e4a7eb363";
        _expectHash(F.TAG_LEAF, "abc", d);
        d = hex"152305f7891571cc1f13adc2ffb342d4d3b8cfdcb9c2fb78620647810770c549f4bbcd3449273401579164d1daab7067";
        _expectHash(F.TAG_PUBLIC_INPUTS, input, d);
        d = hex"43c1b3766387a422f528e75fc844ecbcdf115522d5d9cd29b0128d0e4ab2255643c5732f3196cab7ba8850001f4fd56b";
        _expectHash(F.TAG_PUBLIC_INPUTS, _prefix(input, 133), d);
        d = hex"d6de7fc027e3950e8a07025d7c103ea02f15069a9249636fdacff59f2720fd245942cfed416277274cddf9fb755db114";
        _expectHash(F.TAG_PUBLIC_INPUTS, _prefix(input, 134), d);
        d = hex"0472f11172ee4cd5797d43f96a4770514ad83bc33ceb5bd8c905864935af613ed59b96854590c9d64c212f6bae6b3ace";
        _expectHash(F.TAG_PUBLIC_INPUTS, _prefix(input, 135), d);

        bytes memory leaf = new bytes(48);
        for (uint256 i = 7; i < 48; i += 8) {
            leaf[i] = bytes1(uint8(i / 8 + 1));
        }
        (bytes32 leafHi, uint128 leafLo) = F.k384Hash(F.TAG_LEAF, leaf);
        (bytes32 abcHi, uint128 abcLo) = F.k384Hash(F.TAG_LEAF, "abc");
        bytes memory children = abi.encodePacked(leafHi, bytes16(leafLo), abcHi, bytes16(abcLo));
        d = hex"78b412385c295170405529d8bc243290d83df8529ad56fe3278e2a94cbfd23452a4a93454a66a77d83f98987674863ca";
        _expectHash(F.TAG_INNER, children, d);
    }

    function testK384TranscriptUsesFourSuccessiveBigEndianSqueezes() public pure {
        bytes memory d;
        F.K384State memory t = F.k384Init("test");
        d = hex"1ca7afb4ef6c37fb84141dadd9f201d3e4b86b71111bf0a8f2f9f96344c1d3c106a271bf0fd44603cbebeca6167169ef";
        _expectState(t, d, "init(test)");
        F.k384AbsorbBytes(t, "abc");
        d = hex"ca81601663c5ff633c900b3379cfd1c2004ed6a0094e9259e91f6d8ee488260b6411486435f56c1fe0304c1662a97e1b";
        _expectState(t, d, "absorb_bytes(abc)");

        d = hex"d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2";
        t = _state(d);
        F.K384State memory ood = _state(d);
        F.K384State memory child = _state(d);
        uint256 expected = F.pack(0x5f157be3b9ba537f, 0x6c4cdc3ad09e2a5d, 0x9c607b20f6432be8, 0x3fdfc33afd4aa2b9);
        require(F.k384SqueezeFp4(t) == expected, "squeeze_fp4");
        require(F.k384SqueezeOod(ood) == expected, "squeeze_ood");
        (bool ok, uint256 value) = F.k384SqueezeOodFirstTry(child);
        require(ok && value == expected, "squeeze_ood_first_try");
        d = hex"3fdfc33afd4aa2b91c3575a68a9f6ffa5fd19de572b40da751d3029a093df4fdbc1a4ce790528a735a0e19f256711848";
        _expectState(t, d, "state after squeeze_fp4");
        _expectState(ood, d, "state after squeeze_ood");
        _expectState(child, d, "state after squeeze_ood_first_try");
    }

    function testK384QuarticTranscriptAndPowVectors() public pure {
        uint256[] memory coefficients = new uint256[](3);
        for (uint256 i; i < 96; ++i) {
            coefficients[i / 32] = (coefficients[i / 32] << 8) | i;
        }
        bytes memory d;
        F.K384State memory t = F.k384Init("quartic");
        F.K384State memory singleton = F.K384State(t.hi, t.lo);
        uint256[] memory first = new uint256[](1);
        first[0] = coefficients[0];
        F.k384AbsorbFp4Slice(singleton, first);
        d = hex"f8585301e023f1b7a297c2b7229c9488ea8af90ba7a7bb5b9f0cb13fa0d227a8838db0958e1e3ce2ecc9246118eec07f";
        _expectState(singleton, d, "absorb_fp4_slice(&coefficients[..1])");
        F.k384AbsorbFp4(t, coefficients[0]);
        d = hex"c7d0d3b332e887c7f9aea4073dbc00f00be6a0c2d9b954533b64d776a7e889f6687e1c4dd1f918b9873c20eabbb08371";
        _expectState(t, d, "absorb_fp4(coefficients[0])");
        F.k384AbsorbFp4Slice(t, coefficients);
        d = hex"bd21540c8ac980ace247049b7ca4cb0d7c781332be4ac60d0f8c0d73d0b2439aed427401d006e932b763d7c83b250f98";
        _expectState(t, d, "absorb_fp4_slice(&coefficients)");

        (bytes32 hi, uint128 lo) = (t.hi, t.lo);
        require(F.k384Grind(t, 0) == 0, "grind(0)");
        uint64 witness = F.k384Grind(t, 8);
        require(witness == 45, "grind(8)");
        require(F.k384ValidNonce(t, witness, 9) && !F.k384ValidNonce(t, witness, 10), "nonce difficulty");
        require(!F.k384AbsorbNonce(t, witness - 1, 8), "absorb_nonce(witness - 1)");
        require(t.hi == hi && t.lo == lo, "rejected nonce leaves the state");
        require(F.k384AbsorbNonce(t, witness, 8), "absorb_nonce(witness)");
        d = hex"a541172a26d53ba187a64638027970dfef7119a55a8187121532efaa0161971ec0d03ee0dc3639669a575f722544cd76";
        _expectState(t, d, "state after absorb_nonce");
        require(F.k384DrawQueryIndex(t, 1 << 24) == 0xe174c4, "draw_query_index(2^24)");
        require(F.k384DrawQueryIndex(t, 1 << 22) == 0x089990, "draw_query_index(2^22)");
        require(F.k384SqueezeBits(t, 32) == 0x334a31e7, "squeeze_bits(32)");
        require(F.k384SqueezeBits(t, 0) == 0, "squeeze_bits(0)");
        d = hex"2ef5c76320eb30a57dc74a4ee76ad09137f583858e1a53bf66c060551268cabcb547122b742242c44b674a37cb742776";
        _expectState(t, d, "final state");
    }

    function testK384DrawQueryIndexBoundaryDomains() public pure {
        F.K384State memory t = F.k384Init("bounds");
        F.K384State memory referenceState = F.K384State(t.hi, t.lo);
        require(F.k384DrawQueryIndex(t, 1) == 0, "singleton domain");
        require(F.k384SqueezeBits(referenceState, 0) == 0, "zero bits");
        require(t.hi == referenceState.hi && t.lo == referenceState.lo, "singleton advances state");
        require(F.k384DrawQueryIndex(t, 1 << 32) == 0x4a6e3491, "largest domain");
        require(F.k384SqueezeBits(referenceState, 32) == 0x4a6e3491, "32 bits");
        require(t.hi == referenceState.hi && t.lo == referenceState.lo, "largest domain state");
    }

    function testK384RejectsBadWidthsAndDomainsWithoutAdvancing() public view {
        F.K384State memory t = F.k384Init("bounds");
        (bytes32 hi, uint128 lo) = (t.hi, t.lo);
        bytes4 width = F.K384WidthTooLarge.selector;
        bytes4 domain = F.K384InvalidDomain.selector;
        _expectRevert(abi.encodeCall(GoldilocksExt4Bench.grind, (hi, lo, 33)), width);
        require(!F.k384ValidNonce(t, 0, 33), "valid_nonce(0, 33)");
        require(!F.k384AbsorbNonce(t, 0, 33), "absorb_nonce(0, 33)");
        _expectRevert(abi.encodeCall(GoldilocksExt4Bench.squeezeBits, (hi, lo, 33)), width);
        _expectRevert(abi.encodeCall(GoldilocksExt4Bench.drawQueryIndex, (hi, lo, 0)), domain);
        _expectRevert(abi.encodeCall(GoldilocksExt4Bench.drawQueryIndex, (hi, lo, 3)), domain);
        _expectRevert(abi.encodeCall(GoldilocksExt4Bench.drawQueryIndex, (hi, lo, 1 << 33)), width);
        require(t.hi == hi && t.lo == lo, "state unchanged");

        F.k384AbsorbFp4Slice(t, new uint256[](0));
        (bytes32 emptyHi, uint128 emptyLo) = F.k384Hash(F.TAG_ABSORB_FP4_SLICE, abi.encodePacked(hi, bytes16(lo)));
        require(t.hi == emptyHi && t.lo == emptyLo, "empty slice still transitions");
    }

    // Polynomials

    function testHorner65MatchesPowerSum() public {
        rng = 0x6a09e667f3bcc908;
        uint256[65] memory coeffs;
        for (uint256 i; i < 65; ++i) {
            coeffs[i] = _fp4();
        }
        uint256 x = _fp4();
        uint256 power = F.ONE;
        uint256 sum;
        uint256 plain;
        for (uint256 i; i < 65; ++i) {
            sum = F.add(sum, F.mul(coeffs[i], power));
            plain = F.add(plain, coeffs[i]);
            power = F.mul(power, x);
        }
        require(F.horner65(coeffs, x) == sum, "horner65(x)");
        require(F.horner65(coeffs, 0) == coeffs[0], "horner65(0)");
        require(F.horner65(coeffs, F.ONE) == plain, "horner65(1)");
    }

    function testFriConstants() public pure {
        require(F.fpPow(F.OMEGA8, 4) == P - 1 && F.fpPow(F.OMEGA8, 8) == 1, "primitive eighth root");
        require(mulmod(F.OMEGA8, F.OMEGA8_INV, P) == 1, "omega8^-1");
        require(F.OMEGA8_INV2 == mulmod(F.OMEGA8_INV, F.OMEGA8_INV, P), "omega8^-2");
        require(F.OMEGA8_INV3 == mulmod(F.OMEGA8_INV2, F.OMEGA8_INV, P), "omega8^-3");
        require(mulmod(F.INV8, 8, P) == 1, "1 / 8");
    }

    /// f(X) = sum_j X^j (a_j + b_j X^8) has f_j(Y) = a_j + b_j Y, so the fold must equal
    /// sum_j beta^j (a_j + b_j x^8).
    function testFriFold8MatchesSplitPolynomial() public {
        rng = 0x510e527fade682d1;
        uint256[] memory f = new uint256[](16);
        for (uint256 i; i < 16; ++i) {
            f[i] = _fp4();
        }
        uint256 x = _fp() | 1;
        uint256 beta = _fp4();
        (bool ok, uint256 xInv) = F.fpInv(x);
        require(ok, "x invertible");
        require(F.friFold8Fp4(_cosetEvals(f, x), xInv, beta) == _foldReference(f, x, beta), "fold");

        uint256[8] memory constant8;
        for (uint256 k; k < 8; ++k) {
            constant8[k] = f[0];
        }
        require(F.friFold8Fp4(constant8, xInv, beta) == f[0], "fold of a constant");
    }

    function _cosetEvals(uint256[] memory f, uint256 x) private pure returns (uint256[8] memory evals) {
        uint256 point = x;
        for (uint256 k; k < 8; ++k) {
            evals[k] = _evaluate(f, F.fromBase(point));
            point = mulmod(point, F.OMEGA8, P);
        }
    }

    function _foldReference(uint256[] memory f, uint256 x, uint256 beta) private pure returns (uint256) {
        uint256 x8 = F.fpPow(x, 8);
        uint256[] memory folded = new uint256[](8);
        for (uint256 j; j < 8; ++j) {
            folded[j] = F.add(f[j], F.scale(f[j + 8], x8));
        }
        return _evaluate(folded, beta);
    }

    // Isolated gas probes. Each logged value is the gas between two GAS opcodes inside GoldilocksExt4Bench.

    function testBenchRuntimeSize() public {
        uint256 size = address(bench).code.length;
        emit log_named_uint("GoldilocksExt4Bench runtime bytes", size);
        require(size <= 24576, "EIP-170");
    }

    function testBenchMul() public {
        rng = 0x9b05688c2b3e6c1f;
        uint256 x = _fp4();
        uint256 y = _fp4();
        (uint256 r, uint256 gasUsed) = bench.mul(x, y);
        require(r == F.mul(x, y), "bench mul");
        emit log_named_uint("GoldilocksExt4.mul gas", gasUsed);
    }

    function testBenchSquare() public {
        rng = 0x1f83d9abfb41bd6b;
        uint256 x = _fp4();
        (uint256 r, uint256 gasUsed) = bench.square(x);
        require(r == F.mul(x, x), "bench square");
        emit log_named_uint("GoldilocksExt4.square gas", gasUsed);
    }

    function testBenchInv() public {
        rng = 0x5be0cd19137e2179;
        uint256 x = _fp4();
        (bool ok, uint256 r, uint256 gasUsed) = bench.inv(x);
        require(ok && F.mul(x, r) == F.ONE, "bench inv");
        emit log_named_uint("GoldilocksExt4.inv gas", gasUsed);
    }

    function testBenchHorner65() public {
        rng = 0xcbbb9d5dc1059ed8;
        uint256[65] memory coeffs;
        for (uint256 i; i < 65; ++i) {
            coeffs[i] = _fp4();
        }
        uint256 x = _fp4();
        (uint256 r, uint256 gasUsed) = bench.horner65(coeffs, x);
        require(r == F.horner65(coeffs, x), "bench horner65");
        emit log_named_uint("GoldilocksExt4.horner65 gas", gasUsed);
    }

    function testBenchK384SqueezeFp4() public {
        bytes memory d;
        d = hex"d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2";
        (bytes32 hi, uint128 lo) = _digest(d);
        (uint256 value, bytes32 nextHi, uint128 nextLo, uint256 gasUsed) = bench.k384SqueezeFp4(hi, lo);
        require(value == F.pack(0x5f157be3b9ba537f, 0x6c4cdc3ad09e2a5d, 0x9c607b20f6432be8, 0x3fdfc33afd4aa2b9));
        d = hex"3fdfc33afd4aa2b91c3575a68a9f6ffa5fd19de572b40da751d3029a093df4fdbc1a4ce790528a735a0e19f256711848";
        _expectState(F.K384State(nextHi, nextLo), d, "bench squeeze_fp4 state");
        emit log_named_uint("GoldilocksExt4.k384SqueezeFp4 gas", gasUsed);
    }

    function testBenchFriFold8() public {
        rng = 0x629a292a367cd507;
        uint256[8] memory evals;
        for (uint256 k; k < 8; ++k) {
            evals[k] = _fp4();
        }
        uint256 x = _fp() | 1;
        uint256 beta = _fp4();
        (bool ok, uint256 xInv) = F.fpInv(x);
        require(ok, "x invertible");
        (uint256 r, uint256 gasUsed) = bench.friFold8(evals, xInv, beta);
        require(r == F.friFold8Fp4(evals, xInv, beta), "bench friFold8");
        emit log_named_uint("GoldilocksExt4.friFold8Fp4 gas", gasUsed);
    }
}
