// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title Quartic Goldilocks extension and K384 challenges for the v0.5.0 bench
/// @notice Fp = Z / pZ with p = 2^64 - 2^32 + 1 and Fp4 = Fp[w] / (w^4 - 7), mirroring fp4/src/lib.rs.
///         One Fp4 word packs a + b w + c w^2 + d w^3 big-endian as (a << 192) | (b << 128) | (c << 64) | d,
///         the same 32 bytes as `Fp4::to_be_bytes`.
/// @dev Arithmetic accepts any word, reads each 64-bit limb as a residue modulo p and always returns canonical
///      limbs. Decode untrusted words with isCanonical, which matches `Fp4::from_be_bytes_checked`.
///      Unaudited research code for benchmarking only.
library GoldilocksExt4 {
    uint256 internal constant P = 0xffffffff00000001;
    uint256 internal constant P2 = 0x1fffffffe00000002;
    uint256 internal constant MASK = 0xffffffffffffffff;
    uint256 internal constant NONRESIDUE = 7;
    /// 7^((p - 1) / 4) = 2^48.
    uint256 internal constant FROBENIUS_FACTOR = 0x1000000000000;

    uint256 internal constant ZERO = 0;
    uint256 internal constant ONE = 1 << 192;
    uint256 internal constant W = 1 << 128;

    /// Primitive eighth root of unity 2^24, the first three powers of its inverse and 1 / 8.
    uint256 internal constant OMEGA8 = 0x1000000;
    uint256 internal constant OMEGA8_INV = 0xfffffeff00000101;
    uint256 internal constant OMEGA8_INV2 = 0xfffeffff00000001;
    uint256 internal constant OMEGA8_INV3 = 0xfffffffeff000001;
    uint256 internal constant INV8 = 0xdfffffff20000001;

    /// K384 domain separators from fp4/src/k384.rs.
    uint8 internal constant TAG_LEAF = 0x01;
    uint8 internal constant TAG_INNER = 0x02;
    uint8 internal constant TAG_INIT = 0x03;
    uint8 internal constant TAG_ABSORB = 0x04;
    uint8 internal constant TAG_SQUEEZE = 0x05;
    uint8 internal constant TAG_QUERY = 0x06;
    uint8 internal constant TAG_POW = 0x07;
    uint8 internal constant TAG_PUBLIC_INPUTS = 0x08;
    uint8 internal constant TAG_ABSORB_FP4 = 0x0d;
    uint8 internal constant TAG_ABSORB_FP4_SLICE = 0x0e;
    // WARNING (v0.5.0 bench only): omits the v0.6.0 `0x0f` (SqueezeFp4) domain-separation transition
    // specified in docs/fp4-profile-spec.md and crates/pq-hash/src/k384.rs. Do not copy squeeze helpers
    // verbatim into a v0.6.0 verifier without prepending the 0x0f transition.

    error NoncanonicalFp4();
    error K384WidthTooLarge();
    error K384InvalidDomain();

    /// 48-byte K384 state: hi holds bytes 0..31 and lo the big-endian bytes 32..47.
    struct K384State {
        bytes32 hi;
        uint128 lo;
    }

    // Encoding

    function pack(uint64 a, uint64 b, uint64 c, uint64 d) internal pure returns (uint256) {
        return (uint256(a) << 192) | (uint256(b) << 128) | (uint256(c) << 64) | uint256(d);
    }

    function unpack(uint256 x) internal pure returns (uint256 a, uint256 b, uint256 c, uint256 d) {
        return (x >> 192, uint64(x >> 128), uint64(x >> 64), uint64(x));
    }

    /// True iff every limb is below p. Adding 2^64 - p = 0xffffffff to a limb carries out of the limb exactly
    /// when the limb is at least p. Limbs d and b, then c and a, are tested in two words with empty lanes in
    /// between, so each carry lands in a cleared lane at bit 64 or bit 192.
    function isCanonical(uint256 x) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let lanes := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
            let bias := 0x000000000000000000000000ffffffff000000000000000000000000ffffffff
            let carries := 0x0000000000000001000000000000000000000000000000010000000000000000
            let even := add(and(x, lanes), bias)
            let odd := add(and(shr(64, x), lanes), bias)
            ok := iszero(and(or(even, odd), carries))
        }
    }

    function fromBase(uint256 a) internal pure returns (uint256) {
        return (a % P) << 192;
    }

    // Quartic arithmetic

    function add(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, addmod(shr(192, x), shr(192, y), P))
            r := or(r, shl(128, addmod(and(shr(128, x), MASK), and(shr(128, y), MASK), P)))
            r := or(r, shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)))
            r := or(r, addmod(and(x, MASK), and(y, MASK), P))
        }
    }

    /// 2p - b is positive and congruent to -b for every 64-bit limb b.
    function sub(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, addmod(shr(192, x), sub(P2, shr(192, y)), P))
            r := or(r, shl(128, addmod(and(shr(128, x), MASK), sub(P2, and(shr(128, y), MASK)), P)))
            r := or(r, shl(64, addmod(and(shr(64, x), MASK), sub(P2, and(shr(64, y), MASK)), P)))
            r := or(r, addmod(and(x, MASK), sub(P2, and(y, MASK)), P))
        }
    }

    function neg(uint256 x) internal pure returns (uint256) {
        return sub(ZERO, x);
    }

    /// Schoolbook product with w^4 = 7. Each limb product is below 2^128 and each unreduced coefficient
    /// below 2^133, so one MOD per coefficient suffices. The largest coefficient has weight 1 + 3 * 7 = 22.
    function mul(uint256 x, uint256 y) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let b0 := shr(192, y)
            let b1 := and(shr(128, y), MASK)
            let b2 := and(shr(64, y), MASK)
            let b3 := and(y, MASK)
            let t := add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1))
            r := shl(192, mod(add(mul(a0, b0), mul(7, t)), P))
            t := add(add(mul(a0, b1), mul(a1, b0)), mul(7, add(mul(a2, b3), mul(a3, b2))))
            r := or(r, shl(128, mod(t, P)))
            t := add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(7, mul(a3, b3)))
            r := or(r, shl(64, mod(t, P)))
            t := add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0)))
            r := or(r, mod(t, P))
        }
    }

    /// Ten limb products instead of sixteen.
    function square(uint256 x) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let t := add(mul(a0, a0), mul(7, add(shl(1, mul(a1, a3)), mul(a2, a2))))
            r := shl(192, mod(t, P))
            t := add(shl(1, mul(a0, a1)), mul(14, mul(a2, a3)))
            r := or(r, shl(128, mod(t, P)))
            t := add(add(shl(1, mul(a0, a2)), mul(a1, a1)), mul(7, mul(a3, a3)))
            r := or(r, shl(64, mod(t, P)))
            r := or(r, mod(shl(1, add(mul(a0, a3), mul(a1, a2))), P))
        }
    }

    /// Multiplies every limb by the base-field scalar s.
    function scale(uint256 x, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, mulmod(shr(192, x), s, P))
            r := or(r, shl(128, mulmod(and(shr(128, x), MASK), s, P)))
            r := or(r, shl(64, mulmod(and(shr(64, x), MASK), s, P)))
            r := or(r, mulmod(and(x, MASK), s, P))
        }
    }

    /// x^p = a + b i w - c w^2 - d i w^3 with i = 2^48, as in `Fp4::frobenius`.
    function frobenius(uint256 x) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := shl(192, mod(shr(192, x), P))
            r := or(r, shl(128, mulmod(and(shr(128, x), MASK), FROBENIUS_FACTOR, P)))
            r := or(r, shl(64, mod(sub(P2, and(shr(64, x), MASK)), P)))
            r := or(r, mod(sub(P2, mulmod(and(x, MASK), FROBENIUS_FACTOR, P)), P))
        }
    }

    /// Norm from Fp4 to Fp2 = Fp[v] / (v^2 - 7) with v = w^2. Writing x = A + w B gives
    /// A^2 - v B^2 = y0 + y1 v.
    function _quadraticNorm(uint256 x) private pure returns (uint256 y0, uint256 y1) {
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let u := mod(add(mul(a0, a0), mul(7, mul(a2, a2))), P)
            y0 := addmod(u, sub(P, mulmod(mul(a1, a3), 14, P)), P)
            u := mod(shl(1, mul(a0, a2)), P)
            y1 := addmod(u, sub(P, mod(add(mul(a1, a1), mul(7, mul(a3, a3))), P)), P)
        }
    }

    /// Product of the four Frobenius conjugates, y0^2 - 7 y1^2. Equal to `Fp4::norm`.
    function norm(uint256 x) internal pure returns (uint256) {
        (uint256 y0, uint256 y1) = _quadraticNorm(x);
        return addmod(mulmod(y0, y0, P), P - mulmod(7, mulmod(y1, y1, P), P), P);
    }

    /// Returns (false, 0) for zero, mirroring `Fp4::inv` returning None. It never reverts.
    /// x^-1 = (A - w B)(y0 - y1 v) / N with N = norm(x).
    function inv(uint256 x) internal pure returns (bool ok, uint256 r) {
        (uint256 y0, uint256 y1) = _quadraticNorm(x);
        uint256 n = addmod(mulmod(y0, y0, P), P - mulmod(7, mulmod(y1, y1, P), P), P);
        if (n == 0) return (false, 0);
        uint256 s = _fpPowPMinus2(n);
        assembly ("memory-safe") {
            let a0 := shr(192, x)
            let a1 := and(shr(128, x), MASK)
            let a2 := and(shr(64, x), MASK)
            let a3 := and(x, MASK)
            let z1 := mod(sub(P, y1), P)
            let t := mod(add(mul(a0, y0), mul(7, mul(a2, z1))), P)
            r := shl(192, mulmod(t, s, P))
            t := mod(add(mul(a1, y0), mul(7, mul(a3, z1))), P)
            r := or(r, shl(128, mulmod(sub(P, t), s, P)))
            t := mod(add(mul(a0, z1), mul(a2, y0)), P)
            r := or(r, shl(64, mulmod(t, s, P)))
            t := mod(add(mul(a1, z1), mul(a3, y0)), P)
            r := or(r, mulmod(sub(P, t), s, P))
        }
        ok = true;
    }

    function pow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        r = ONE;
        while (e != 0) {
            if ((e & 1) != 0) r = mul(r, x);
            x = square(x);
            e >>= 1;
        }
    }

    // Base field

    function fpPow(uint256 x, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        x %= P;
        while (e != 0) {
            if ((e & 1) != 0) r = mulmod(r, x, P);
            x = mulmod(x, x, P);
            e >>= 1;
        }
    }

    /// Returns (false, 0) for zero, mirroring `Fp::inv`.
    function fpInv(uint256 x) internal pure returns (bool ok, uint256 r) {
        x %= P;
        if (x == 0) return (false, 0);
        return (true, _fpPowPMinus2(x));
    }

    function _sqn(uint256 x, uint256 n) private pure returns (uint256) {
        for (uint256 i; i < n; ++i) {
            x = mulmod(x, x, P);
        }
        return x;
    }

    /// p - 2 = (2^31 - 1) 2^33 + (2^32 - 1). Each e_k is x^(2^k - 1): 64 squarings and 9 products,
    /// no MODEXP precompile, so the cost does not depend on the fork's precompile pricing.
    function _fpPowPMinus2(uint256 x) private pure returns (uint256) {
        uint256 e2 = mulmod(_sqn(x, 1), x, P);
        uint256 e3 = mulmod(_sqn(e2, 1), x, P);
        uint256 e6 = mulmod(_sqn(e3, 3), e3, P);
        uint256 e12 = mulmod(_sqn(e6, 6), e6, P);
        uint256 e24 = mulmod(_sqn(e12, 12), e12, P);
        uint256 e30 = mulmod(_sqn(e24, 6), e6, P);
        uint256 e31 = mulmod(_sqn(e30, 1), x, P);
        uint256 e32 = mulmod(_sqn(e31, 1), x, P);
        return mulmod(_sqn(e31, 33), e32, P);
    }

    // Polynomials

    /// Evaluates sum coeffs[i] x^i for i in 0..64, constant term first, by degree-64 Horner.
    function horner65(uint256[65] memory coeffs, uint256 x) internal pure returns (uint256 acc) {
        acc = coeffs[64];
        for (uint256 i = 64; i != 0; --i) {
            acc = add(mul(acc, x), coeffs[i - 1]);
        }
    }

    /// One radix-8 FRI fold. evals[k] = f(x omega8^k) for k in 0..7, xInv = x^-1 in Fp and beta in Fp4.
    /// Writing f(X) = sum_j X^j f_j(X^8), returns sum_j beta^j f_j(x^8). An inverse eight-point DFT gives
    /// Y_j = 8 x^j f_j(x^8), then a degree-7 Horner at beta / x and one scaling by 1 / 8.
    function friFold8Fp4(uint256[8] memory evals, uint256 xInv, uint256 beta) internal pure returns (uint256 acc) {
        uint256[8] memory y;
        {
            uint256 s = add(evals[0], evals[4]);
            uint256 t = add(evals[2], evals[6]);
            y[0] = add(s, t);
            y[2] = sub(s, t);
        }
        {
            uint256 d = sub(evals[0], evals[4]);
            uint256 t = scale(sub(evals[2], evals[6]), OMEGA8_INV2);
            y[1] = add(d, t);
            y[3] = sub(d, t);
        }
        {
            uint256 s = add(evals[1], evals[5]);
            uint256 t = add(evals[3], evals[7]);
            uint256 o0 = add(s, t);
            uint256 o2 = scale(sub(s, t), OMEGA8_INV2);
            y[4] = sub(y[0], o0);
            y[0] = add(y[0], o0);
            y[6] = sub(y[2], o2);
            y[2] = add(y[2], o2);
        }
        {
            uint256 d = sub(evals[1], evals[5]);
            uint256 t = scale(sub(evals[3], evals[7]), OMEGA8_INV2);
            uint256 o1 = scale(add(d, t), OMEGA8_INV);
            uint256 o3 = scale(sub(d, t), OMEGA8_INV3);
            y[5] = sub(y[1], o1);
            y[1] = add(y[1], o1);
            y[7] = sub(y[3], o3);
            y[3] = add(y[3], o3);
        }
        uint256 z = scale(beta, xInv);
        acc = y[7];
        for (uint256 j = 7; j != 0; --j) {
            acc = add(mul(acc, z), y[j - 1]);
        }
        acc = scale(acc, INV8);
    }

    // K384

    /// Keccak(0x80 || tag || data) || first 16 bytes of Keccak(0x81 || tag || data).
    function k384Hash(uint8 tag, bytes memory data) internal pure returns (bytes32 hi, uint128 lo) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let n := add(mload(data), 2)
            mstore(buf, shl(240, or(0x8000, and(tag, 0xff))))
            mcopy(add(buf, 2), add(data, 32), mload(data))
            hi := keccak256(buf, n)
            mstore8(buf, 0x81)
            lo := shr(128, keccak256(buf, n))
        }
    }

    /// Replaces the state with K384(tag, state || the first len bytes of word).
    function _stepWord(K384State memory s, uint256 tag, uint256 word, uint256 len) private pure {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let n := add(50, len)
            mstore(buf, shl(240, or(0x8000, tag)))
            mstore(add(buf, 2), mload(s))
            mstore(add(buf, 34), shl(128, mload(add(s, 32))))
            mstore(add(buf, 50), word)
            let hi := keccak256(buf, n)
            mstore8(buf, 0x81)
            mstore(add(s, 32), shr(128, keccak256(buf, n)))
            mstore(s, hi)
        }
    }

    /// Replaces the state with K384(tag, state || len bytes at src).
    function _stepMemory(K384State memory s, uint256 tag, uint256 src, uint256 len) private pure {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let n := add(50, len)
            mstore(buf, shl(240, or(0x8000, tag)))
            mstore(add(buf, 2), mload(s))
            mstore(add(buf, 34), shl(128, mload(add(s, 32))))
            mcopy(add(buf, 50), src, len)
            let hi := keccak256(buf, n)
            mstore8(buf, 0x81)
            mstore(add(s, 32), shr(128, keccak256(buf, n)))
            mstore(s, hi)
        }
    }

    function k384Init(bytes memory domain) internal pure returns (K384State memory s) {
        (s.hi, s.lo) = k384Hash(TAG_INIT, domain);
    }

    function k384AbsorbBytes(K384State memory s, bytes memory data) internal pure {
        uint256 src;
        assembly ("memory-safe") {
            src := add(data, 32)
        }
        _stepMemory(s, TAG_ABSORB, src, data.length);
    }

    /// Tag 0x0d over the 32-byte wire word. Reverts on a noncanonical limb.
    function k384AbsorbFp4(K384State memory s, uint256 value) internal pure {
        if (!isCanonical(value)) revert NoncanonicalFp4();
        _stepWord(s, TAG_ABSORB_FP4, value, 32);
    }

    /// Tag 0x0e over all concatenated wire words in one transition, also for an empty slice.
    function k384AbsorbFp4Slice(K384State memory s, uint256[] memory values) internal pure {
        for (uint256 i; i < values.length; ++i) {
            if (!isCanonical(values[i])) revert NoncanonicalFp4();
        }
        uint256 src;
        assembly ("memory-safe") {
            src := add(values, 32)
        }
        _stepMemory(s, TAG_ABSORB_FP4_SLICE, src, values.length * 32);
    }

    /// Tag 0x05 on every attempt. Accepts the first big-endian u64 of the new state once it is below p.
    function k384SqueezeFp(K384State memory s) internal pure returns (uint256 x) {
        do {
            _stepWord(s, TAG_SQUEEZE, 0, 0);
            x = uint256(s.hi) >> 192;
        } while (x >= P);
    }

    /// Four successive k384SqueezeFp draws in basis order a, b, c, d.
    /// WARNING (v0.5.0 bench only): omits the v0.6.0 leading `0x0f` domain-separation transition before
    /// the four `0x05` draws (see docs/fp4-profile-spec.md and crates/pq-hash/src/k384.rs). Do not copy
    /// verbatim into a v0.6.0 verifier.
    function k384SqueezeFp4(K384State memory s) internal pure returns (uint256) {
        uint256 a = k384SqueezeFp(s);
        uint256 b = k384SqueezeFp(s);
        uint256 c = k384SqueezeFp(s);
        return (a << 192) | (b << 128) | (c << 64) | k384SqueezeFp(s);
    }

    /// Redraws the whole value while d = 0.
    /// WARNING (v0.5.0 bench only): omits the v0.6.0 leading `0x0f` domain-separation transition on each
    /// draw (v0.6.0 repeats `0x0f` plus four `0x05` draws on every `d = 0` retry).
    function k384SqueezeOod(K384State memory s) internal pure returns (uint256 value) {
        do {
            value = k384SqueezeFp4(s);
        } while (uint64(value) == 0);
    }

    /// Static-circuit variant: any noncanonical word or d = 0 returns (false, 0) and leaves s unchanged.
    /// WARNING (v0.5.0 bench only): omits the v0.6.0 leading `0x0f` domain-separation transition before
    /// the four `0x05` draws. Do not copy verbatim into a v0.6.0 verifier.
    function k384SqueezeOodFirstTry(K384State memory s) internal pure returns (bool ok, uint256 value) {
        K384State memory trial = K384State(s.hi, s.lo);
        for (uint256 i; i < 4; ++i) {
            _stepWord(trial, TAG_SQUEEZE, 0, 0);
            uint256 limb = uint256(trial.hi) >> 192;
            if (limb >= P) return (false, 0);
            value = (value << 64) | limb;
        }
        if (uint64(value) == 0) return (false, 0);
        (s.hi, s.lo) = (trial.hi, trial.lo);
        ok = true;
    }

    /// Leading zero bits of the first branch of tag 0x07 over state || be64(nonce). False above 32 bits.
    function k384ValidNonce(K384State memory s, uint64 nonce, uint8 bits) internal pure returns (bool ok) {
        if (bits > 32) return false;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, shl(240, 0x8007))
            mstore(add(buf, 2), mload(s))
            mstore(add(buf, 34), shl(128, mload(add(s, 32))))
            mstore(add(buf, 50), shl(192, and(nonce, MASK)))
            ok := iszero(shr(sub(256, and(bits, 0xff)), keccak256(buf, 58)))
        }
    }

    /// Least valid nonce. Leaves the state unchanged and reverts above 32 bits.
    function k384Grind(K384State memory s, uint8 bits) internal pure returns (uint64 nonce) {
        if (bits > 32) revert K384WidthTooLarge();
        while (!k384ValidNonce(s, nonce, bits)) {
            ++nonce;
        }
    }

    /// Absorbs be64(nonce) under tag 0x04 if it is valid. Returns false and leaves s unchanged otherwise.
    function k384AbsorbNonce(K384State memory s, uint64 nonce, uint8 bits) internal pure returns (bool) {
        if (!k384ValidNonce(s, nonce, bits)) return false;
        _stepWord(s, TAG_ABSORB, uint256(nonce) << 192, 8);
        return true;
    }

    /// Binds the width under tag 0x06 and returns the low bits of the first big-endian u64.
    function k384SqueezeBits(K384State memory s, uint8 bits) internal pure returns (uint256) {
        if (bits > 32) revert K384WidthTooLarge();
        _stepWord(s, TAG_QUERY, uint256(bits) << 248, 1);
        return (uint256(s.hi) >> 192) & ((uint256(1) << bits) - 1);
    }

    /// One draw with replacement from a power-of-two domain of at most 2^32.
    function k384DrawQueryIndex(K384State memory s, uint256 domainSize) internal pure returns (uint256) {
        if (domainSize == 0 || (domainSize & (domainSize - 1)) != 0) revert K384InvalidDomain();
        uint256 bits;
        while ((domainSize >> bits) != 1) {
            ++bits;
        }
        if (bits > 32) revert K384WidthTooLarge();
        return k384SqueezeBits(s, uint8(bits));
    }
}

/// @notice Standalone deployable harness. Each probe returns its result and the gas spent inside the library
///         call, read with two GAS opcodes around it, so Prague and Osaka runs can be compared line by line.
contract GoldilocksExt4Bench {
    function mul(uint256 x, uint256 y) external view returns (uint256 r, uint256 gasUsed) {
        gasUsed = gasleft();
        r = GoldilocksExt4.mul(x, y);
        gasUsed -= gasleft();
    }

    function square(uint256 x) external view returns (uint256 r, uint256 gasUsed) {
        gasUsed = gasleft();
        r = GoldilocksExt4.square(x);
        gasUsed -= gasleft();
    }

    function inv(uint256 x) external view returns (bool ok, uint256 r, uint256 gasUsed) {
        gasUsed = gasleft();
        (ok, r) = GoldilocksExt4.inv(x);
        gasUsed -= gasleft();
    }

    function horner65(uint256[65] calldata coeffs, uint256 x) external view returns (uint256 r, uint256 gasUsed) {
        uint256[65] memory c = coeffs;
        gasUsed = gasleft();
        r = GoldilocksExt4.horner65(c, x);
        gasUsed -= gasleft();
    }

    function k384SqueezeFp4(bytes32 hi, uint128 lo)
        external
        view
        returns (uint256 value, bytes32 nextHi, uint128 nextLo, uint256 gasUsed)
    {
        GoldilocksExt4.K384State memory s = GoldilocksExt4.K384State(hi, lo);
        gasUsed = gasleft();
        value = GoldilocksExt4.k384SqueezeFp4(s);
        gasUsed -= gasleft();
        (nextHi, nextLo) = (s.hi, s.lo);
    }

    function friFold8(uint256[8] calldata evals, uint256 xInv, uint256 beta)
        external
        view
        returns (uint256 r, uint256 gasUsed)
    {
        uint256[8] memory e = evals;
        gasUsed = gasleft();
        r = GoldilocksExt4.friFold8Fp4(e, xInv, beta);
        gasUsed -= gasleft();
    }

    function absorbFp4(bytes32 hi, uint128 lo, uint256 value) external pure returns (bytes32, uint128) {
        GoldilocksExt4.K384State memory s = GoldilocksExt4.K384State(hi, lo);
        GoldilocksExt4.k384AbsorbFp4(s, value);
        return (s.hi, s.lo);
    }

    function grind(bytes32 hi, uint128 lo, uint8 bits) external pure returns (uint64) {
        return GoldilocksExt4.k384Grind(GoldilocksExt4.K384State(hi, lo), bits);
    }

    function squeezeBits(bytes32 hi, uint128 lo, uint8 bits) external pure returns (uint256) {
        return GoldilocksExt4.k384SqueezeBits(GoldilocksExt4.K384State(hi, lo), bits);
    }

    function drawQueryIndex(bytes32 hi, uint128 lo, uint256 domainSize) external pure returns (uint256) {
        return GoldilocksExt4.k384DrawQueryIndex(GoldilocksExt4.K384State(hi, lo), domainSize);
    }
}
