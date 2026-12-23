// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Research verifier for the 15-variable MLE opening and two moments.
/// The caller pins the whole public input, including profile and commitment.
/// Invalid encodings and failed equations revert.
contract WhirSumcheckVerifier {
    uint256 constant P = 0xffffffff00000001;
    uint256 constant MASK = 0xffffffffffffffff;
    uint256 constant ONE = 1 << 192;

    // Fixed workspace for one call. All offsets are byte offsets.
    uint256 constant CUR = 0x80;
    uint256 constant H = 0xa0;
    uint256 constant STATE = 0xc0;
    uint256 constant ROOT = 0x100;
    uint256 constant BETA = 0x140;
    uint256 constant CLAIM = 0x160;
    uint256 constant R = 0x180; // 14 challenges
    uint256 constant END_R = 0x340;
    uint256 constant LAST0 = 0x360;
    uint256 constant LAST1 = 0x380;
    uint256 constant LIMIT = 0x3a0;
    uint256 constant NEXT = 0x3c0;
    uint256 constant Z = 0x420;
    uint256 constant Y = 0x440;
    uint256 constant WIDTH = 0x460;
    uint256 constant ROWS = 0x480;
    uint256 constant POINT = 0x4a0; // calldata offset of the opening point
    uint256 constant GAMMA = 0x4c0;
    uint256 constant TERMS_END = 0x4e0;
    uint256 constant BUF = 0x520; // space for hash prefix immediately before BUF
    uint256 constant BASIS = 0x800; // 16 field words
    uint256 constant IDS = 0xa00; // <= 163 sorted indices
    uint256 constant FRONTIER = 0x2000; // <= 163 triples (index, digest high, digest low)
    uint256 constant TERMS = 0x6000; // triples (suffix pointer, point, coefficient)

    function verify(bytes calldata statement, bytes calldata proof) external pure returns (bool) {
        assembly {
            function check(ok) { if iszero(ok) { revert(0, 0) } }
            function take(n) -> ptr {
                ptr := mload(CUR)
                let end := add(ptr, n)
                check(iszero(gt(end, mload(LIMIT))))
                mstore(CUR, end)
            }
            function canonical(x) -> ok {
                ok := and(
                    and(lt(shr(192, x), P), lt(and(shr(128, x), MASK), P)),
                    and(lt(and(shr(64, x), MASK), P), lt(and(x, MASK), P))
                )
            }
            function read(ptr) -> x {
                x := calldataload(ptr)
                check(canonical(x))
            }
            function pack(a, b, c, d) -> x {
                x := or(or(shl(192, mod(a, P)), shl(128, mod(b, P))), or(shl(64, mod(c, P)), mod(d, P)))
            }
            function plus(x, y) -> z {
                z := pack(
                    add(shr(192, x), shr(192, y)),
                    add(and(shr(128, x), MASK), and(shr(128, y), MASK)),
                    add(and(shr(64, x), MASK), and(shr(64, y), MASK)),
                    add(and(x, MASK), and(y, MASK))
                )
            }
            function neg(x) -> z {
                z := pack(
                    sub(P, shr(192, x)),
                    sub(P, and(shr(128, x), MASK)),
                    sub(P, and(shr(64, x), MASK)),
                    sub(P, and(x, MASK))
                )
            }
            function scale(x, s) -> z {
                z := pack(
                    mul(shr(192, x), s),
                    mul(and(shr(128, x), MASK), s),
                    mul(and(shr(64, x), MASK), s),
                    mul(and(x, MASK), s)
                )
            }
            // Schoolbook product reduced by u^4 - 7. All accumulators fit in 133 bits.
            function times(x, y) -> z {
                let a := shr(192, x)
                let b := and(shr(128, x), MASK)
                let c := and(shr(64, x), MASK)
                let d := and(x, MASK)
                let e := shr(192, y)
                let f := and(shr(128, y), MASK)
                let g := and(shr(64, y), MASK)
                let h := and(y, MASK)
                z := shl(192, mod(add(mul(a, e), mul(7, add(mul(b, h), add(mul(c, g), mul(d, f))))), P))
                z := or(z, shl(128, mod(add(add(mul(a, f), mul(b, e)), mul(7, add(mul(c, h), mul(d, g)))), P)))
                z := or(z, shl(64, mod(add(add(mul(a, g), mul(b, f)), add(mul(c, e), mul(7, mul(d, h)))), P)))
                z := or(z, mod(add(add(mul(a, h), mul(b, g)), add(mul(c, f), mul(d, e))), P))
            }

            // All hashes use the exact leading bytes of the twin Keccak construction.
            function digest(tag, n, dst) {
                let p := sub(BUF, 2)
                mstore8(p, 0x80)
                mstore8(add(p, 1), tag)
                mstore(dst, keccak256(p, add(n, 2)))
                if gt(mload(H), 32) {
                    mstore8(p, 0x81)
                    mstore(add(dst, 32), keccak256(p, add(n, 2)))
                }
            }
            function step(tag, ptr, n) {
                let h := mload(H)
                mcopy(BUF, STATE, h)
                calldatacopy(add(BUF, h), ptr, n)
                digest(tag, add(h, n), STATE)
            }
            function draw(ood) -> x {
                for {} 1 {} {
                    step(5, 0, 0)
                    x := mload(STATE)
                    if and(canonical(x), or(iszero(ood), iszero(iszero(and(x, MASK))))) { break }
                }
            }
            function oodAnswer() {
                mstore(Z, draw(1))
                let ptr := take(32)
                mstore(Y, read(ptr))
                step(4, ptr, 32)
            }
            function term(x, c) {
                let p := mload(TERMS_END)
                mstore(p, mload(END_R))
                mstore(add(p, 32), x)
                mstore(add(p, 64), c)
                mstore(TERMS_END, add(p, 96))
            }
            function init(ptr) {
                let h := mload(H)
                calldatacopy(ROOT, add(ptr, 4), h)
                calldatacopy(BUF, ptr, add(4, h))
                digest(3, add(4, h), STATE)
                let z := draw(1)
                let tail := add(ptr, add(4, h))
                step(4, tail, 608)
                let beta := draw(0)
                mstore(BETA, beta)
                let c := times(beta, beta)
                term(z, c)
                let moments := plus(read(add(tail, 32)), times(beta, read(add(tail, 64))))
                let evals := plus(read(tail), times(beta, read(add(tail, 96))))
                mstore(CLAIM, plus(moments, times(c, evals)))
                mstore(POINT, add(tail, 128))
            }
            // beta^3 times the equality weight for each bound coordinate,
            // followed by interpolation of the terminal pair at coordinate 15.
            function opening(a, b) -> value {
                let t := mload(POINT)
                let beta := mload(BETA)
                let c := times(times(beta, beta), beta)
                for { let j := R } lt(j, END_R) { j := add(j, 32) } {
                    let x := read(t)
                    let r := mload(j)
                    let eq0 := times(plus(ONE, neg(x)), plus(ONE, neg(r)))
                    c := times(c, plus(eq0, times(x, r)))
                    t := add(t, 32)
                }
                value := times(c, plus(a, times(read(t), plus(b, neg(a)))))
            }
            function sumcheck() -> r {
                let ptr := take(128)
                let a := read(ptr)
                let b := read(add(ptr, 32))
                let c := read(add(ptr, 64))
                let d := read(add(ptr, 96))
                check(eq(plus(plus(a, a), plus(b, plus(c, d))), mload(CLAIM)))
                step(4, ptr, 128)
                r := draw(0)
                mstore(CLAIM, plus(a, times(r, plus(b, times(r, plus(c, times(r, d)))))))
                let end := mload(END_R)
                mstore(end, r)
                mstore(END_R, add(end, 32))
            }
            // Precompute the tensor product of (1-r,r) once per layer.
            function foldBasis(width) {
                mstore(BASIS, ONE)
                for { let n := 32 } lt(n, mul(width, 32)) { n := mul(n, 2) } {
                    let r := sumcheck()
                    for { let p := BASIS } lt(p, add(BASIS, n)) { p := add(p, 32) } {
                        let b := times(mload(p), r)
                        mstore(add(p, n), b)
                        mstore(p, plus(mload(p), neg(b)))
                    }
                }
            }
            function insert(end, x) -> next {
                next := end
                let low := IDS
                let high := end
                for {} lt(low, high) {} {
                    let mid := shl(5, shr(6, add(low, high)))
                    let y := mload(mid)
                    if eq(x, y) { leave }
                    switch lt(x, y)
                    case 1 { high := mid }
                    default { low := add(mid, 32) }
                }
                mcopy(add(low, 32), low, sub(end, low))
                mstore(low, x)
                next := add(end, 32)
            }
            function queries(q) -> end {
                step(7, take(8), 8)
                check(iszero(byte(0, mload(STATE))))
                end := IDS
                let h := mload(H)
                mcopy(BUF, STATE, h)
                mstore8(sub(BUF, 2), 0x80)
                mstore8(sub(BUF, 1), 6)
                for { let i := 0 } lt(i, q) {} {
                    mstore(add(BUF, h), shl(224, shr(3, i)))
                    let blockHash := keccak256(sub(BUF, 2), add(h, 6))
                    for { let j := 0 } and(lt(j, 8), lt(i, q)) { j := add(j, 1) } {
                        end := insert(end, and(shr(224, blockHash), sub(mload(ROWS), 1)))
                        blockHash := shl(32, blockHash)
                        i := add(i, 1)
                    }
                }
            }
            function power(w, i) -> x {
                x := 1
                for {} i { i := shr(1, i) } {
                    if and(i, 1) { x := mulmod(x, w, P) }
                    w := mulmod(w, w, P)
                }
            }
            function leaf(dst, id, limb) -> v {
                let n := mul(mload(WIDTH), limb)
                let ptr := take(n)
                calldatacopy(BUF, ptr, n)
                mstore(dst, id)
                digest(1, n, add(dst, 32))
                for { let j := 0 } lt(j, mload(WIDTH)) { j := add(j, 1) } {
                    let c := mload(add(BASIS, mul(j, 32)))
                    let at := add(ptr, mul(j, limb))
                    switch limb
                    case 8 {
                        let x := shr(192, calldataload(at))
                        check(lt(x, P))
                        v := plus(v, scale(c, x))
                    }
                    default { v := plus(v, times(c, read(at))) }
                }
            }
            function merkle(end) {
                let h := mload(H)
                for { let n := mload(ROWS) } gt(n, 1) { n := shr(1, n) } {
                    let dst := FRONTIER
                    for { let p := FRONTIER } lt(p, end) {} {
                        let id := mload(p)
                        let other := add(BUF, h)
                        switch and(id, 1)
                        case 1 {
                            calldatacopy(BUF, take(h), h)
                            mcopy(other, add(p, 32), h)
                            p := add(p, 96)
                        }
                        default {
                            mcopy(BUF, add(p, 32), h)
                            p := add(p, 96)
                            switch and(lt(p, end), eq(mload(p), add(id, 1)))
                            case 1 {
                                mcopy(other, add(p, 32), h)
                                p := add(p, 96)
                            }
                            default { calldatacopy(other, take(h), h) }
                        }
                        mstore(dst, shr(1, id))
                        digest(2, mul(2, h), add(dst, 32))
                        dst := add(dst, 96)
                    }
                    end := dst
                }
                check(eq(end, add(FRONTIER, 96)))
                check(eq(mload(ROOT), mload(add(FRONTIER, 32))))
                let shift := mul(8, sub(64, h))
                check(eq(shr(shift, mload(add(ROOT, 32))), shr(shift, mload(add(FRONTIER, 64)))))
            }
            function transition(last) {
                switch last
                case 1 {
                    let ptr := take(64)
                    mstore(LAST0, read(ptr))
                    mstore(LAST1, read(add(ptr, 32)))
                    step(4, ptr, 64)
                }
                default {
                    let h := mload(H)
                    let ptr := take(h)
                    calldatacopy(NEXT, ptr, h)
                    step(4, ptr, h)
                    oodAnswer()
                }
            }
            function layer(width, rows, q, w, limb, last) {
                mstore(ROWS, rows)
                mstore(WIDTH, width)
                foldBasis(width)
                transition(last)
                let end := queries(q)
                let c := 0
                if iszero(last) {
                    c := draw(0)
                    mstore(GAMMA, c)
                    term(mload(Z), c)
                    mstore(CLAIM, plus(mload(CLAIM), times(c, mload(Y))))
                }
                let dst := FRONTIER
                for { let p := IDS } lt(p, end) { p := add(p, 32) } {
                    let id := mload(p)
                    let x := power(w, id)
                    let v := leaf(dst, id, limb)
                    switch last
                    case 1 { check(eq(v, plus(mload(LAST0), scale(mload(LAST1), x)))) }
                    default {
                        c := times(c, mload(GAMMA))
                        term(shl(192, x), c)
                        mstore(CLAIM, plus(mload(CLAIM), times(c, v)))
                    }
                    dst := add(dst, 96)
                }
                merkle(dst)
                mcopy(ROOT, NEXT, mload(H))
            }
            function moment(x) -> v {
                v := times(times(x, x), plus(ONE, times(mload(BETA), x)))
            }
            // Contract each geometric weight vector against the remaining
            // challenges and the two revealed values.
            function finish() {
                check(eq(mload(CUR), mload(LIMIT)))
                let a := mload(LAST0)
                let b := mload(LAST1)
                let sum := plus(plus(moment(a), moment(b)), opening(a, b))
                for { let p := TERMS } lt(p, mload(TERMS_END)) { p := add(p, 96) } {
                    let x := mload(add(p, 32))
                    let c := mload(add(p, 64))
                    switch iszero(shl(64, x))
                    case 1 {
                        x := shr(192, x)
                        for { let j := mload(p) } lt(j, END_R) { j := add(j, 32) } {
                            c := times(c, plus(ONE, scale(mload(j), addmod(x, sub(P, 1), P))))
                            x := mulmod(x, x, P)
                        }
                        sum := plus(sum, times(c, plus(a, scale(b, x))))
                    }
                    default {
                        for { let j := mload(p) } lt(j, END_R) { j := add(j, 32) } {
                            c := times(c, plus(ONE, times(mload(j), plus(x, neg(ONE)))))
                            x := times(x, x)
                        }
                        sum := plus(sum, times(c, plus(a, times(b, x))))
                    }
                }
                check(eq(sum, mload(CLAIM)))
            }
            let header := calldataload(statement.offset)
            let h := byte(2, header)
            let target := byte(3, header)
            let b := byte(1, header)
            check(eq(statement.length, add(612, h)))
            check(eq(byte(0, header), 15))
            check(or(eq(h, 32), or(eq(h, 40), eq(h, 48))))
            check(or(eq(target, 128), eq(target, 160)))
            check(or(eq(b, 2), eq(b, 3)))
            mstore(H, h)
            mstore(CUR, proof.offset)
            mstore(LIMIT, add(proof.offset, proof.length))
            mstore(END_R, R)
            mstore(TERMS_END, TERMS)
            init(statement.offset)
            let count := mul(2, add(target, 3))
            switch b
            case 2 { layer(16, 8192, div(count, 2), 1532612707718625687, 8, 0) }
            default { layer(16, 16384, div(add(count, 2), 3), 16207902636198568418, 8, 0) }
            layer(16, 2048, div(add(count, 3), 4), 455906449640507599, 32, 0)
            layer(16, 512, div(add(count, 5), 6), 1803076106186727246, 32, 0)
            layer(4, 512, div(add(count, 7), 8), 1803076106186727246, 32, 1)
            finish()
            mstore(0, 1)
            return(0, 32)
        }
    }
}
