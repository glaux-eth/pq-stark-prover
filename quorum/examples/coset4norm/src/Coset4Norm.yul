// SPDX-License-Identifier: MIT
// Monic Goldilocks quartic evaluated at x, ix, -x, -ix, with i = 2^48.
// Both coefficients and results are packed high limb first.
object "Coset4Norm" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if or(callvalue(), or(lt(calldatasize(), 68), xor(shr(224, calldataload(0)), 0x69b04ec7))) {
                revert(0, 0)
            }
            if gt(calldatasize(), 68) {
                mstore(0, 0xca0ad260)
                revert(28, 4)
            }

            let w := calldataload(4)
            let x := calldataload(36)
            let p := 0xffffffff00000001
            let mask := 0xffffffffffffffff
            // Check two nonadjacent lanes at a time. Adding 2^32-1
            // carries out of a 64-bit lane exactly when the limb is >= p.
            let lanes := or(shl(128, mask), mask)
            let bias := 0xffffffff000000000000000000000000ffffffff
            let carry := 0x1000000000000000000000000000000010000000000000000
            if or(iszero(lt(x, p)), and(or(add(and(w, lanes), bias), add(and(shr(64, w), lanes), bias)), carry)) {
                mstore(0, 0x81ab7440)
                revert(28, 4)
            }

            let s := mulmod(x, x, p)
            let ep
            let em
            {
                let a0 := add(shr(192, w), mul(s, s))
                let a2 := mul(and(shr(64, w), mask), s)
                ep := mod(add(a0, a2), p)
                em := mod(sub(add(shl(64, p), a0), a2), p)
            }
            let op
            let om
            {
                let b1 := mul(and(shr(128, w), mask), x)
                let b3 := mul(and(w, mask), mul(s, x))
                op := mod(add(b1, b3), p)
                om := mod(shl(48, sub(add(shl(128, p), b1), b3)), p)
            }

            mstore(
                0,
                or(
                    or(shl(192, addmod(ep, op, p)), shl(128, addmod(em, om, p))),
                    or(shl(64, addmod(ep, sub(p, op), p)), addmod(em, sub(p, om), p))
                )
            )
            return(0, 32)
        }
    }
}
