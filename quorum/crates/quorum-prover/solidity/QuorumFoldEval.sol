// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

import {QuorumPrecomputed as A} from "./QuorumPrecomputed.sol";

contract QuorumFoldEval {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;

    /// The verifier supplies canonical openings and derives the challenges and public evaluation.
    /// The verifier supplies base and rhs from the base evaluator for the same inputs.
    /// The unnamed gamma and beta do not occur in the fold residuals.
    function evaluate(
        bytes calldata context,
        uint256 m,
        uint256,
        uint256,
        uint256 alpha,
        uint256 z,
        uint256 publicEval,
        uint256 base,
        uint256 rhs
    ) external pure returns (bool) {
        if (!A.validInput(context, m, z)) return false;
        uint256[] memory r = _load(context, m, z, publicEval);
        return A.checkFold(base, _evaluate(r, alpha), rhs, alpha);
    }

    // forgefmt: disable-start
    function _load(bytes calldata context, uint256 m, uint256 z, uint256 publicEval)
        private pure returns (uint256[] memory r)
    {
        r = A.allocate(374);
        z = A.wide(z);
        publicEval = A.wide(publicEval);
        uint256 last = uint256(m == 4 ? 0x158ee068c8241329 : m == 16 ? 0xcc9e5a57b8343b3f : 0x22e1fbf03f8b95d6) << 170;
        assembly ("memory-safe") {
            function open(src) -> u {
                let v := calldataload(src)
                u := or(shl(170, shr(192, v)), or(shl(85, and(shr(128, v), MASK)), and(shr(64, v), MASK)))
            }
            mstore(160,open(add(context.offset,336)))
            mstore(192,open(add(context.offset,360)))
            mstore(224,open(add(context.offset,384)))
            mstore(256,open(add(context.offset,408)))
            mstore(288,open(add(context.offset,432)))
            mstore(320,open(add(context.offset,456)))
            mstore(352,open(add(context.offset,480)))
            mstore(384,open(add(context.offset,504)))
            mstore(4320,open(add(context.offset,3456)))
            mstore(4352,open(add(context.offset,3480)))
            mstore(4384,open(add(context.offset,3504)))
            mstore(4416,open(add(context.offset,3528)))
            mstore(4448,open(add(context.offset,3552)))
            mstore(4480,open(add(context.offset,3576)))
            mstore(5728,open(add(context.offset,4512)))
            mstore(5760,open(add(context.offset,4536)))
            mstore(5792,open(add(context.offset,4560)))
            mstore(5824,open(add(context.offset,4584)))
            mstore(5856,open(add(context.offset,4608)))
            mstore(5888,open(add(context.offset,4632)))
            mstore(5920,open(add(context.offset,4656)))
            mstore(5952,open(add(context.offset,4680)))
            mstore(5984,open(add(context.offset,4704)))
            mstore(6016,open(add(context.offset,4728)))
            mstore(6048,open(add(context.offset,4752)))
            mstore(6336,open(add(context.offset,4968)))
            mstore(6560,open(add(context.offset,5136)))
            mstore(7872,open(add(context.offset,6120)))
            mstore(7904,open(add(context.offset,6144)))
            mstore(7936,open(add(context.offset,6168)))
            mstore(8160,open(add(context.offset,6336)))
            mstore(9312,open(add(context.offset,7200)))
            mstore(9344,open(add(context.offset,7224)))
            mstore(9376,open(add(context.offset,7248)))
            mstore(9408,open(add(context.offset,7272)))
            mstore(9440,open(add(context.offset,7296)))
            mstore(9472,open(add(context.offset,7320)))
            mstore(9504,open(add(context.offset,7344)))
            mstore(9536,open(add(context.offset,7368)))
            mstore(9664,z)
            mstore(9760,publicEval)
            mstore(9824,last)
        }
    }

    // Residuals [249, 292) in reverse Horner order.
    function _evaluate(uint256[] memory registers, uint256 alpha) private pure returns (uint256 sum) {
        assembly ("memory-safe") {
            function wide(a, b, c) -> v { v := or(shl(170, a), or(shl(85, b), c)) }
            function expand(v) -> u { u := or(shl(170,shr(128, v)),or(shl(85, and(shr(64, v), MASK)), and(v, MASK))) }
            function reduce(v) -> u {
                u := or(shl(170,mod(shr(170, v), P)),or(shl(85, mod(and(shr(85, v), WIDE), P)), mod(and(v, WIDE), P)))
            }
            function narrow(v) -> u {
                u := or(shl(128, mod(shr(170, v), P)), or(shl(64, mod(and(shr(85, v), WIDE), P)), mod(and(v, WIDE), P)))
            }
            function times(v, w) -> result {
                // Keep one shared multiplier under the legacy optimizer.
                if iszero(v) { leave }
                let a := shr(170, v)
                let b := and(shr(85, v), WIDE)
                let c := and(v, WIDE)
                let x := shr(170, w)
                let y := and(shr(85, w), WIDE)
                let z := and(w, WIDE)
                result := or(shl(170,
                    mod(add(mul(a, x), shl(1, add(mul(b, z), mul(c, y)))), P)),or(shl(85,
                    mod(add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z))), P)),
                    mod(add(add(mul(a, z), mul(b, y)), mul(c, x)), P)))
            }
            // Each lane sums at most ten products of 85-bit factors, below 2^174.
            // The guard keeps one shared copy, as in times.
            function dot2(v, w, s, t) -> r {
                if iszero(or(v, s)) { leave }
                let a := shr(170, v)
                let b := and(shr(85, v), WIDE)
                let c := and(v, WIDE)
                let x := shr(170, w)
                let y := and(shr(85, w), WIDE)
                let z := and(w, WIDE)
                let e := add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))
                let f := add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))
                let g := add(add(mul(a, z), mul(b, y)), mul(c, x))
                a := shr(170, s)
                b := and(shr(85, s), WIDE)
                c := and(s, WIDE)
                x := shr(170, t)
                y := and(shr(85, t), WIDE)
                z := and(t, WIDE)
                r := or(shl(170,
                    mod(add(e, add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)),or(shl(85,
                    mod(add(f, add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)),
                    mod(add(g, add(add(mul(a, z), mul(b, y)), mul(c, x))), P)))
            }
            if iszero(eq(registers,128)) { revert(0,0) }
            function square(v) -> r {
                let a := shr(170,v)
                let b := and(shr(85,v),WIDE)
                let c := and(v,WIDE)
                r := or(shl(170,mod(add(mul(a,a),shl(2,mul(b,c))),P)),or(shl(85,
                          mod(shl(1,add(mul(a,b),mul(c,c))),P)),
                          mod(add(shl(1,mul(a,c)),mul(b,b)),P)))
            }
            // Compute v^7 = (v^3)^2 v. For both cubes the inputs
            // have at most 85 bits (in fact below 32P for the S-box).
            // Leave each square unreduced until the next product.
            function seventh(v) -> r {
                let a := shr(170,v)
                let b := and(shr(85,v),WIDE)
                let c := and(v,WIDE)
                let x := add(mul(a,a),shl(2,mul(b,c)))
                let y := shl(1,add(mul(a,b),mul(c,c)))
                let z := add(shl(1,mul(a,c)),mul(b,b))
                {
                    let u := mod(add(mul(a,x),shl(1,add(mul(b,z),mul(c,y)))),P)
                    let h := mod(add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z))),P)
                    z := mod(add(add(mul(a,z),mul(b,y)),mul(c,x)),P)
                    x := u
                    y := h
                }
                {
                    let u := add(mul(x,x),shl(2,mul(y,z)))
                    let h := shl(1,add(mul(x,y),mul(z,z)))
                    z := add(shl(1,mul(x,z)),mul(y,y))
                    x := u
                    y := h
                }
                r := or(shl(170,mod(add(mul(a,x),shl(1,add(mul(b,z),mul(c,y)))),P)),
                     or(shl(85,mod(add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z))),P)),
                     mod(add(add(mul(a,z),mul(b,y)),mul(c,x)),P)))
            }
            function scale(v,k) -> r {
                r := or(shl(170,mulmod(shr(170,v),k,P)),or(shl(85,mulmod(and(shr(85,v),WIDE),k,P)),mulmod(and(v,WIDE),k,P)))
            }
            let pad := wide(P,P,P)
            mstore(11232,sub(add(shl(170,1),pad),times(mload(5760),sub(add(mload(9664),pad),shl(170,1)))))
            mstore(11264,sub(add(shl(170,1),pad),times(mload(5792),sub(add(mload(9664),pad),mload(9824)))))
            mstore(11296,times(mload(6336),mload(7904)))
            mstore(11328,sub(add(mload(4320),pad),mload(5824)))
            mstore(11360,add(sub(add(sub(add(mload(9312),pad),mload(5824)),pad),times(mload(6560),mload(11328))),times(mload(4320),mload(11264))))
            mstore(11392,sub(add(mload(4352),pad),mload(5856)))
            mstore(11424,add(sub(add(sub(add(mload(9344),pad),mload(5856)),pad),times(mload(6560),mload(11392))),times(mload(4352),mload(11264))))
            mstore(11456,sub(add(mload(4384),pad),mload(5888)))
            mstore(11488,add(sub(add(sub(add(mload(9376),pad),mload(5888)),pad),times(mload(6560),mload(11456))),times(mload(4384),mload(11264))))
            mstore(11520,sub(add(mload(4416),pad),mload(5920)))
            mstore(11552,add(sub(add(sub(add(mload(9408),pad),mload(5920)),pad),times(mload(6560),mload(11520))),times(mload(4416),mload(11264))))
            mstore(11584,sub(add(mload(4448),pad),mload(5952)))
            mstore(11616,add(sub(add(sub(add(mload(9440),pad),mload(5952)),pad),times(mload(6560),mload(11584))),times(mload(4448),mload(11264))))
            mstore(11648,sub(add(mload(4480),pad),mload(5984)))
            mstore(11680,add(sub(add(sub(add(mload(9472),pad),mload(5984)),pad),times(mload(6560),mload(11648))),times(mload(4480),mload(11264))))
            mstore(11712,sub(add(sub(add(mload(9504),pad),mload(6016)),pad),times(mload(11296),sub(add(mload(4320),pad),mload(6016)))))
            mstore(11744,sub(add(sub(add(mload(9536),pad),mload(6048)),pad),times(mload(11296),sub(add(mload(4352),pad),mload(6048)))))
            mstore(11776,times(mload(7872),sub(add(mload(11328),pad),times(mload(6336),sub(add(mload(6016),pad),mload(5824))))))
            mstore(11808,times(mload(7872),sub(add(mload(11392),pad),times(mload(6336),sub(add(mload(6048),pad),mload(5856))))))
            mstore(11840,times(mload(7872),sub(add(mload(11456),pad),times(mload(6336),sub(add(shl(170,0),pad),mload(5888))))))
            mstore(11872,times(mload(7872),sub(add(mload(11520),pad),times(mload(6336),sub(add(shl(170,0),pad),mload(5920))))))
            mstore(11904,times(mload(7872),sub(add(mload(11584),pad),times(mload(6336),sub(add(shl(170,0),pad),mload(5952))))))
            mstore(11936,times(mload(7872),sub(add(mload(11648),pad),times(mload(6336),sub(add(shl(170,0),pad),mload(5984))))))
            mstore(11968,sub(add(mload(7904),pad),mload(11296)))
            mstore(12000,add(add(mload(160),scale(mload(192),2)),scale(mload(224),4)))
            mstore(12032,add(add(mload(12000),scale(mload(256),8)),scale(mload(288),16)))
            mstore(12064,add(add(mload(12032),scale(mload(320),32)),scale(mload(352),64)))
            mstore(12096,times(mload(7936),sub(add(mload(4320),shl(3,pad)),add(mload(12064),scale(mload(384),128)))))
            mstore(9856,times(mload(6560),sub(add(mload(8160),pad),mload(9760))))
            mstore(9888,times(mload(5824),mload(11232)))
            mstore(9920,mload(11360))
            mstore(9952,times(mload(5856),mload(11232)))
            mstore(9984,mload(11424))
            mstore(10016,times(mload(5888),mload(11232)))
            mstore(10048,mload(11488))
            mstore(10080,times(mload(5920),mload(11232)))
            mstore(10112,mload(11552))
            mstore(10144,times(mload(5952),mload(11232)))
            mstore(10176,mload(11616))
            mstore(10208,times(mload(5984),mload(11232)))
            mstore(10240,mload(11680))
            mstore(10272,times(mload(6016),mload(11232)))
            mstore(10304,add(mload(11712),times(mload(6016),mload(11264))))
            mstore(10336,times(mload(6048),mload(11232)))
            mstore(10368,add(mload(11744),times(mload(6048),mload(11264))))
            mstore(10400,mload(11776))
            mstore(10432,mload(11808))
            mstore(10464,mload(11840))
            mstore(10496,mload(11872))
            mstore(10528,mload(11904))
            mstore(10560,mload(11936))
            mstore(10592,times(mload(11968),sub(add(mload(4320),pad),mload(5728))))
            mstore(10624,times(mload(4352),mload(11968)))
            mstore(10656,times(mload(4384),mload(7904)))
            mstore(10688,times(mload(4416),mload(7904)))
            mstore(10720,times(mload(4448),mload(7904)))
            mstore(10752,times(mload(4480),mload(7904)))
            mstore(10784,times(times(mload(160),mload(7936)),sub(add(mload(160),pad),shl(170,1))))
            mstore(10816,times(times(mload(192),mload(7936)),sub(add(mload(192),pad),shl(170,1))))
            mstore(10848,times(times(mload(224),mload(7936)),sub(add(mload(224),pad),shl(170,1))))
            mstore(10880,times(times(mload(256),mload(7936)),sub(add(mload(256),pad),shl(170,1))))
            mstore(10912,times(times(mload(288),mload(7936)),sub(add(mload(288),pad),shl(170,1))))
            mstore(10944,times(times(mload(320),mload(7936)),sub(add(mload(320),pad),shl(170,1))))
            mstore(10976,times(times(mload(352),mload(7936)),sub(add(mload(352),pad),shl(170,1))))
            mstore(11008,times(times(mload(384),mload(7936)),sub(add(mload(384),pad),shl(170,1))))
            mstore(11040,mload(12096))
            mstore(11072,times(mload(4352),mload(7936)))
            mstore(11104,times(mload(4384),mload(7936)))
            mstore(11136,times(mload(4416),mload(7936)))
            mstore(11168,times(mload(4448),mload(7936)))
            mstore(11200,times(mload(4480),mload(7936)))
            alpha := expand(alpha)
            { let ptr := 11232
                // Techniques adapted from MuncleUscles/pq-ratchets (#983, #984, #988, #990, MIT).
                // For M = 2^64 - 1 and L = 2^85 - 1, the point limbs are at
                // most M and residual limbs at most L. Starting with lanes <= L,
                // the first step bounds the lanes by L*(5M+1, 4M+1, 3M+1).
                // The second is bounded by L*(19M^2+5M+1) < 2^218.
                let x := shr(170,alpha)
                let y := and(shr(85,alpha),WIDE)
                let z := and(alpha,WIDE)
                let twiceY := shl(1,y)
                let twiceZ := shl(1,z)
                let a := 0
                let b := 0
                let c := 0
                if and(sub(ptr,9856),32) {
                    ptr := sub(ptr,32)
                    let v := mload(ptr)
                    a := shr(170,v)
                    b := and(shr(85,v),WIDE)
                    c := and(v,WIDE)
                }
                for {} gt(ptr,9856) {} {
                    ptr := sub(ptr,64)
                    {
                        let v := mload(add(ptr,32))
                        let u := add(shr(170,v),add(add(mul(a,x),mul(b,twiceZ)),mul(c,twiceY)))
                        let h := add(and(shr(85,v),WIDE),add(add(mul(a,y),mul(b,x)),mul(c,twiceZ)))
                        c := add(and(v,WIDE),add(add(mul(a,z),mul(b,y)),mul(c,x)))
                        a := u
                        b := h
                    }
                    {
                        let v := mload(ptr)
                        let u := mod(add(shr(170,v),add(add(mul(a,x),mul(b,twiceZ)),mul(c,twiceY))),P)
                        let h := mod(add(and(shr(85,v),WIDE),add(add(mul(a,y),mul(b,x)),mul(c,twiceZ))),P)
                        c := mod(add(and(v,WIDE),add(add(mul(a,z),mul(b,y)),mul(c,x))),P)
                        a := u
                        b := h
                    }
                }
                sum := or(shl(128,a),or(shl(64,b),c))
            }
        }
    }
    // forgefmt: disable-end
}
