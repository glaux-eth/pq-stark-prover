// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

import {QuorumPrecomputed as A} from "./QuorumPrecomputed.sol";

contract QuorumFoldEval {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;

    /// The verifier supplies canonical openings and derives the challenges and public evaluation.
    /// The verifier supplies base and rhs from the base evaluator for the same inputs.
    function evaluate(
        bytes calldata context,
        uint256 m,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 z,
        uint256 publicEval,
        uint256 base,
        uint256 rhs
    ) external pure returns (bool) {
        if (!A.validInput(context, m, z)) return false;
        uint256[] memory r = new uint256[](355);
        A.prepare(r, context, m, z, gamma, beta, publicEval);
        return A.checkFold(base, _evaluate(r, alpha), rhs, alpha);
    }

    // forgefmt: disable-start
    // Residuals [247, 286) in reverse Horner order.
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
            mstore(10944,sub(add(shl(170,1),shl(0,pad)),times(mload(5760),sub(add(mload(9504),shl(0,pad)),shl(170,1)))))
            mstore(10976,sub(add(shl(170,1),shl(0,pad)),times(mload(5792),sub(add(mload(9504),shl(0,pad)),mload(9664)))))
            mstore(11008,sub(add(mload(4320),shl(0,pad)),mload(5824)))
            mstore(11040,add(sub(add(sub(add(mload(9216),shl(0,pad)),mload(5824)),shl(0,pad)),times(mload(6496),mload(11008))),times(mload(4320),mload(10976))))
            mstore(11072,sub(add(mload(4352),shl(0,pad)),mload(5856)))
            mstore(11104,add(sub(add(sub(add(mload(9248),shl(0,pad)),mload(5856)),shl(0,pad)),times(mload(6496),mload(11072))),times(mload(4352),mload(10976))))
            mstore(11136,sub(add(mload(4384),shl(0,pad)),mload(5888)))
            mstore(11168,add(sub(add(sub(add(mload(9280),shl(0,pad)),mload(5888)),shl(0,pad)),times(mload(6496),mload(11136))),times(mload(4384),mload(10976))))
            mstore(11200,sub(add(mload(4416),shl(0,pad)),mload(5920)))
            mstore(11232,add(sub(add(sub(add(mload(9312),shl(0,pad)),mload(5920)),shl(0,pad)),times(mload(6496),mload(11200))),times(mload(4416),mload(10976))))
            mstore(11264,sub(add(mload(4448),shl(0,pad)),mload(5952)))
            mstore(11296,add(sub(add(sub(add(mload(9344),shl(0,pad)),mload(5952)),shl(0,pad)),times(mload(6496),mload(11264))),times(mload(4448),mload(10976))))
            mstore(11328,sub(add(mload(4480),shl(0,pad)),mload(5984)))
            mstore(11360,add(sub(add(sub(add(mload(9376),shl(0,pad)),mload(5984)),shl(0,pad)),times(mload(6496),mload(11328))),times(mload(4480),mload(10976))))
            mstore(11392,add(add(mload(160),scale(mload(192),2)),scale(mload(224),4)))
            mstore(11424,add(add(mload(11392),scale(mload(256),8)),scale(mload(288),16)))
            mstore(11456,add(add(mload(11424),scale(mload(320),32)),scale(mload(352),64)))
            mstore(11488,times(mload(7872),sub(add(mload(4320),shl(3,pad)),add(mload(11456),scale(mload(384),128)))))
            mstore(9696,times(mload(6496),sub(add(mload(8096),shl(0,pad)),mload(9600))))
            mstore(9728,times(mload(5824),mload(10944)))
            mstore(9760,mload(11040))
            mstore(9792,times(mload(5856),mload(10944)))
            mstore(9824,mload(11104))
            mstore(9856,times(mload(5888),mload(10944)))
            mstore(9888,mload(11168))
            mstore(9920,times(mload(5920),mload(10944)))
            mstore(9952,mload(11232))
            mstore(9984,times(mload(5952),mload(10944)))
            mstore(10016,mload(11296))
            mstore(10048,times(mload(5984),mload(10944)))
            mstore(10080,mload(11360))
            mstore(10112,times(mload(7808),mload(11008)))
            mstore(10144,times(mload(7808),mload(11072)))
            mstore(10176,times(mload(7808),mload(11136)))
            mstore(10208,times(mload(7808),mload(11200)))
            mstore(10240,times(mload(7808),mload(11264)))
            mstore(10272,times(mload(7808),mload(11328)))
            mstore(10304,times(mload(7840),sub(add(mload(4320),shl(0,pad)),mload(5728))))
            mstore(10336,times(mload(4352),mload(7840)))
            mstore(10368,times(mload(4384),mload(7840)))
            mstore(10400,times(mload(4416),mload(7840)))
            mstore(10432,times(mload(4448),mload(7840)))
            mstore(10464,times(mload(4480),mload(7840)))
            mstore(10496,times(times(mload(160),mload(7872)),sub(add(mload(160),shl(0,pad)),shl(170,1))))
            mstore(10528,times(times(mload(192),mload(7872)),sub(add(mload(192),shl(0,pad)),shl(170,1))))
            mstore(10560,times(times(mload(224),mload(7872)),sub(add(mload(224),shl(0,pad)),shl(170,1))))
            mstore(10592,times(times(mload(256),mload(7872)),sub(add(mload(256),shl(0,pad)),shl(170,1))))
            mstore(10624,times(times(mload(288),mload(7872)),sub(add(mload(288),shl(0,pad)),shl(170,1))))
            mstore(10656,times(times(mload(320),mload(7872)),sub(add(mload(320),shl(0,pad)),shl(170,1))))
            mstore(10688,times(times(mload(352),mload(7872)),sub(add(mload(352),shl(0,pad)),shl(170,1))))
            mstore(10720,times(times(mload(384),mload(7872)),sub(add(mload(384),shl(0,pad)),shl(170,1))))
            mstore(10752,mload(11488))
            mstore(10784,times(mload(4352),mload(7872)))
            mstore(10816,times(mload(4384),mload(7872)))
            mstore(10848,times(mload(4416),mload(7872)))
            mstore(10880,times(mload(4448),mload(7872)))
            mstore(10912,times(mload(4480),mload(7872)))
            alpha := expand(alpha)
            { let ptr := 10944
                // The leading residual starts Horner. Pairs of steps fit
                // without an intermediate reduction (less than 2^220).
                let x := shr(170,alpha)
                let y := and(shr(85,alpha),WIDE)
                let z := and(alpha,WIDE)
                let a := 0
                let b := 0
                let c := 0
                if and(sub(ptr,9696),32) {
                    ptr := sub(ptr,32)
                    let v := mload(ptr)
                    a := shr(170,v)
                    b := and(shr(85,v),WIDE)
                    c := and(v,WIDE)
                }
                for {} gt(ptr,9696) {} {
                    ptr := sub(ptr,64)
                    {
                        let v := mload(add(ptr,32))
                        let u := add(shr(170,v),add(mul(a,x),shl(1,add(mul(b,z),mul(c,y)))))
                        let h := add(and(shr(85,v),WIDE),add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z))))
                        c := add(and(v,WIDE),add(add(mul(a,z),mul(b,y)),mul(c,x)))
                        a := u
                        b := h
                    }
                    {
                        let v := mload(ptr)
                        let u := mod(add(shr(170,v),add(mul(a,x),shl(1,add(mul(b,z),mul(c,y))))),P)
                        let h := mod(add(and(shr(85,v),WIDE),add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z)))),P)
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
