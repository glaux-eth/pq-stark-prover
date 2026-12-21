// SPDX-License-Identifier: MIT
pragma solidity =0.8.30;

import {QuorumPrecomputed as A} from "../src/generated/QuorumPrecomputed.sol";
import {GoldilocksExt3 as F} from "stark-lib/GoldilocksExt3.sol";

// v0.5.0 QuorumWrapAirEval with the original gated accumulation and single Horner loop.
// Expose the sum before comparison so random tests can check a precise field value.
contract QuorumWrapAirEvalV050 {
    // forgefmt: disable-start
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant WIDE = 0x1fffffffffffffffffffff;
    uint256 private constant BIAS_32P = 0x7fffffff80000000800003fffffffc0000000400001fffffffe000000020;
    function residualSum(uint256[119] calldata binding, bytes calldata ood, uint256 alpha)
        external pure returns (uint256)
    {
        require(ood.length == 2952 && F.isCanonical(alpha));
        uint256[] memory registers = new uint256[](696);
        A.loadWide(registers, ood);
        assembly ("memory-safe") {
            if iszero(eq(registers,128)) { revert(0,0) }
            calldatacopy(add(registers,3968), binding, 3808)
        }
        return _evaluate(registers,alpha);
    }
    function _evaluate(uint256[] memory registers, uint256 alpha) private pure returns (uint256 sum) {
        bytes memory rounds = A.ROUNDS;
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
            // Each lane of mix is below 28P. Partial rounds reduce the
            // common sum before adding the diagonal. Even eight shifts by two
            // from a canonical tap stay below 2^17 P including the additions.
            // Reduce the three growing lanes at eight-round intervals.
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
            function quad(p) {
                let a := mload(p)
                let b := mload(add(p,32))
                let c := mload(add(p,64))
                let d := mload(add(p,96))
                let t := add(add(a,b),add(c,d))
                mstore(p,add(t,add(a,shl(1,b))))
                mstore(add(p,32),add(t,add(b,shl(1,c))))
                mstore(add(p,64),add(t,add(c,shl(1,d))))
                mstore(add(p,96),add(t,add(d,shl(1,a))))
            }
            function column(p) {
                let a := mload(p)
                let b := mload(add(p,128))
                let c := mload(add(p,256))
                let t := add(add(a,b),c)
                mstore(p,add(t,a))
                mstore(add(p,128),add(t,b))
                mstore(add(p,256),add(t,c))
            }
            function mix(p) {
                quad(p)
                quad(add(p,128))
                quad(add(p,256))
                column(p)
                column(add(p,32))
                column(add(p,64))
                column(add(p,96))
            }
            function full(p,rc) {
                for {let j := 0} lt(j,384) {j := add(j,32)} {
                    let d := add(p,j)
                    mstore(d,seventh(add(mload(d),shl(170,shr(192,mload(rc))))))
                    rc := add(rc,8)
                }
                mix(p)
            }
            function partial(p,rc,tap,dst,n,gate) {
                for {let end := add(tap,shl(5,n))} lt(tap,end) {tap := add(tap,32)} {
                    let v := seventh(add(mload(p),shl(170,shr(192,mload(rc)))))
                    rc := add(rc,8)
                    save(dst,sub(add(mload(tap),wide(P,P,P)),v),gate)
                    dst := add(dst,32)
                    mstore(p,mload(tap))
                    if iszero(and(n,7)) {
                        mstore(add(p,64),reduce(mload(add(p,64))))
                        mstore(add(p,128),reduce(mload(add(p,128))))
                        mstore(add(p,160),reduce(mload(add(p,160))))
                    }
                    n := sub(n,1)
                    let total := reduce(add(add(add(add(add(add(add(add(add(add(add(mload(add(p,0)),mload(add(p,32))),mload(add(p,64))),mload(add(p,96))),mload(add(p,128))),mload(add(p,160))),mload(add(p,192))),mload(add(p,224))),mload(add(p,256))),mload(add(p,288))),mload(add(p,320))),mload(add(p,352))))
                    mstore(add(p,0),add(total,sub(shr(3,BIAS_32P),shl(1,mload(add(p,0))))))
                    mstore(add(p,32),add(total,mload(add(p,32))))
                    mstore(add(p,64),add(total,shl(1,mload(add(p,64)))))
                    mstore(add(p,96),add(total,scale(mload(add(p,96)),9223372034707292161)))
                    mstore(add(p,128),add(total,add(mload(add(p,128)),shl(1,mload(add(p,128))))))
                    mstore(add(p,160),add(total,shl(2,mload(add(p,160)))))
                    mstore(add(p,192),add(total,scale(mload(add(p,192)),9223372034707292160)))
                    mstore(add(p,224),add(total,sub(shr(3,BIAS_32P),add(reduce(mload(add(p,224))),shl(1,reduce(mload(add(p,224))))))))
                    mstore(add(p,256),add(total,sub(shr(3,BIAS_32P),shl(2,reduce(mload(add(p,256)))))))
                    mstore(add(p,288),add(total,scale(mload(add(p,288)),13835058052060938241)))
                    mstore(add(p,320),add(total,scale(mload(add(p,320)),4611686017353646080)))
                    mstore(add(p,352),add(total,scale(mload(add(p,352)),16140901060737761281)))
                }
                // A wrap phase can capture the partial-round state directly.
                // Restore the bound needed by the 32P subtraction bias.
                mstore(add(p,64),reduce(mload(add(p,64))))
                mstore(add(p,128),reduce(mload(add(p,128))))
                mstore(add(p,160),reduce(mload(add(p,160))))
            }
            function capture(p,tap,dst,gate) {
                let pad := BIAS_32P
                for {let i := 0} lt(i,384) {i := add(i,32)} {
                    let delta := sub(add(pad,mload(add(tap,i))),mload(add(p,i)))
                    save(add(dst,i),delta,gate)
                }
                mcopy(p,tap,384)
            }
            function save(d,v,g) { mstore(d,add(mload(d),times(g,v))) }
            {
                let base := 160
                let p := 13568
                let dst := 9856
                let rc := add(rounds,32)
                mcopy(p,base,384)
                mix(p)
                let taps := add(base,384)
                let shifted := add(base,2496)
                let phases := add(base,3936)
                let g := mload(phases)
                full(p,rc)
                capture(p,taps,dst,g)
                full(p,add(rc,96))
                capture(p,add(taps,384),add(dst,384),g)
                full(p,add(rc,192))
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,32))
                mcopy(p,base,384)
                full(p,add(rc,288))
                capture(p,taps,dst,g)
                partial(p,add(rc,384),add(taps,384),add(dst,384),12,g)
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,64))
                mcopy(p,base,384)
                partial(p,add(rc,480),taps,dst,10,g)
                full(p,add(rc,560))
                capture(p,add(taps,320),add(dst,320),g)
                full(p,add(rc,656))
                capture(p,shifted,add(dst,768),g)
                g := mload(add(phases,96))
                mcopy(p,base,384)
                full(p,add(rc,752))
                capture(p,taps,dst,g)
                full(p,add(rc,848))
                capture(p,add(taps,384),add(dst,384),g)
            }
            let pad := wide(P,P,P)
            mstore(13952,sub(add(shl(170,1),shl(0,pad)),mload(4192)))
            mstore(13984,times(mload(1504),mload(4192)))
            mstore(14016,sub(add(mload(2656),shl(0,pad)),times(mload(928),mload(4288))))
            mstore(14048,sub(add(mload(2688),shl(0,pad)),times(mload(960),mload(4288))))
            mstore(14080,sub(add(mload(2720),shl(0,pad)),times(mload(992),mload(4288))))
            mstore(14112,sub(add(mload(2752),shl(0,pad)),times(mload(1024),mload(4288))))
            mstore(14144,sub(add(mload(2784),shl(0,pad)),times(mload(1056),mload(4288))))
            mstore(14176,sub(add(mload(2816),shl(0,pad)),times(mload(1088),mload(4288))))
            mstore(14208,sub(add(sub(add(mload(3232),shl(0,pad)),mload(1504)),shl(0,pad)),times(mload(4192),sub(add(mload(6752),shl(0,pad)),times(mload(1504),mload(4224))))))
            mstore(14240,times(mload(1536),mload(4416)))
            mstore(14272,times(mload(13984),sub(add(times(mload(1856),times(mload(4320),mload(4384))),shl(0,pad)),mload(14240))))
            mstore(14304,times(mload(4192),mload(4224)))
            mstore(14336,add(sub(add(sub(add(mload(3264),shl(0,pad)),mload(1536)),shl(0,pad)),mload(14272)),times(mload(1536),mload(14304))))
            mstore(14368,sub(add(times(times(mload(4256),mload(4352)),sub(add(mload(14016),shl(0,pad)),mload(2368))),shl(0,pad)),times(mload(1856),times(mload(4320),mload(6688)))))
            mstore(14400,sub(add(add(sub(add(mload(4064),shl(0,pad)),mload(2368)),times(mload(2368),mload(14304))),shl(0,pad)),times(mload(13984),mload(14368))))
            mstore(14432,add(shl(170,1),shl(170,1)))
            mstore(14464,times(mload(2112),mload(14432)))
            mstore(14496,times(add(mload(2048),times(mload(14432),add(mload(2080),mload(14464)))),times(mload(4416),mload(6688))))
            mstore(14528,add(sub(add(mload(14240),shl(0,pad)),times(mload(1888),sub(add(mload(4416),shl(0,pad)),mload(6304)))),mload(14496)))
            mstore(14560,add(times(mload(4224),sub(add(mload(6784),shl(0,pad)),mload(1888))),times(mload(6240),sub(add(mload(1536),shl(0,pad)),mload(1888)))))
            mstore(14592,add(sub(add(mload(6816),shl(0,pad)),times(mload(1920),mload(4224))),times(mload(6720),sub(add(square(mload(1920)),shl(0,pad)),mload(1920)))))
            mstore(14624,sub(add(sub(add(mload(3648),shl(0,pad)),mload(1952)),shl(0,pad)),times(mload(4192),sub(add(mload(6848),shl(0,pad)),times(mload(1952),mload(4224))))))
            mstore(14656,sub(add(sub(add(mload(3680),shl(0,pad)),mload(1984)),shl(0,pad)),times(mload(4192),sub(add(mload(6880),shl(0,pad)),times(mload(1984),mload(4224))))))
            mstore(14688,sub(add(sub(add(mload(3712),shl(0,pad)),mload(2016)),shl(0,pad)),times(mload(4192),sub(add(mload(6912),shl(0,pad)),times(mload(2016),mload(4224))))))
            mstore(14720,add(mload(6208),mload(6240)))
            mstore(14752,sub(add(shl(170,1),shl(0,pad)),times(mload(4192),mload(14720))))
            mstore(14784,sub(add(shl(170,1),shl(0,pad)),mload(2080)))
            mstore(14816,sub(add(shl(170,1),shl(0,pad)),mload(2112)))
            mstore(14848,scale(shl(170,18446744069397807105),18446744069397807105))
            mstore(14880,add(mload(14848),times(mload(6656),sub(add(sub(add(shl(170,0),shl(0,pad)),shl(170,1)),shl(0,pad)),mload(14848)))))
            mstore(14912,sub(add(add(shl(170,18446744069397807105),times(mload(6656),sub(add(mload(14848),shl(0,pad)),shl(170,18446744069397807105)))),shl(0,pad)),shl(170,1)))
            mstore(14944,times(add(shl(170,1),times(mload(2048),mload(14912))),add(shl(170,1),times(mload(2080),sub(add(mload(14880),shl(0,pad)),shl(170,1))))))
            mstore(14976,sub(add(times(mload(1920),mload(2336)),shl(0,pad)),times(mload(14944),sub(add(shl(170,1),shl(0,pad)),mload(14464)))))
            mstore(15008,times(times(mload(13984),add(mload(6336),times(mload(6368),mload(6656)))),mload(14976)))
            mstore(15040,add(times(mload(4256),sub(add(mload(2848),shl(1,pad)),add(mload(4384),shl(170,1)))),times(mload(4288),sub(add(mload(2848),shl(0,pad)),mload(1120)))))
            mstore(15072,sub(add(shl(170,1),shl(0,pad)),mload(4352)))
            mstore(15104,times(mload(4320),mload(13984)))
            mstore(15136,sub(add(add(mload(2656),times(mload(1856),sub(add(mload(2848),shl(0,pad)),mload(2656)))),shl(1,pad)),add(mload(928),times(mload(1312),mload(15072)))))
            mstore(15168,times(mload(13984),sub(add(times(mload(4416),add(mload(928),mload(1312))),shl(0,pad)),mload(4448))))
            mstore(15200,add(times(mload(2880),mload(4256)),times(mload(4288),sub(add(mload(2880),shl(0,pad)),mload(1152)))))
            mstore(15232,sub(add(add(mload(2688),times(mload(1856),sub(add(mload(2880),shl(0,pad)),mload(2688)))),shl(1,pad)),add(mload(960),times(mload(1344),mload(15072)))))
            mstore(15264,times(mload(13984),sub(add(times(mload(4416),add(mload(960),mload(1344))),shl(0,pad)),mload(4480))))
            mstore(15296,add(times(mload(2912),mload(4256)),times(mload(4288),sub(add(mload(2912),shl(0,pad)),mload(1184)))))
            mstore(15328,sub(add(add(mload(2720),times(mload(1856),sub(add(mload(2912),shl(0,pad)),mload(2720)))),shl(1,pad)),add(mload(992),times(mload(1376),mload(15072)))))
            mstore(15360,times(mload(13984),sub(add(times(mload(4416),add(mload(992),mload(1376))),shl(0,pad)),mload(4512))))
            mstore(15392,add(times(mload(2944),mload(4256)),times(mload(4288),sub(add(mload(2944),shl(0,pad)),mload(1216)))))
            mstore(15424,sub(add(add(mload(2752),times(mload(1856),sub(add(mload(2944),shl(0,pad)),mload(2752)))),shl(1,pad)),add(mload(1024),times(mload(1408),mload(15072)))))
            mstore(15456,times(mload(13984),sub(add(times(mload(4416),add(mload(1024),mload(1408))),shl(0,pad)),mload(4544))))
            mstore(15488,add(times(mload(2976),mload(4256)),times(mload(4288),sub(add(mload(2976),shl(0,pad)),mload(1248)))))
            mstore(15520,sub(add(add(mload(2784),times(mload(1856),sub(add(mload(2976),shl(0,pad)),mload(2784)))),shl(1,pad)),add(mload(1056),times(mload(1440),mload(15072)))))
            mstore(15552,times(mload(13984),sub(add(times(mload(4416),add(mload(1056),mload(1440))),shl(0,pad)),mload(4576))))
            mstore(15584,add(times(mload(3008),mload(4256)),times(mload(4288),sub(add(mload(3008),shl(0,pad)),mload(1280)))))
            mstore(15616,sub(add(add(mload(2816),times(mload(1856),sub(add(mload(3008),shl(0,pad)),mload(2816)))),shl(1,pad)),add(mload(1088),times(mload(1472),mload(15072)))))
            mstore(15648,times(mload(13984),sub(add(times(mload(4416),add(mload(1088),mload(1472))),shl(0,pad)),mload(4608))))
            mstore(15680,add(add(times(mload(5024),mload(14016)),times(mload(5120),mload(14048))),times(mload(5216),mload(14080))))
            mstore(15712,add(add(times(mload(5056),mload(14016)),times(mload(5152),mload(14048))),times(mload(5248),mload(14080))))
            mstore(15744,add(add(times(mload(5088),mload(14016)),times(mload(5184),mload(14048))),times(mload(5280),mload(14080))))
            mstore(15776,add(add(mload(15680),times(mload(5312),mload(14112))),times(mload(5408),mload(14144))))
            mstore(15808,add(add(mload(15712),times(mload(5344),mload(14112))),times(mload(5440),mload(14144))))
            mstore(15840,add(add(mload(15744),times(mload(5376),mload(14112))),times(mload(5472),mload(14144))))
            mstore(15872,times(mload(6176),mload(14048)))
            mstore(15904,times(mload(6176),mload(14080)))
            mstore(15936,add(times(mload(5088),mload(15872)),times(mload(5056),mload(15904))))
            mstore(15968,times(mload(5088),mload(15904)))
            mstore(16000,add(add(mload(15776),times(mload(5504),mload(14176))),add(mload(15936),mload(15936))))
            mstore(16032,add(add(mload(15808),times(mload(5536),mload(14176))),add(mload(15968),add(times(mload(5024),mload(15872)),mload(15968)))))
            mstore(16064,add(add(mload(15840),times(mload(5568),mload(14176))),add(times(mload(5056),mload(15872)),times(mload(5024),mload(15904)))))
            mstore(16096,times(mload(6176),mload(14144)))
            mstore(16128,times(mload(6176),mload(14176)))
            mstore(16160,add(times(mload(5376),mload(16096)),times(mload(5344),mload(16128))))
            mstore(16192,times(mload(5376),mload(16128)))
            mstore(16224,add(mload(16032),add(mload(16192),add(times(mload(5312),mload(16096)),mload(16192)))))
            mstore(16256,add(mload(16064),add(times(mload(5344),mload(16096)),times(mload(5312),mload(16128)))))
            mstore(16288,add(add(times(mload(5600),mload(14016)),times(mload(5696),mload(14048))),times(mload(5792),mload(14080))))
            mstore(16320,add(add(times(mload(5632),mload(14016)),times(mload(5728),mload(14048))),times(mload(5824),mload(14080))))
            mstore(16352,add(add(times(mload(5664),mload(14016)),times(mload(5760),mload(14048))),times(mload(5856),mload(14080))))
            mstore(16384,add(add(mload(16288),times(mload(5888),mload(14112))),times(mload(5984),mload(14144))))
            mstore(16416,add(add(mload(16320),times(mload(5920),mload(14112))),times(mload(6016),mload(14144))))
            mstore(16448,add(add(mload(16352),times(mload(5952),mload(14112))),times(mload(6048),mload(14144))))
            mstore(16480,add(times(mload(5664),mload(15872)),times(mload(5632),mload(15904))))
            mstore(16512,times(mload(5664),mload(15904)))
            mstore(16544,add(add(mload(16384),times(mload(6080),mload(14176))),add(mload(16480),mload(16480))))
            mstore(16576,add(add(mload(16416),times(mload(6112),mload(14176))),add(mload(16512),add(times(mload(5600),mload(15872)),mload(16512)))))
            mstore(16608,add(add(mload(16448),times(mload(6144),mload(14176))),add(times(mload(5632),mload(15872)),times(mload(5600),mload(15904)))))
            mstore(16640,add(times(mload(5952),mload(16096)),times(mload(5920),mload(16128))))
            mstore(16672,times(mload(5952),mload(16128)))
            mstore(16704,add(mload(16576),add(mload(16672),add(times(mload(5888),mload(16096)),mload(16672)))))
            mstore(16736,add(mload(16608),add(times(mload(5920),mload(16096)),times(mload(5888),mload(16128)))))
            mstore(16768,sub(add(mload(1920),shl(0,pad)),mload(6944)))
            mstore(16800,sub(add(shl(170,0),shl(0,pad)),mload(6976)))
            mstore(16832,sub(add(shl(170,0),shl(0,pad)),mload(7008)))
            mstore(16864,sub(add(mload(1920),shl(0,pad)),mload(7040)))
            mstore(16896,sub(add(shl(170,0),shl(0,pad)),mload(7072)))
            mstore(16928,sub(add(shl(170,0),shl(0,pad)),mload(7104)))
            mstore(16960,add(times(mload(16800),mload(16928)),times(mload(16832),mload(16896))))
            mstore(16992,add(mload(16960),add(mload(16960),times(mload(16768),mload(16864)))))
            mstore(17024,times(mload(16832),mload(16928)))
            mstore(17056,add(add(times(mload(16768),mload(16896)),times(mload(16800),mload(16864))),mload(17024)))
            mstore(17088,add(mload(17024),mload(17056)))
            mstore(17120,add(add(times(mload(16768),mload(16928)),times(mload(16800),mload(16896))),times(mload(16832),mload(16864))))
            mstore(17152,sub(add(mload(3488),shl(0,pad)),mload(2144)))
            mstore(17184,sub(add(mload(3520),shl(0,pad)),mload(2176)))
            mstore(17216,sub(add(mload(3552),shl(0,pad)),mload(2208)))
            mstore(17248,add(times(mload(17088),mload(17216)),times(mload(17120),mload(17184))))
            mstore(17280,times(mload(17120),mload(17216)))
            mstore(17312,add(add(times(mload(16992),mload(17184)),times(mload(17088),mload(17152))),mload(17280)))
            mstore(17344,add(add(times(mload(16992),mload(17216)),times(mload(17088),mload(17184))),times(mload(17120),mload(17152))))
            mstore(17376,add(mload(1920),mload(7136)))
            mstore(17408,add(times(mload(7200),mload(7840)),times(mload(7168),mload(7872))))
            mstore(17440,add(mload(17408),add(mload(17408),times(mload(7808),mload(17376)))))
            mstore(17472,times(mload(7200),mload(7872)))
            mstore(17504,add(add(times(mload(7168),mload(7808)),times(mload(7840),mload(17376))),mload(17472)))
            mstore(17536,add(mload(17472),mload(17504)))
            mstore(17568,add(add(times(mload(7200),mload(7808)),times(mload(7168),mload(7840))),times(mload(7872),mload(17376))))
            mstore(17600,sub(add(mload(1568),shl(0,pad)),mload(7232)))
            mstore(17632,sub(add(mload(1600),shl(0,pad)),mload(7264)))
            mstore(17664,sub(add(mload(1632),shl(0,pad)),mload(7296)))
            mstore(17696,add(times(mload(16928),mload(17632)),times(mload(16896),mload(17664))))
            mstore(17728,times(mload(16928),mload(17664)))
            mstore(17760,add(add(times(mload(16896),mload(17600)),times(mload(16864),mload(17632))),mload(17728)))
            mstore(17792,add(add(times(mload(16928),mload(17600)),times(mload(16896),mload(17632))),times(mload(16864),mload(17664))))
            mstore(17824,sub(add(mload(1664),shl(0,pad)),mload(7328)))
            mstore(17856,sub(add(mload(1696),shl(0,pad)),mload(7360)))
            mstore(17888,sub(add(mload(1728),shl(0,pad)),mload(7392)))
            mstore(17920,add(times(mload(16832),mload(17856)),times(mload(16800),mload(17888))))
            mstore(17952,times(mload(16832),mload(17888)))
            mstore(17984,add(add(times(mload(16800),mload(17824)),times(mload(16768),mload(17856))),mload(17952)))
            mstore(18016,add(add(times(mload(16832),mload(17824)),times(mload(16800),mload(17856))),times(mload(16768),mload(17888))))
            mstore(18048,add(add(mload(17696),add(mload(17696),times(mload(16864),mload(17600)))),add(mload(17920),add(mload(17920),times(mload(16768),mload(17824))))))
            mstore(18080,add(add(mload(17728),mload(17760)),add(mload(17952),mload(17984))))
            mstore(18112,add(mload(17792),mload(18016)))
            mstore(18144,add(times(mload(17536),mload(18112)),times(mload(17568),mload(18080))))
            mstore(18176,times(mload(17568),mload(18112)))
            mstore(18208,add(add(times(mload(17440),mload(18080)),times(mload(17536),mload(18048))),mload(18176)))
            mstore(18240,add(add(times(mload(17440),mload(18112)),times(mload(17536),mload(18080))),times(mload(17568),mload(18048))))
            mstore(18272,sub(add(add(mload(17248),add(mload(17248),times(mload(16992),mload(17152)))),shl(3,pad)),add(mload(18144),add(mload(18144),times(mload(17440),mload(18048))))))
            mstore(18304,add(add(times(mload(6528),mload(7424)),times(mload(6560),mload(7520))),times(mload(6592),mload(7616))))
            mstore(18336,add(add(times(mload(6528),mload(7456)),times(mload(6560),mload(7552))),times(mload(6592),mload(7648))))
            mstore(18368,add(add(times(mload(6528),mload(7488)),times(mload(6560),mload(7584))),times(mload(6592),mload(7680))))
            mstore(18400,times(mload(2336),add(mload(18304),times(mload(6624),mload(7712)))))
            mstore(18432,times(mload(2336),add(mload(18336),times(mload(6624),mload(7744)))))
            mstore(18464,times(mload(2336),add(mload(18368),times(mload(6624),mload(7776)))))
            mstore(18496,times(mload(18432),mload(18464)))
            mstore(18528,add(mload(18496),mload(18496)))
            mstore(18560,add(mload(18528),add(mload(18528),square(mload(18400)))))
            mstore(18592,times(mload(18400),mload(18432)))
            mstore(18624,square(mload(18464)))
            mstore(18656,add(mload(18624),add(add(mload(18592),mload(18592)),mload(18624))))
            mstore(18688,times(mload(18400),mload(18464)))
            mstore(18720,add(mload(18688),add(mload(18688),square(mload(18432)))))
            mstore(18752,times(mload(6368),add(mload(2080),times(mload(6656),sub(add(mload(14784),shl(0,pad)),mload(2080))))))
            mstore(18784,times(mload(2112),add(times(mload(6400),mload(14784)),times(mload(2080),mload(6432)))))
            mstore(18816,add(times(mload(14816),add(times(mload(6336),mload(14784)),mload(18752))),mload(18784)))
            mstore(18848,scale(shl(170,1099511627520),1099511627520))
            mstore(18880,sub(add(shl(170,1),shl(0,pad)),mload(6656)))
            mstore(18912,add(shl(170,1),times(times(mload(6432),mload(18880)),sub(add(mload(18848),shl(0,pad)),shl(170,1)))))
            mstore(18944,add(shl(170,1099511627520),times(add(mload(6464),mload(6656)),sub(add(mload(18848),shl(0,pad)),shl(170,1099511627520)))))
            mstore(18976,add(mload(6400),mload(6432)))
            mstore(19008,times(mload(18912),mload(18976)))
            mstore(19040,add(times(mload(18400),mload(19008)),times(mload(6464),mload(18560))))
            mstore(19072,add(times(mload(18432),mload(19008)),times(mload(6464),mload(18656))))
            mstore(19104,add(times(mload(18464),mload(19008)),times(mload(6464),mload(18720))))
            mstore(19136,add(mload(6400),mload(6464)))
            mstore(19168,add(times(mload(2144),mload(19136)),times(mload(1568),mload(6432))))
            mstore(19200,add(times(mload(2176),mload(19136)),times(mload(1600),mload(6432))))
            mstore(19232,add(times(mload(2208),mload(19136)),times(mload(1632),mload(6432))))
            mstore(19264,add(times(mload(2240),mload(19136)),times(mload(1664),mload(6432))))
            mstore(19296,add(times(mload(2272),mload(19136)),times(mload(1696),mload(6432))))
            mstore(19328,add(times(mload(2304),mload(19136)),times(mload(1728),mload(6432))))
            mstore(19360,add(times(mload(14016),mload(18976)),times(mload(1568),mload(6464))))
            mstore(19392,add(times(mload(14048),mload(18976)),times(mload(1600),mload(6464))))
            mstore(19424,add(times(mload(14080),mload(18976)),times(mload(1632),mload(6464))))
            mstore(19456,sub(add(mload(19168),shl(1,pad)),mload(19360)))
            mstore(19488,sub(add(mload(19200),shl(1,pad)),mload(19392)))
            mstore(19520,sub(add(mload(19232),shl(1,pad)),mload(19424)))
            mstore(19552,add(times(mload(19104),mload(19488)),times(mload(19072),mload(19520))))
            mstore(19584,times(mload(19104),mload(19520)))
            mstore(19616,add(add(times(mload(19072),mload(19456)),times(mload(19040),mload(19488))),mload(19584)))
            mstore(19648,add(add(times(mload(19104),mload(19456)),times(mload(19072),mload(19488))),times(mload(19040),mload(19520))))
            mstore(19680,add(add(mload(19168),mload(19360)),add(mload(19552),add(mload(19552),times(mload(19040),mload(19456))))))
            mstore(19712,add(add(mload(19200),mload(19392)),add(mload(19584),mload(19616))))
            mstore(19744,add(add(mload(19232),mload(19424)),mload(19648)))
            mstore(19776,add(times(mload(14112),mload(18976)),times(mload(1664),mload(6464))))
            mstore(19808,add(times(mload(14144),mload(18976)),times(mload(1696),mload(6464))))
            mstore(19840,add(times(mload(14176),mload(18976)),times(mload(1728),mload(6464))))
            mstore(19872,times(mload(18944),mload(19040)))
            mstore(19904,times(mload(18944),mload(19072)))
            mstore(19936,times(mload(18944),mload(19104)))
            mstore(19968,sub(add(mload(19264),shl(1,pad)),mload(19776)))
            mstore(20000,sub(add(mload(19296),shl(1,pad)),mload(19808)))
            mstore(20032,sub(add(mload(19328),shl(1,pad)),mload(19840)))
            mstore(20064,add(times(mload(19936),mload(20000)),times(mload(19904),mload(20032))))
            mstore(20096,times(mload(19936),mload(20032)))
            mstore(20128,add(add(times(mload(19904),mload(19968)),times(mload(19872),mload(20000))),mload(20096)))
            mstore(20160,add(add(times(mload(19936),mload(19968)),times(mload(19904),mload(20000))),times(mload(19872),mload(20032))))
            mstore(20192,add(add(mload(19264),mload(19776)),add(mload(20064),add(mload(20064),times(mload(19872),mload(19968))))))
            mstore(20224,add(add(mload(19296),mload(19808)),add(mload(20096),mload(20128))))
            mstore(20256,add(add(mload(19328),mload(19840)),mload(20160)))
            mstore(20288,times(mload(2176),mload(2208)))
            mstore(20320,add(mload(20288),mload(20288)))
            mstore(20352,times(mload(2144),mload(2176)))
            mstore(20384,square(mload(2208)))
            mstore(20416,times(mload(2144),mload(2208)))
            mstore(20448,times(mload(18880),add(mload(20320),add(mload(20320),square(mload(2144))))))
            mstore(20480,times(mload(18880),add(mload(20384),add(add(mload(20352),mload(20352)),mload(20384)))))
            mstore(20512,times(mload(18880),add(mload(20416),add(mload(20416),square(mload(2176))))))
            mstore(20544,add(times(mload(6656),mload(18560)),mload(20448)))
            mstore(20576,add(times(mload(6656),mload(18656)),mload(20480)))
            mstore(20608,add(times(mload(6656),mload(18720)),mload(20512)))
            mstore(20640,sub(add(mload(1568),shl(0,pad)),mload(1664)))
            mstore(20672,sub(add(mload(1600),shl(0,pad)),mload(1696)))
            mstore(20704,sub(add(mload(1632),shl(0,pad)),mload(1728)))
            mstore(20736,add(times(mload(20608),mload(20672)),times(mload(20576),mload(20704))))
            mstore(20768,times(mload(20608),mload(20704)))
            mstore(20800,add(add(times(mload(20576),mload(20640)),times(mload(20544),mload(20672))),mload(20768)))
            mstore(20832,add(add(times(mload(20608),mload(20640)),times(mload(20576),mload(20672))),times(mload(20544),mload(20704))))
            mstore(20864,add(add(mload(1568),mload(1664)),add(mload(20736),add(mload(20736),times(mload(20544),mload(20640))))))
            mstore(20896,scale(add(mload(6656),shl(170,1)),16140901060737761281))
            mstore(20928,times(add(add(mload(1600),mload(1696)),add(mload(20768),mload(20800))),mload(20896)))
            mstore(20960,add(mload(14304),times(mload(13984),mload(14720))))
            mstore(20992,add(mload(6432),mload(6464)))
            mstore(21024,add(add(mload(16000),add(mload(16160),mload(16160))),times(mload(6368),sub(add(mload(14016),shl(0,pad)),mload(1568)))))
            mstore(21056,add(add(mload(21024),times(mload(20992),sub(add(mload(19680),shl(0,pad)),mload(1568)))),times(mload(6496),sub(add(times(mload(20864),mload(20896)),shl(0,pad)),mload(1568)))))
            mstore(21088,sub(add(add(sub(add(mload(3296),shl(0,pad)),mload(1568)),times(mload(1568),mload(20960))),shl(0,pad)),times(mload(13984),mload(21056))))
            mstore(21120,add(add(mload(16544),add(mload(16640),mload(16640))),times(mload(6368),sub(add(mload(14112),shl(0,pad)),mload(1664)))))
            mstore(21152,times(mload(13984),add(mload(21120),times(mload(20992),sub(add(mload(20192),shl(0,pad)),mload(1664))))))
            mstore(21184,sub(add(add(sub(add(mload(3392),shl(0,pad)),mload(1664)),times(mload(1664),mload(20960))),shl(0,pad)),mload(21152)))
            mstore(21216,times(mload(6272),mload(13984)))
            mstore(21248,add(mload(6336),times(mload(4288),mload(4352))))
            mstore(21280,add(times(mload(21248),sub(add(mload(14016),shl(0,pad)),mload(2144))),times(mload(6400),sub(add(mload(19680),shl(0,pad)),mload(2144)))))
            mstore(21312,times(mload(13984),add(mload(21280),times(mload(6464),sub(add(mload(18560),shl(0,pad)),mload(2144))))))
            mstore(21344,sub(add(add(sub(add(mload(3840),shl(0,pad)),mload(2144)),times(mload(2144),mload(21216))),shl(0,pad)),mload(21312)))
            mstore(21376,add(times(mload(6336),sub(add(mload(14112),shl(0,pad)),mload(2240))),times(mload(6400),sub(add(mload(20192),shl(0,pad)),mload(2240)))))
            mstore(21408,sub(add(add(sub(add(mload(3936),shl(0,pad)),mload(2240)),times(mload(2240),mload(21216))),shl(0,pad)),times(mload(13984),mload(21376))))
            mstore(21440,sub(add(shl(170,1),shl(1,pad)),mload(20960)))
            mstore(21472,add(times(mload(21440),sub(add(mload(3488),shl(0,pad)),mload(1760))),times(mload(3488),mload(14304))))
            mstore(21504,times(mload(6240),mload(13984)))
            mstore(21536,times(mload(6208),mload(13984)))
            mstore(21568,times(mload(13984),add(mload(18816),times(mload(2080),times(mload(6432),mload(6656))))))
            mstore(21600,sub(add(add(mload(14016),times(mload(2048),sub(add(mload(14112),shl(1,pad)),mload(14016)))),shl(0,pad)),mload(1760)))
            mstore(21632,add(add(mload(16224),times(mload(6368),sub(add(mload(14048),shl(0,pad)),mload(1600)))),times(mload(20992),sub(add(mload(19712),shl(0,pad)),mload(1600)))))
            mstore(21664,times(mload(13984),add(mload(21632),times(mload(6496),sub(add(mload(20928),shl(0,pad)),mload(1600))))))
            mstore(21696,sub(add(add(sub(add(mload(3328),shl(0,pad)),mload(1600)),times(mload(1600),mload(20960))),shl(0,pad)),mload(21664)))
            mstore(21728,add(add(mload(16704),times(mload(6368),sub(add(mload(14144),shl(0,pad)),mload(1696)))),times(mload(20992),sub(add(mload(20224),shl(0,pad)),mload(1696)))))
            mstore(21760,sub(add(add(sub(add(mload(3424),shl(0,pad)),mload(1696)),times(mload(1696),mload(20960))),shl(0,pad)),times(mload(13984),mload(21728))))
            mstore(21792,add(times(mload(21248),sub(add(mload(14048),shl(0,pad)),mload(2176))),times(mload(6400),sub(add(mload(19712),shl(0,pad)),mload(2176)))))
            mstore(21824,times(mload(13984),add(mload(21792),times(mload(6464),sub(add(mload(18656),shl(0,pad)),mload(2176))))))
            mstore(21856,sub(add(add(sub(add(mload(3872),shl(0,pad)),mload(2176)),times(mload(2176),mload(21216))),shl(0,pad)),mload(21824)))
            mstore(21888,add(times(mload(6336),sub(add(mload(14144),shl(0,pad)),mload(2272))),times(mload(6400),sub(add(mload(20224),shl(0,pad)),mload(2272)))))
            mstore(21920,sub(add(add(sub(add(mload(3968),shl(0,pad)),mload(2272)),times(mload(2272),mload(21216))),shl(0,pad)),times(mload(13984),mload(21888))))
            mstore(21952,add(times(mload(21440),sub(add(mload(3520),shl(0,pad)),mload(1792))),times(mload(3520),mload(14304))))
            mstore(21984,times(sub(add(add(mload(17280),mload(17312)),shl(2,pad)),add(mload(18176),mload(18208))),mload(21536)))
            mstore(22016,sub(add(add(mload(14048),times(mload(2048),sub(add(mload(14144),shl(1,pad)),mload(14048)))),shl(0,pad)),mload(1792)))
            mstore(22048,add(add(mload(16256),times(mload(6368),sub(add(mload(14080),shl(0,pad)),mload(1632)))),times(mload(20992),sub(add(mload(19744),shl(0,pad)),mload(1632)))))
            mstore(22080,sub(add(times(add(add(mload(1632),mload(1728)),mload(20832)),mload(20896)),shl(0,pad)),mload(1632)))
            mstore(22112,sub(add(add(sub(add(mload(3360),shl(0,pad)),mload(1632)),times(mload(1632),mload(20960))),shl(0,pad)),times(mload(13984),add(mload(22048),times(mload(6496),mload(22080))))))
            mstore(22144,add(add(mload(16736),times(mload(6368),sub(add(mload(14176),shl(0,pad)),mload(1728)))),times(mload(20992),sub(add(mload(20256),shl(0,pad)),mload(1728)))))
            mstore(22176,sub(add(add(sub(add(mload(3456),shl(0,pad)),mload(1728)),times(mload(1728),mload(20960))),shl(0,pad)),times(mload(13984),mload(22144))))
            mstore(22208,add(times(mload(21248),sub(add(mload(14080),shl(0,pad)),mload(2208))),times(mload(6400),sub(add(mload(19744),shl(0,pad)),mload(2208)))))
            mstore(22240,times(mload(13984),add(mload(22208),times(mload(6464),sub(add(mload(18720),shl(0,pad)),mload(2208))))))
            mstore(22272,sub(add(add(sub(add(mload(3904),shl(0,pad)),mload(2208)),times(mload(2208),mload(21216))),shl(0,pad)),mload(22240)))
            mstore(22304,add(times(mload(6336),sub(add(mload(14176),shl(0,pad)),mload(2304))),times(mload(6400),sub(add(mload(20256),shl(0,pad)),mload(2304)))))
            mstore(22336,sub(add(add(sub(add(mload(4000),shl(0,pad)),mload(2304)),times(mload(2304),mload(21216))),shl(0,pad)),times(mload(13984),mload(22304))))
            mstore(22368,add(times(mload(21440),sub(add(mload(3552),shl(0,pad)),mload(1824))),times(mload(3552),mload(14304))))
            mstore(22400,sub(add(add(mload(14080),times(mload(2048),sub(add(mload(14176),shl(1,pad)),mload(14080)))),shl(0,pad)),mload(1824)))
            mstore(11008,times(mload(4096),sub(add(mload(1312),shl(0,pad)),mload(160))))
            mstore(11040,times(mload(13952),sub(add(mload(3040),shl(0,pad)),mload(1312))))
            mstore(11072,times(mload(4096),sub(add(mload(1344),shl(0,pad)),mload(192))))
            mstore(11104,times(mload(13952),sub(add(mload(3072),shl(0,pad)),mload(1344))))
            mstore(11136,times(mload(4096),sub(add(mload(1376),shl(0,pad)),mload(224))))
            mstore(11168,times(mload(13952),sub(add(mload(3104),shl(0,pad)),mload(1376))))
            mstore(11200,times(mload(4096),sub(add(mload(1408),shl(0,pad)),mload(256))))
            mstore(11232,times(mload(13952),sub(add(mload(3136),shl(0,pad)),mload(1408))))
            mstore(11264,times(mload(4096),sub(add(mload(1440),shl(0,pad)),mload(288))))
            mstore(11296,times(mload(13952),sub(add(mload(3168),shl(0,pad)),mload(1440))))
            mstore(11328,times(mload(4096),sub(add(mload(1472),shl(0,pad)),mload(320))))
            mstore(11360,times(mload(13952),sub(add(mload(3200),shl(0,pad)),mload(1472))))
            mstore(11392,mload(14208))
            mstore(11424,times(mload(1856),sub(add(shl(170,1),shl(0,pad)),mload(1856))))
            mstore(11456,mload(14336))
            mstore(11488,mload(14400))
            mstore(11520,times(mload(2368),times(mload(4416),mload(13984))))
            mstore(11552,times(mload(13984),sub(add(mload(14528),shl(0,pad)),times(mload(6304),mload(6784)))))
            mstore(11584,sub(add(sub(add(mload(3584),shl(0,pad)),mload(1888)),shl(0,pad)),times(mload(4192),mload(14560))))
            mstore(11616,sub(add(sub(add(mload(3616),shl(0,pad)),mload(1920)),shl(0,pad)),times(mload(4192),mload(14592))))
            mstore(11648,mload(14624))
            mstore(11680,mload(14656))
            mstore(11712,mload(14688))
            mstore(11744,times(mload(2048),sub(add(shl(170,1),shl(0,pad)),mload(2048))))
            mstore(11776,times(mload(14752),sub(add(mload(3744),shl(0,pad)),mload(2048))))
            mstore(11808,times(mload(2080),mload(14784)))
            mstore(11840,times(mload(14752),sub(add(mload(3776),shl(0,pad)),mload(2080))))
            mstore(11872,times(mload(2112),mload(14816)))
            mstore(11904,times(mload(14752),sub(add(mload(3808),shl(0,pad)),mload(2112))))
            mstore(11936,times(mload(2112),times(mload(4192),mload(6656))))
            mstore(11968,times(mload(14752),sub(add(mload(4032),shl(0,pad)),mload(2336))))
            mstore(12000,mload(15008))
            mstore(12032,times(mload(13984),sub(add(times(mload(4640),mload(14016)),shl(0,pad)),mload(4832))))
            mstore(12064,times(mload(13984),mload(15040)))
            mstore(12096,times(mload(15104),mload(15136)))
            mstore(12128,mload(15168))
            mstore(12160,times(mload(13984),sub(add(times(mload(4672),mload(14048)),shl(0,pad)),mload(4864))))
            mstore(12192,times(mload(13984),mload(15200)))
            mstore(12224,times(mload(15104),mload(15232)))
            mstore(12256,mload(15264))
            mstore(12288,times(mload(13984),sub(add(times(mload(4704),mload(14080)),shl(0,pad)),mload(4896))))
            mstore(12320,times(mload(13984),mload(15296)))
            mstore(12352,times(mload(15104),mload(15328)))
            mstore(12384,mload(15360))
            mstore(12416,times(mload(13984),sub(add(times(mload(4736),mload(14112)),shl(0,pad)),mload(4928))))
            mstore(12448,times(mload(13984),mload(15392)))
            mstore(12480,times(mload(15104),mload(15424)))
            mstore(12512,mload(15456))
            mstore(12544,times(mload(13984),sub(add(times(mload(4768),mload(14144)),shl(0,pad)),mload(4960))))
            mstore(12576,times(mload(13984),mload(15488)))
            mstore(12608,times(mload(15104),mload(15520)))
            mstore(12640,mload(15552))
            mstore(12672,times(mload(13984),sub(add(times(mload(4800),mload(14176)),shl(0,pad)),mload(4992))))
            mstore(12704,times(mload(13984),mload(15584)))
            mstore(12736,times(mload(15104),mload(15616)))
            mstore(12768,mload(15648))
            mstore(12800,mload(21088))
            mstore(12832,mload(21184))
            mstore(12864,mload(21344))
            mstore(12896,mload(21408))
            mstore(12928,add(mload(21472),times(mload(21504),sub(add(mload(3488),shl(0,pad)),mload(1568)))))
            mstore(12960,times(mload(18272),mload(21536)))
            mstore(12992,times(mload(21568),mload(21600)))
            mstore(13024,times(mload(21216),sub(add(mload(1568),shl(0,pad)),mload(1952))))
            mstore(13056,mload(21696))
            mstore(13088,mload(21760))
            mstore(13120,mload(21856))
            mstore(13152,mload(21920))
            mstore(13184,add(mload(21952),times(mload(21504),sub(add(mload(3520),shl(0,pad)),mload(1600)))))
            mstore(13216,mload(21984))
            mstore(13248,times(mload(21568),mload(22016)))
            mstore(13280,times(mload(21216),sub(add(mload(1600),shl(0,pad)),mload(1984))))
            mstore(13312,mload(22112))
            mstore(13344,mload(22176))
            mstore(13376,mload(22272))
            mstore(13408,mload(22336))
            mstore(13440,add(mload(22368),times(mload(21504),sub(add(mload(3552),shl(0,pad)),mload(1632)))))
            mstore(13472,times(sub(add(mload(17344),shl(2,pad)),mload(18240)),mload(21536)))
            mstore(13504,times(mload(21568),mload(22400)))
            mstore(13536,times(mload(21216),sub(add(mload(1632),shl(0,pad)),mload(2016))))
            alpha := expand(alpha)
            { let ptr := 13568
                // The leading residual starts Horner. Pairs of steps fit
                // without an intermediate reduction (less than 2^220).
                let x := shr(170,alpha)
                let y := and(shr(85,alpha),WIDE)
                let z := and(alpha,WIDE)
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

// Unmodified quotient8 from v0.5.0 QuorumPrecomputed.sol.
library QuorumQuotientV050 {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;

    // forgefmt: disable-start
    function quotient8(bytes calldata ood, uint256 start, uint256 zn) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            function step(q, x, y, z, k) -> v {
                let a := shr(128, q)
                let b := and(shr(64, q), MASK)
                let c := and(q, MASK)
                let u := mod(add(shr(128, k), add(mul(a, x), shl(1, add(mul(b, z), mul(c, y))))), P)
                let h := mod(add(and(shr(64, k), MASK), add(add(mul(a, y), mul(b, x)), shl(1, mul(c, z)))), P)
                let w := mod(add(and(k, MASK), add(add(mul(a, z), mul(b, y)), mul(c, x))), P)
                v := or(shl(128, u), or(shl(64, h), w))
            }
            let begin := add(ood.offset, mul(24, start))
            let x := shr(128, zn)
            let y := and(shr(64, zn), MASK)
            let z := and(zn, MASK)
            value := shr(64, calldataload(add(begin, 168)))
            for { let d := add(begin, 168) } gt(d, begin) {} {
                d := sub(d, 24)
                value := step(value, x, y, z, shr(64, calldataload(d)))
            }
            value := step(value, add(x, sub(P, 1)), y, z, 0)
        }
    }
    // forgefmt: disable-end
}
