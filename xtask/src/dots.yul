    function rows(uint256 src,uint256[3] memory t) internal pure returns(uint256 cur,uint256 nxt) {
        assembly ("memory-safe") {
            function plus(u,v) -> r {
                r:=or(shl(128,mod(add(shr(128,u),shr(128,v)),P)),or(shl(64,mod(add(and(shr(64,u),MASK),and(shr(64,v),MASK)),P)),mod(add(and(u,MASK),and(v,MASK)),P)))
            }
            function times(u,v) -> r {
                let a:=shr(128,u)
                let b:=and(shr(64,u),MASK)
                let c:=and(u,MASK)
                let x:=shr(128,v)
                let y:=and(shr(64,v),MASK)
                let z:=and(v,MASK)
                r:=or(shl(128,mod(add(mul(a,x),shl(1,add(mul(b,z),mul(c,y)))),P)),or(shl(64,mod(add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z))),P)),mod(add(add(mul(a,z),mul(b,y)),mul(c,x)),P)))
            }
@RUNS@
        }
    }

    function publicRlc(bytes memory pairs,uint256 beta) internal pure returns(uint256 value) {
        assembly ("memory-safe") {
            function step(a,b,c,x,y,z) -> u,v,w {
                u:=mod(add(mul(a,x),shl(1,add(mul(b,z),mul(c,y)))),P)
                v:=mod(add(add(mul(a,y),mul(b,x)),shl(1,mul(c,z))),P)
                w:=mod(add(add(mul(a,z),mul(b,y)),mul(c,x)),P)
            }
            function powers(dst,q) -> x,y,z {
                x:=1
                let a:=shr(128,q)
                let b:=and(shr(64,q),MASK)
                let c:=and(q,MASK)
                for {let i:=add(dst,3072)} gt(i,dst) {} {
                    i:=sub(i,96)
                    mstore(i,x)
                    mstore(add(i,32),y)
                    mstore(add(i,64),z)
                    x,y,z:=step(x,y,z,a,b,c)
                }
            }
            // Reuse the first half of the 192 scratch words after FRI.
            // Fixed addresses avoid three pointer additions per public word.
            function blockSum(src) -> a,b,c {
@PUBLIC@
            }
            if lt(pairs,6304) {revert(0,0)}
            let x,y,z:=powers(160,beta)
            let a:=0
            let b:=0
            let c:=0
            let start:=add(pairs,32)
            for {let end:=add(start,mload(pairs))} lt(start,end) {start:=add(start,256)} {
                a,b,c:=step(a,b,c,x,y,z)
                let u,v,h:=blockSum(start)
                a:=mod(add(a,u),P)
                b:=mod(add(b,v),P)
                c:=mod(add(c,h),P)
            }
            value:=or(shl(128,a),or(shl(64,b),c))
        }
    }

    function horner(uint256 x) internal pure returns(uint256 value) {
        assembly ("memory-safe") {
            // At most (P-1)^4 + (P-1)^3 + (P-1)^2 + (P-1) < 2^256.
@HORNER@
            value:=or(shl(128,a),or(shl(64,b),c))
        }
    }
