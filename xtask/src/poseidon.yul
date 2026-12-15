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
                    let total := reduce(@SUM@)
@DIAG@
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
