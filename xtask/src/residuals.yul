                // The leading residual starts Horner. Pairs of steps fit
                // without an intermediate reduction (less than 2^220).
                let x := shr(170,alpha)
                let y := and(shr(85,alpha),WIDE)
                let z := and(alpha,WIDE)
                let a := 0
                let b := 0
                let c := 0
                if and(sub(ptr,10784),32) {
                    ptr := sub(ptr,32)
                    let v := mload(ptr)
                    a := shr(170,v)
                    b := and(shr(85,v),WIDE)
                    c := and(v,WIDE)
                }
                for {} gt(ptr,10784) {} {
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
