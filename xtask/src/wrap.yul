            // The register file starts at 160. Offsets in bytes for current,
            // next, phase, periodic, sparse and constant columns respectively
            // are 160, 2592, 4000, 4128, 6656, 6848. Taps start at 10784.
            // Every RHS of minus is below 16P per lane, except a data
            // difference or a scaled triple sum (below 32P). Bias by 32P.
            function tripleTimes(d,l,h) {
                let a := mload(l)
                let b := mload(add(l,32))
                let c := mload(add(l,64))
                let x := mload(h)
                let y := mload(add(h,32))
                let z := mload(add(h,64))
                // Three diagonal and three mixed products. Each cross
                // term is biased by 2P to keep packed lanes independent.
                let ax := times(a,x)
                let by := times(b,y)
                let cz := times(c,z)
                let bias := shr(4,BIAS_32P)
                mstore(d,add(ax,shl(1,sub(add(bias,times(add(b,c),add(y,z))),add(by,cz)))))
                mstore(add(d,32),add(shl(1,cz),sub(add(bias,times(add(a,b),add(x,y))),add(ax,by))))
                mstore(add(d,64),add(by,sub(add(bias,times(add(a,c),add(x,z))),add(ax,cz))))
            }
            function combine(d,a,x,b,y) {
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(d,i),add(times(mload(add(a,i)),x),times(mload(add(b,i)),y)))
                }
            }
            function butterfly(d,l,h,r) {
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(d,i),sub(add(mload(add(l,i)),BIAS_32P),mload(add(h,i))))
                }
                tripleTimes(d,d,r)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(d,i),add(mload(add(d,i)),add(mload(add(l,i)),mload(add(h,i)))))
                }
            }
            function deepSum(d,weights) {
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    let v := 0
                    for {let j := 0} lt(j,192) {j := add(j,32)} {
                        v := add(v,times(mload(add(15104,j)),mload(add(add(weights,i),mul(3,j)))))
                    }
                    mstore(add(d,i),v)
                }
                mstore(15296, 0)
                for {let j := 0} lt(j,192) {j := add(j,96)} {
                    mstore(15328,times(mload(6080),mload(add(15136,j))))
                    mstore(15360,times(mload(6080),mload(add(15168,j))))
                    tripleTimes(15392,15296,add(weights,mul(3,j)))
                    for {let i := 0} lt(i,96) {i := add(i,32)} {
                        mstore(add(d,i),add(mload(add(d,i)),mload(add(15392,i))))
                    }
                }
            }
            function headers() {
                let one := shl(170,1)
                let t := mload(4096)
                let gate := times(t,mload(1504))
                let bit := mload(1856)
                for {let i := 0} lt(i,192) {i := add(i,32)} {
                    let j := add(11936,shl(1,i))
                    mstore(j,times(mload(4000),sub(add(mload(add(1312,i)),BIAS_32P),mload(add(160,i)))))
                    mstore(add(j,32),times(sub(add(one,BIAS_32P),t),sub(add(mload(add(2976,i)),BIAS_32P),mload(add(1312,i)))))
                    mstore(add(15104,i),sub(add(mload(add(2592,i)),BIAS_32P),times(mload(4192),mload(add(928,i)))))
                }
                let active := mload(1504)
                let index := mload(1536)
                mstore(12320,sub(add(sub(add(mload(3168),BIAS_32P),active),BIAS_32P),times(t,sub(add(mload(6656),BIAS_32P),times(mload(4128),active)))))
                mstore(12352,times(bit,sub(add(one,BIAS_32P),bit)))
                mstore(12384,add(sub(add(sub(add(mload(3200),BIAS_32P),index),BIAS_32P),times(gate,sub(add(times(mload(4288),bit),BIAS_32P),times(mload(4320),index)))),times(times(t,mload(4128)),index)))
                {
                    let id := mload(1888)
                    let x := mload(1920)
                    let lane := add(mload(2048),shl(1,add(mload(2080),shl(1,mload(2112)))))
                    mstore(12416,times(gate,sub(add(add(sub(add(times(mload(4320),index),BIAS_32P),times(sub(add(mload(4320),BIAS_32P),mload(6208)),id)),times(mload(6592),lane)),BIAS_32P),times(mload(6208),mload(6688)))))
                    mstore(12448,sub(add(sub(add(mload(3520),BIAS_32P),id),BIAS_32P),times(t,add(times(mload(4128),sub(add(mload(6688),BIAS_32P),id)),times(mload(6144),sub(add(index,BIAS_32P),id))))))
                    mstore(12480,sub(add(sub(add(mload(3552),BIAS_32P),x),BIAS_32P),times(t,add(sub(add(mload(6720),BIAS_32P),times(mload(4128),x)),times(mload(6624),sub(add(square(x),BIAS_32P),x))))))
                }
                {
                    let keep := sub(add(one,BIAS_32P),times(t,add(mload(6112),mload(6144))))
                    for {let i := 0} lt(i,96) {i := add(i,32)} {
                        let f := mload(add(1952,i))
                        mstore(add(12512,i),sub(add(sub(add(mload(add(3584,i)),BIAS_32P),f),BIAS_32P),times(t,sub(add(mload(add(6752,i)),BIAS_32P),times(mload(4128),f)))))
                        let v := mload(add(2048,i))
                        mstore(add(12608,shl(1,i)),times(v,sub(add(one,BIAS_32P),v)))
                        mstore(add(12640,shl(1,i)),times(keep,sub(add(mload(add(3680,i)),BIAS_32P),v)))
                    }
                    mstore(12800,times(times(t,mload(6560)),mload(2112)))
                    mstore(12832,times(keep,sub(add(mload(3968),BIAS_32P),mload(2336))))
                }
                {
                    let g := shl(170,0xfffffffeff000001)
                    let h := shl(170,0x1000000000000)
                    let u := add(g,times(mload(6560),sub(add(h,BIAS_32P),g)))
                    let v := add(h,times(mload(6560),sub(add(shl(170,0xffffffff00000000),BIAS_32P),h)))
                    let twist := times(times(add(one,times(mload(2048),sub(add(u,BIAS_32P),one))),add(one,times(mload(2080),sub(add(v,BIAS_32P),one)))),sub(add(one,BIAS_32P),shl(1,mload(2112))))
                    mstore(12864,times(times(gate,add(mload(6240),times(mload(6560),mload(6272)))),sub(add(times(mload(1920),mload(2336)),BIAS_32P),twist)))
                }
                for {let i := 0} lt(i,192) {i := add(i,32)} {
                    let j := add(12896,shl(2,i))
                    let v := mload(add(928,i))
                    mstore(j,times(gate,sub(add(times(mload(add(4544,i)),mload(add(15104,i))),BIAS_32P),mload(add(4736,i)))))
                    let h := mload(add(2784,i))
                    let l := mload(add(2592,i))
                    mstore(add(j,32),times(gate,add(times(mload(4160),sub(add(h,BIAS_32P),mul(iszero(i),one))),times(mload(4192),sub(add(h,BIAS_32P),mload(add(1120,i)))))))
                    let digest := add(v,times(sub(add(one,BIAS_32P),mload(4256)),mload(add(1312,i))))
                    mstore(add(j,64),times(times(gate,mload(4224)),sub(add(add(l,times(bit,sub(add(h,BIAS_32P),l))),BIAS_32P),digest)))
                    mstore(add(j,96),times(gate,sub(add(times(mload(4320),add(v,mload(add(1312,i)))),BIAS_32P),mload(add(4352,i)))))
                }
            }
            // Cubic DEEP relation. Each triple consists of three wide OOD values.
            function deep() {
                deepSum(15488,4928)
                deepSum(15584,5504)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    let x := mul(iszero(i),mload(1920))
                    mstore(add(15680,i),sub(add(x,BIAS_32P),mload(add(6848,i))))
                    mstore(add(15776,i),sub(add(x,BIAS_32P),mload(add(6944,i))))
                    mstore(add(15872,i),add(x,mload(add(7040,i))))
                    mstore(add(15968,i),sub(add(mload(add(1568,i)),BIAS_32P),mload(add(7136,i))))
                    mstore(add(16064,i),sub(add(mload(add(1664,i)),BIAS_32P),mload(add(7232,i))))
                }
                tripleTimes(15968,15968,15776)
                tripleTimes(16064,16064,15680)
                tripleTimes(16160,15680,15776)
                tripleTimes(16160,16160,3424)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(15968,i),add(mload(add(15968,i)),mload(add(16064,i))))
                }
                tripleTimes(15968,15872,15968)
            }
            function folds() {
                let one := shl(170,1)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    let beta := 0
                    for {let j := 0} lt(j,128) {j := add(j,32)} {
                        beta := add(beta,times(mload(add(add(7328,i),mul(j,3))),mload(add(6432,j))))
                    }
                    mstore(add(16256,i),times(beta,mload(2336)))
                }
                tripleTimes(16352,16256,16256)
                let short := mload(6560)
                let either := add(mload(6304),mload(6336))
                let g := shl(170,0xffffffff00)
                let h := shl(170,0xfffeffff00000001)
                let u := add(one,times(times(mload(6336),sub(add(one,BIAS_32P),short)),sub(add(h,BIAS_32P),one)))
                let v := add(g,times(add(short,mload(6368)),sub(add(h,BIAS_32P),g)))
                combine(16448,16256,times(u,either),16352,mload(6368))
                combine(16544,2144,add(mload(6304),mload(6368)),1568,mload(6336))
                combine(16640,2240,add(mload(6304),mload(6368)),1664,mload(6336))
                combine(16736,15104,either,1568,mload(6368))
                combine(16832,15200,either,1664,mload(6368))
                butterfly(16928,16544,16736,16448)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(16448,i),times(mload(add(16448,i)),v))
                }
                butterfly(17024,16640,16832,16448)
                tripleTimes(17120,2144,2144)
                combine(17216,16352,short,17120,sub(add(one,BIAS_32P),short))
                butterfly(17312,1568,1664,17216)
                let factor := scale(add(one,short),0xdfffffff20000001)
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    mstore(add(17312,i),times(mload(add(17312,i)),factor))
                }
            }
            function selected() -> w {
                let one := shl(170,1)
                let b := mload(2080)
                let h := mload(2112)
                let l := sub(add(one,BIAS_32P),b)
                let t := add(times(mload(6240),l),times(mload(6272),add(b,times(mload(6560),sub(add(one,BIAS_32P),shl(1,b))))))
                w := add(add(times(sub(add(one,BIAS_32P),h),t),times(h,add(times(mload(6304),l),times(mload(6336),b)))),times(times(mload(6560),mload(6336)),b))
            }
            function transition(i,gate,reset,j) {
                let a := mload(add(1568,i))
                let b := mload(add(1664,i))
                let x := mload(add(15104,i))
                let y := mload(add(15200,i))
                let f := mload(add(16928,i))
                let g := mload(add(17024,i))
                let ab := add(mload(6336),mload(6368))
                {
                    let da := add(mload(add(15488,i)),times(mload(6272),sub(add(x,BIAS_32P),a)))
                    da := add(da,add(times(ab,sub(add(f,BIAS_32P),a)),times(mload(6400),sub(add(mload(add(17312,i)),BIAS_32P),a))))
                    mstore(j,sub(add(add(sub(add(mload(add(3232,i)),BIAS_32P),a),times(reset,a)),BIAS_32P),times(gate,da)))
                    let db := add(mload(add(15584,i)),add(times(mload(6272),sub(add(y,BIAS_32P),b)),times(ab,sub(add(g,BIAS_32P),b))))
                    mstore(add(j,32),sub(add(add(sub(add(mload(add(3328,i)),BIAS_32P),b),times(reset,b)),BIAS_32P),times(gate,db)))
                }
                {
                    let first := mload(add(2144,i))
                    let second := mload(add(2240,i))
                    let clear := times(gate,mload(6176))
                    let dc := add(times(mload(6240),sub(add(x,BIAS_32P),first)),times(mload(6304),sub(add(f,BIAS_32P),first)))
                    dc := add(dc,times(mload(6368),sub(add(mload(add(16352,i)),BIAS_32P),first)))
                    mstore(add(j,64),sub(add(add(sub(add(mload(add(3776,i)),BIAS_32P),first),times(clear,first)),BIAS_32P),times(gate,dc)))
                    let dd := add(times(mload(6240),sub(add(y,BIAS_32P),second)),times(mload(6304),sub(add(g,BIAS_32P),second)))
                    mstore(add(j,96),sub(add(add(sub(add(mload(add(3872,i)),BIAS_32P),second),times(clear,second)),BIAS_32P),times(gate,dd)))
                }
            }
            function finish() {
                let gate := times(mload(4096),mload(1504))
                let clear := times(mload(4096),mload(4128))
                let next := times(gate,mload(6144))
                let reset := add(clear,add(next,times(gate,mload(6112))))
                let which := times(gate,selected())
                for {let i := 0} lt(i,96) {i := add(i,32)} {
                    let j := add(13664,shl(3,i))
                    transition(i,gate,reset,j)
                    let en := mload(add(3424,i))
                    let e := mload(add(1760,i))
                    let a := mload(add(1568,i))
                    let hold := times(sub(add(shl(170,1),BIAS_32P),reset),sub(add(en,BIAS_32P),e))
                    mstore(add(j,128),add(hold,add(times(clear,en),times(next,sub(add(en,BIAS_32P),a)))))
                    mstore(add(j,160),times(times(gate,mload(6112)),sub(add(mload(add(16160,i)),BIAS_32P),mload(add(15968,i)))))
                    let lo := mload(add(15104,i))
                    let value := add(lo,times(mload(2048),sub(add(mload(add(15200,i)),BIAS_32P),reduce(lo))))
                    mstore(add(j,192),times(which,sub(add(value,BIAS_32P),e)))
                    mstore(add(j,224),times(times(gate,mload(6176)),sub(add(a,BIAS_32P),mload(add(1952,i)))))
                }
            }
            headers()
            deep()
            folds()
            finish()
