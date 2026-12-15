use super::{HEAD, hex};
use pq_field::{Fp, Fp3, P};
use pq_hash::{K384, K384Tag, K384Transcript, StarkHasher, Transcript, poseidon2_w12 as w12};
use std::{fmt::Write, fs};

pub fn generate() {
    let args: Vec<_> = std::env::args().skip(2).collect();
    let check = args == ["--check"];
    assert!(
        check || args.is_empty(),
        "expected precomputed-v2 [--check]"
    );
    let mut sol = format!("{HEAD}library V2Vectors {{\n    // forgefmt: disable-start\n");
    let max = Fp::from_canonical_checked(P - 1).unwrap();
    let mixed = Fp3([max, Fp::from(7), Fp::from(0x12345678)]);
    let large = Fp3([Fp::from(0xaabbccdd), max, -Fp::from(5)]);
    sol.push_str("    // Each row contains a, b, sum, difference, product, a*b0, square and inverse.\n    bytes internal constant FIELD =\n");
    for (a, b) in [
        (Fp3::ZERO, Fp3::ONE),
        (Fp3::ONE, mixed),
        (Fp3([max; 3]), Fp3([max; 3])),
        (mixed, large),
        (large, mixed),
    ] {
        for v in [
            a,
            b,
            a + b,
            a - b,
            a * b,
            a.mul_base(b.0[0]),
            a.square(),
            a.inv().unwrap_or(Fp3::ZERO),
        ] {
            writeln!(sol, "        hex\"{}\"", hex(&v.to_be_192())).unwrap();
        }
    }
    sol.pop();
    sol.push_str(";\n");
    let row = [1, 2, 3, 4, 5, 6].map(Fp::from);
    let leaf = K384::hash_leaf(&row);
    let short = K384::hash(K384Tag::Leaf, b"abc");
    let multi: Vec<_> = (0..192u8).collect();
    let mut t = K384Transcript::init(b"test");
    let init = t.state();
    t.absorb_bytes(b"abc");
    let absorb = t.state();
    t.absorb_fp(max);
    let fp = t.state();
    t.absorb_fp3(mixed);
    let fp3 = t.state();
    t.absorb_fp_slice(&row);
    let fp_slice = t.state();
    t.absorb_fp3_slice(&[Fp3([row[0], row[1], row[2]]), Fp3([row[3], row[4], row[5]])]);
    let fp3_slice = t.state();
    let x = t.squeeze_fp3();
    let squeezed = t.state();
    t.absorb_digest(leaf);
    let draw = t.squeeze_bits(19);
    for (name, d) in [
        ("EMPTY", K384::hash(K384Tag::Leaf, &[])),
        ("SHORT", short),
        ("MULTI", K384::hash(K384Tag::PublicInputs, &multi)),
        ("LEAF", leaf),
        ("PAIR", K384::hash_pair(leaf, short)),
        ("INIT", init),
        ("ABSORB", absorb),
        ("ABSORB_FP", fp),
        ("ABSORB_FP3", fp3),
        ("ABSORB_FP_SLICE", fp_slice),
        ("ABSORB_FP3_SLICE", fp3_slice),
        ("SQUEEZED", squeezed),
        ("QUERY", t.state()),
    ] {
        writeln!(sol,"    bytes32 internal constant {name}_HI = 0x{};\n    uint128 internal constant {name}_LO = 0x{};",hex(&d[..32]),hex(&d[32..])).unwrap();
    }
    writeln!(sol,"    uint192 internal constant CHALLENGE = 0x{};\n    uint32 internal constant DRAW = {draw};",hex(&x.to_be_192())).unwrap();
    let nonce = t.grind(8);
    writeln!(sol, "    uint64 internal constant NONCE = {nonce};").unwrap();
    let constants = sha256(&w12::constant_bytes());
    assert_eq!(constants, w12::CONSTANTS_SHA256);
    writeln!(
        sol,
        "    bytes32 internal constant W12_SHA256 = 0x{};",
        hex(&constants)
    )
    .unwrap();
    let mut state = core::array::from_fn(|i| Fp::from(i as u32));
    w12::permute(&mut state);
    for (name, values) in [
        ("PERMUTE", state.as_slice()),
        ("LEAF", &w12::Poseidon2W12Sponge::hash(&row)),
        ("PAIR", &w12::compress_p2w12(row, [Fp::ONE; 6])),
    ] {
        let bytes: Vec<_> = values.iter().flat_map(|x| x.to_be_bytes()).collect();
        writeln!(
            sol,
            "    bytes internal constant W12_{name} = hex\"{}\";",
            hex(&bytes)
        )
        .unwrap();
    }
    sol.push_str("    // forgefmt: disable-end\n}\n");
    let file = "contracts/test/generated/V2Vectors.sol";
    if check {
        assert_eq!(fs::read_to_string(file).unwrap(), sol, "stale {file}");
    } else {
        fs::create_dir_all("contracts/test/generated").unwrap();
        fs::write(file, sol).unwrap();
    }
    println!("{file} W12 SHA-256 {}", hex(&constants));
}

// FIPS 180-4, used only to pin the imported round tables.
fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut data = input.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend((input.len() as u64 * 8).to_be_bytes());
    for block in data.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (dst, &v) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(v);
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            w[i] = w[i - 16]
                .wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
                .wrapping_add(w[i - 7])
                .wrapping_add(y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10));
        }
        let mut v = state;
        for (k, x) in K.into_iter().zip(w) {
            let [a, b, c, d, e, f, g, h] = v;
            let t = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(k)
                .wrapping_add(x);
            let u = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
        }
        for (h, x) in state.iter_mut().zip(v) {
            *h = h.wrapping_add(x);
        }
    }
    state
        .map(u32::to_be_bytes)
        .as_flattened()
        .try_into()
        .unwrap()
}
