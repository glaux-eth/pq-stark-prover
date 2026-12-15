//! Width-eight Goldilocks Poseidon2. Constants and test vector from
//! Plonky3/Plonky3@4faefa94a1b58c5693e7f1151034e23cd1d4cec6 (MIT or Apache-2.0).
use pq_field::{Fp, TWO_ADIC_GENERATORS};
/// Keccak-256 of the nine periodic coefficient lists, in lane order.
pub const CONSTANTS_DIGEST: [u8; 32] = [
    0x3, 0x4e, 0x21, 0xc8, 0x50, 0x30, 0x89, 0x59, 0x70, 0xf9, 0xaa, 0x68, 0x74, 0x1b, 0x1b, 0xc4,
    0x98, 0xb9, 0x9d, 0x39, 0x9, 0x6b, 0x36, 0x75, 0xef, 0x4d, 0x2a, 0x1f, 0xd1, 0xa1, 0xc6, 0xe6,
];
pub fn interpolate<const N: usize>(rows: [u64; N], values: [u64; N]) -> [Fp; N] {
    let points = rows.map(|i| TWO_ADIC_GENERATORS[32].pow(i << 27));
    let mut coeffs = [Fp::ZERO; N];
    for (x, y) in points.into_iter().zip(values) {
        let mut basis = [Fp::ZERO; N];
        basis[0] = Fp::ONE;
        let mut denom = Fp::ONE;
        for z in points {
            if x == z {
                continue;
            }
            denom *= x - z;
            for i in (1..N).rev() {
                basis[i] = basis[i - 1] - z * basis[i];
            }
            basis[0] *= -z;
        }
        let scale = Fp::from_canonical_checked(y).unwrap() * denom.inv().unwrap();
        for (c, b) in coeffs.iter_mut().zip(basis) {
            *c += b * scale;
        }
    }
    coeffs
}

pub const DIAG: [u64; 8] = [
    0xFFFFFFFEFFFFFFFF,
    0x0000000000000001,
    0x0000000000000002,
    0x7FFFFFFF80000001,
    0x0000000000000003,
    0x7FFFFFFF80000000,
    0xFFFFFFFEFFFFFFFE,
    0xFFFFFFFEFFFFFFFD,
];
pub const FULL: [[u64; 8]; 8] = [
    [
        0xDD5743E7F2A5A5D9,
        0xCB3A864E58ADA44B,
        0xFFA2449ED32F8CDC,
        0x42025F65D6BD13EE,
        0x7889175E25506323,
        0x34B98BB03D24B737,
        0xBDCC535ECC4FAA2A,
        0x5B20AD869FC0D033,
    ],
    [
        0xF1DDA5B9259DFCB4,
        0x27515210BE112D59,
        0x4227D1718C766C3F,
        0x26D333161A5BD794,
        0x49B938957BF4B026,
        0x4A56B5938B213669,
        0x1120426B48C8353D,
        0x6B323C3F10A56CAD,
    ],
    [
        0xCE57D6245DDCA6B2,
        0xB1FC8D402BBA1EB1,
        0xB5C5096CA959BD04,
        0x6DB55CD306D31F7F,
        0xC49D293A81CB9641,
        0x1CE55A4FE979719F,
        0xA92E60A9D178A4D1,
        0x002CC64973BCFD8C,
    ],
    [
        0xCEA721CCE82FB11B,
        0xE5B55EB8098ECE81,
        0x4E30525C6F1DDD66,
        0x43C6702827070987,
        0xACA68430A7B5762A,
        0x3674238634DF9C93,
        0x88CEE1C825E33433,
        0xDE99AE8D74B57176,
    ],
    [
        0x014EF1197D341346,
        0x9725E20825D07394,
        0xFDB25AEF2C5BAE3B,
        0xBE5402DC598C971E,
        0x93A5711F04CDCA3D,
        0xC45A9A5B2F8FB97B,
        0xFE8946A924933545,
        0x2AF997A27369091C,
    ],
    [
        0xAA62C88E0B294011,
        0x058EB9D810CE9F74,
        0xB3CB23ECED349AE4,
        0xA3648177A77B4A84,
        0x43153D905992D95D,
        0xF4E2A97CDA44AA4B,
        0x5BAA2702B908682F,
        0x082923BDF4F750D1,
    ],
    [
        0x98AE09A325893803,
        0xF8A6475077968838,
        0xCEB0735BF00B2C5F,
        0x0A1A5D953888E072,
        0x2FCB190489F94475,
        0xB5BE06270DEC69FC,
        0x739CB934B09ACF8B,
        0x537750B75EC7F25B,
    ],
    [
        0xE9DD318BAE1F3961,
        0xF7462137299EFE1A,
        0xB1F6B8EEE9ADB940,
        0xBDEBCC8A809DFE6B,
        0x40FC1F791B178113,
        0x3AC1C3362D014864,
        0x9A016184BDB8AEBA,
        0x95F2394459FBC25E,
    ],
];
pub const PARTIAL: [u64; 22] = [
    0x488897D85FF51F56,
    0x1140737CCB162218,
    0xA7EEB9215866ED35,
    0x9BD2976FEE49FCC9,
    0xC0C8F0DE580A3FCC,
    0x4FB2DAE6EE8FC793,
    0x343A89F35F37395B,
    0x223B525A77CA72C8,
    0x56CCB62574AAA918,
    0xC4D507D8027AF9ED,
    0xA080673CF0B7E95C,
    0xF0184884EB70DCF8,
    0x044F10B0CB3D5C69,
    0xE9E3F7993938F186,
    0x1B761C80E772F459,
    0x606CEC607A1B5FAC,
    0x14A0C2E1D45F03CD,
    0x4EACE8855398574F,
    0xF905CA7103EFF3E6,
    0xF8C8F8D20862C059,
    0xB524FE8BDD678E5A,
    0xFBB7865901A1EC41,
];
#[inline]
pub(crate) fn sbox(x: Fp) -> Fp {
    let x2 = x.square();
    x2.square() * (x2 * x)
}

#[inline]
pub(crate) fn block([a, b, c, d]: [u128; 4]) -> [u128; 4] {
    let sum = (a + b) + (c + d);
    [
        sum + a + b + b,
        sum + b + c + c,
        sum + c + d + d,
        sum + d + a + a,
    ]
}

#[inline]
fn external(s: &mut [Fp; 8]) {
    // Each output is a positive linear combination with coefficient sum 21.
    let wide = s.map(|x| u128::from(x.as_u64()));
    let lo = block(wide[..4].try_into().unwrap());
    let hi = block(wide[4..].try_into().unwrap());
    for i in 0..4 {
        let sum = lo[i] + hi[i];
        s[i] = Fp::from_u128_reduced(lo[i] + sum);
        s[i + 4] = Fp::from_u128_reduced(hi[i] + sum);
    }
}

fn full_rounds(s: &mut [Fp; 8], rounds: &[[u64; 8]]) {
    for round in rounds {
        for (x, &c) in s.iter_mut().zip(round) {
            *x = sbox(*x + Fp::from_canonical_checked(c).unwrap());
        }
        external(s);
    }
}

pub fn permute(mut s: [Fp; 8]) -> [Fp; 8] {
    external(&mut s);
    full_rounds(&mut s, &FULL[..4]);
    for c in PARTIAL {
        s[0] = sbox(s[0] + Fp::from_canonical_checked(c).unwrap());
        // Even (P - 1)^2 + 8(P - 1) fits in a u128.
        let total: u128 = s.iter().map(|x| u128::from(x.as_u64())).sum();
        for (x, d) in s.iter_mut().zip(DIAG) {
            *x = Fp::from_u128_reduced(total + u128::from(d) * u128::from(x.as_u64()));
        }
    }
    full_rounds(&mut s, &FULL[4..]);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn plonky3() {
        let input = core::array::from_fn(|i| Fp::from(i as u32));
        assert_eq!(
            permute(input).map(Fp::as_u64),
            [
                0x020CF04A1B214D14,
                0x84E14AAAEACAED25,
                0x1AE0F640E81C7457,
                0xA4D204CBAEB0D8A5,
                0x0CF637B627B3A7FF,
                0x788D304D948B486B,
                0x7327133EA1949AF4,
                0xF415ABB924DA395B
            ]
        );
    }

    #[test]
    fn constants_digest() {
        let mut table = Vec::new();
        for j in 0..8 {
            let poly = interpolate([1, 2, 3, 4, 27, 28, 29, 30], FULL.map(|r| r[j]));
            table.extend(poly.into_iter().flat_map(Fp::to_be_bytes));
        }
        let poly = interpolate(core::array::from_fn(|i| 5 + i as u64), PARTIAL);
        table.extend(poly.into_iter().flat_map(Fp::to_be_bytes));
        assert_eq!(crate::keccak256(&table), CONSTANTS_DIGEST);
        assert_eq!(
            crate::hex(&CONSTANTS_DIGEST),
            "034e21c85030895970f9aa68741b1bc498b99d39096b3675ef4d2a1fd1a1c6e6"
        );
    }
}
