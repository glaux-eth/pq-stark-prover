use super::*;
#[path = "../common/mod.rs"]
mod common;
use common::{hex, kats};

#[test]
fn archived_intermediates() {
    for kat in kats() {
        let mut counts = Counts::default();
        let mut h = codec::decode_pk(&kat.pk).unwrap();
        poly::forward(&mut h, &mut counts);
        let c = shake::hash_to_point(&kat.sig[1..41], &kat.msg, &mut counts);
        let s2 = codec::decode_sig(&kat.sig, &mut counts).unwrap();
        let mut packed = Vec::new();
        for x in h.into_iter().chain(c) {
            packed.extend((x as u16).to_be_bytes());
        }
        for x in s2 {
            packed.extend((x as i16).to_be_bytes());
        }
        let mut digest = [0; 32];
        shake256(&packed, &mut digest);
        assert_eq!(digest.as_slice(), kat.fingerprint);
        assert_eq!((counts.draws, counts.payload_bits), (kat.draws, kat.bits));
        assert!(kat.norm <= NORM_BOUND);
    }
}

#[test]
fn signed_extremes() {
    let sig = hex(include_str!("../vectors/coefficient.txt").trim());
    let s2 = codec::decode_sig(&sig, &mut Counts::default()).unwrap();
    assert_eq!(&s2[..2], &[2047, -2047]);
    assert_eq!(s2.iter().map(|x| x * x).sum::<i32>(), 8_380_418);
}

#[test]
fn rejection_stream_and_threshold() {
    let data = hex(include_str!("../vectors/sampler.txt").trim());
    let mut draws = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
    let mut counts = Counts::default();
    let point = shake::sample(|| draws.next().unwrap(), &mut counts);
    assert_eq!(counts.draws, 613);
    assert_eq!(draws.next(), None);
    assert_eq!(point[0], Q - 1);
    assert_eq!(point[1..], [0; N - 1]);

    let mut edge = [61_445, 61_444, 12_289].into_iter();
    let mut counts = Counts::default();
    let point = shake::sample(|| edge.next().unwrap_or(1), &mut counts);
    assert_eq!(&point[..3], &[Q - 1, 0, 1]);
    assert_eq!(counts.draws, 513);
}

#[test]
fn center_transitions() {
    assert_eq!([0, 6144, 6145, 12288].map(center), [0, 6144, -6144, -1]);
}

#[test]
fn exact_norm_threshold() {
    let mut c = [0; N];
    c[..5].copy_from_slice(&[5833, 104, 4, 2, 1]);
    let mut counts = Counts::default();
    check_norm(&c, &[0; N], &[0; N], &mut counts).unwrap();
    assert_eq!(counts.squared_norm, NORM_BOUND);
    c[5] = 1;
    assert_eq!(
        check_norm(&c, &[0; N], &[0; N], &mut counts),
        Err(FalconError::NormExceeded {
            squared_norm: NORM_BOUND + 1
        })
    );
}

#[test]
fn norm_does_not_wrap() {
    let mut counts = Counts::default();
    let expected = 512u64 * (6144 * 6144 + 2047 * 2047);
    assert_eq!(
        check_norm(&[6144; N], &[0; N], &[-2047; N], &mut counts),
        Err(FalconError::NormExceeded {
            squared_norm: expected
        })
    );
}

#[test]
fn negacyclic_schoolbook() {
    let h = std::array::from_fn(|i| (i as u32 * 7153 + 11) % Q);
    let s = std::array::from_fn(|i| (i as i32 * 313) % 4095 - 2047);
    let mut expected = [0i64; N];
    for (i, &x) in h.iter().enumerate() {
        for (j, &y) in s.iter().enumerate() {
            let term = i64::from(x) * i64::from(y);
            expected[(i + j) % N] += if i + j < N { term } else { -term };
        }
    }
    assert_eq!(
        poly::multiply(h, &s, &mut Counts::default()),
        expected.map(|x| x.rem_euclid(i64::from(Q)) as u32)
    );
}
