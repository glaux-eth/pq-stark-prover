#![forbid(unsafe_code)]
mod common;
use common::{hex, kats};
use falcon_512::{stark_cost::*, *};

#[test]
fn round3_padded_known_answers() {
    let rows = kats();
    assert_eq!(rows.len(), 16);
    for (i, v) in rows.iter().enumerate() {
        assert_eq!(v.msg.len(), 32);
        assert_eq!(verify_padded(&v.pk, &v.msg, &v.sig), Ok(()), "row {i}");
    }
}

#[test]
fn real_quorum_and_sponge_vectors() {
    let mut rows = include_str!("vectors/real-quorum-vectors.txt").lines();
    let keys: [Vec<u8>; 3] = std::array::from_fn(|_| hex(rows.next().unwrap()));
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.len(), PK_LEN);
        assert!(!keys[..i].contains(key));
        println!(
            "key {i}: {} nonzero bytes",
            key.iter().filter(|&&b| b != 0).count()
        );
    }
    assert_eq!(rows.clone().count(), 18);
    for (i, row) in rows.enumerate() {
        let mut fields = row.split_whitespace();
        let member: usize = fields.next().unwrap().parse().unwrap();
        let mut field = || hex(fields.next().unwrap().strip_prefix("0x").unwrap());
        let msg = field();
        let sig = field();
        assert!(fields.next().is_none());
        if i < 9 {
            assert_eq!(msg.len(), 32);
        }
        let counts = verify_counted(&keys[member], &msg, &sig).unwrap();
        println!(
            "signature {i}: norm² {}, {} permutations",
            counts.squared_norm, counts.permutations
        );
        assert!(verify_padded(&keys[(member + 1) % 3], &msg, &sig).is_err());
    }
}

#[test]
fn signed_wire_norm_boundaries() {
    let rows = kats();
    let mut norms = Vec::new();
    for line in include_str!("vectors/norm.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let v = &rows[fields[0].parse::<usize>().unwrap()];
        let norm: u64 = fields[2].parse().unwrap();
        let result = verify_counted(&v.pk, &v.msg, &hex(fields[1]));
        match fields[3] {
            "1" => assert_eq!(result.unwrap().squared_norm, norm),
            "0" => assert_eq!(
                result,
                Err(FalconError::NormExceeded { squared_norm: norm })
            ),
            _ => panic!("invalid outcome"),
        }
        norms.push(norm);
    }
    assert_eq!(norms, [34_034_726, 34_034_727]);
}

#[test]
fn input_lengths() {
    let v = kats().remove(0);
    let mut pk = v.pk.clone();
    let mut sig = v.sig.clone();
    pk.push(0);
    sig.push(0);
    for n in [0, 1, PK_LEN - 1, PK_LEN + 1] {
        assert_eq!(
            verify_padded(&pk[..n], &v.msg, &v.sig),
            Err(FalconError::PublicEncoding)
        );
    }
    for n in [0, 1, 40, 41, SIG_LEN - 1, SIG_LEN + 1] {
        assert_eq!(
            verify_padded(&v.pk, &v.msg, &sig[..n]),
            Err(FalconError::SignatureEncoding)
        );
    }
}

#[test]
fn public_encoding() {
    let mut v = kats().remove(0);
    v.pk[0] = 0x0a;
    assert_eq!(
        verify_padded(&v.pk, &v.msg, &v.sig),
        Err(FalconError::PublicEncoding)
    );
    v.pk[0] = 0x09;
    for coefficient in [Q, Q + 1, 16_383] {
        v.pk[1..3].copy_from_slice(&((coefficient as u16) << 2).to_be_bytes());
        assert_eq!(
            verify_padded(&v.pk, &v.msg, &v.sig),
            Err(FalconError::PublicEncoding)
        );
    }
}

#[test]
fn signature_header_and_padding() {
    let v = kats().remove(0);
    let mut sig = v.sig.clone();
    sig[0] ^= 0x60;
    assert_eq!(sig[0], 0x59);
    assert_eq!(
        verify_padded(&v.pk, &v.msg, &sig),
        Err(FalconError::SignatureEncoding)
    );
    // Include unused bits in the last partial byte and the last whole byte.
    for bit in v.bits..(SIG_LEN - 41) * 8 {
        let mut sig = v.sig.clone();
        sig[41 + bit / 8] |= 0x80 >> (bit % 8);
        assert_eq!(
            verify_padded(&v.pk, &v.msg, &sig),
            Err(FalconError::SignatureEncoding)
        );
    }
}

#[test]
fn negative_zero_in_valid_signature() {
    // Row 1, coefficient 199 is zero. Only its sign bit changes.
    let mut v = kats().remove(1);
    let bit = 1899;
    v.sig[41 + bit / 8] ^= 0x80 >> (bit % 8);
    assert_eq!(
        verify_padded(&v.pk, &v.msg, &v.sig),
        Err(FalconError::SignatureEncoding)
    );
}

#[test]
fn noncanonical_rice_codes() {
    let v = kats().remove(0);
    for prefix in [[0, 0, 0, 0x80], [0, 0, 0, 0]] {
        let mut sig = v.sig.clone();
        sig[41..41 + prefix.len()].copy_from_slice(&prefix);
        assert_eq!(
            verify_padded(&v.pk, &v.msg, &sig),
            Err(FalconError::SignatureEncoding)
        );
    }
    // A stream of legal 10-bit words runs out of bits before coefficient 512.
    let mut sig = v.sig.clone();
    sig[41..].fill(0);
    for bit in (9..5000).step_by(10) {
        sig[41 + bit / 8] |= 0x80 >> (bit % 8);
    }
    assert_eq!(
        verify_padded(&v.pk, &v.msg, &sig),
        Err(FalconError::SignatureEncoding)
    );
}

#[test]
fn transcript_and_polynomial_binding() {
    let v = kats().remove(0);
    let mut wrong_msg = v.msg.clone();
    wrong_msg[31] ^= 1;
    let mut wrong_sig = v.sig.clone();
    wrong_sig[1] ^= 1;
    let mut wrong_pk = v.pk.clone();
    wrong_pk[PK_LEN - 1] ^= 1;
    for (pk, msg, sig) in [
        (&v.pk, &wrong_msg, &v.sig),
        (&v.pk, &v.msg, &wrong_sig),
        (&wrong_pk, &v.msg, &v.sig),
    ] {
        assert!(matches!(
            verify_padded(pk, msg, sig),
            Err(FalconError::NormExceeded { .. })
        ));
    }
}

#[test]
fn shake256_rate_boundaries() {
    for (n, expected) in [
        (
            0,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            135,
            "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade0",
        ),
        (
            136,
            "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a",
        ),
        (
            137,
            "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcb",
        ),
        (
            272,
            "8379a36d10791291fbc946794bf8009519fd0b2ff6c0bd99a2b014e8422abef0",
        ),
    ] {
        let mut out = [0; 32];
        shake256(&(0..n).map(|i| i as u8).collect::<Vec<_>>(), &mut out);
        assert_eq!(out.as_slice(), hex(expected));
    }
}

#[test]
fn archived_tenth_shake_block() {
    let (input, block) = include_str!("vectors/shake.txt")
        .trim()
        .split_once(' ')
        .unwrap();
    let mut out = [0; 1360];
    shake256(&hex(input), &mut out);
    assert_eq!(&out[1224..], hex(block));
}

#[test]
fn exact_work_and_trace_projection() {
    let mut eight = 0;
    let mut active = Vec::new();
    for v in kats() {
        let counts = verify_counted(&v.pk, &v.msg, &v.sig).unwrap();
        assert_eq!(
            counts,
            Counts {
                permutations: v.draws.div_ceil(68),
                draws: v.draws,
                payload_bits: v.bits,
                forward_butterflies: 4608,
                inverse_butterflies: 2304,
                pointwise_products: 512,
                inverse_scales: 512,
                s1_ranges: 512,
                s2_ranges: 512,
                squares: 1024,
                accumulations: 1024,
                squared_norm: v.norm,
            }
        );
        eight += usize::from(counts.permutations == 8);
        let layout = counts.estimate();
        assert_eq!(
            (layout.ring, layout.norm, layout.geometry.rows),
            (992, 65, 4096)
        );
        assert_eq!(layout.geometry.constraint_slots(), 4096 * 5796);
        active.push(layout.active);
    }
    assert_eq!(eight, 4);
    assert_eq!(
        active,
        [
            2374, 2400, 2400, 2404, 2404, 2367, 2370, 2405, 2369, 2406, 2403, 2398, 2400, 2406,
            2405, 2415
        ]
    );
}

#[test]
fn strict_gas_crossover() {
    for (raw, t) in [(SHAKE, 4), (KECCAK, 9), (RAW_SLH, 5), (RAW_LEAN, 19)] {
        assert_eq!(raw.break_even(), t);
        assert!(21_000 + (t - 1) * raw.marginal_gas() <= QUORUM_GAS);
        assert!(21_000 + t * raw.marginal_gas() > QUORUM_GAS);
    }
}
