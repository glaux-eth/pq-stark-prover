use super::*;

#[test]
fn packed_counts_match_unpacked_model() {
    for cap in [Cap::One, Cap::Two] {
        for slots in 1..=129 {
            let mut bitmap = Bitmap::new(slots, cap);
            let mut counts = vec![0; slots];
            let mut state = slots as u32;
            for _ in 0..slots * 8 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let i = (state as usize) % slots;
                assert_eq!(bitmap.count(i), counts[i]);
                if counts[i] < cap as u8 {
                    counts[i] += 1;
                    bitmap.increment(i);
                }
                assert_eq!(bitmap.used, counts.iter().filter(|&&c| c != 0).count());
            }
            for (i, expected) in counts.into_iter().enumerate() {
                assert_eq!(bitmap.count(i), expected);
            }
            assert_eq!(bitmap.data.len(), (slots * cap as usize).div_ceil(8));
        }
    }
}

#[test]
fn every_supported_partition_covers_the_domain_exactly_once() {
    for (profile, max_power) in [(Profile::Standard, 6), (Profile::Automated, 16)] {
        for power in 0..=max_power {
            let replicas = 1 << power;
            let layout = Layout::new(profile, Cap::One, replicas).unwrap();
            let mut end = 0;
            for id in 0..replicas {
                let range = layout.range(id).unwrap();
                assert_eq!(range.start, end);
                assert_eq!(range.len(), profile.slots() / replicas);
                end = range.end;
            }
            assert_eq!(end, profile.slots());
            assert_eq!(layout.range(replicas), Err(Error::InvalidReplicaId));
        }
        for replicas in [0, 3, 1 << (max_power + 1), usize::MAX] {
            assert!(matches!(
                Layout::new(profile, Cap::One, replicas),
                Err(Error::InvalidReplicaCount)
            ));
        }
    }
}

#[test]
fn rotation_ceiling_rounds_per_replica_and_stops_at_two_l_minus_one() {
    for (profile, replicas, one, two) in [
        (Profile::Standard, 1, 943_718, 1_887_435),
        (Profile::Standard, 4, 943_716, 1_887_428),
        (Profile::Standard, 16, 943_712, 1_887_408),
        (Profile::Automated, 1, 966_367_641, 1_932_735_281),
        (Profile::Automated, 4, 966_367_640, 1_932_735_276),
        (Profile::Automated, 16, 966_367_632, 1_932_735_248),
    ] {
        let single = Layout::new(profile, Cap::One, replicas).unwrap();
        let double = Layout::new(profile, Cap::Two, replicas).unwrap();
        assert_eq!(single.allocation_bound(), one);
        assert_eq!(double.allocation_bound(), two);
        assert_eq!(two, replicas * (2 * double.rotation_limit() - 1));
    }
}

#[test]
fn retries_precede_rotation_and_full_bitmaps_fail_closed() {
    let layout = Layout::new(Profile::Standard, Cap::Two, 4).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let mut signer = keys.take(0).unwrap();
    let msg = [0; 40];
    let first = signer.allocate_slot_only(&msg).unwrap();
    assert_eq!(first, signer.allocate_slot_only(&msg).unwrap());
    assert_eq!(signer.occupied_slots(), 1);
    // Reach the largest possible load just before rotation.
    let before_rotation = layout.rotation_limit() - 1;
    for i in 0..layout.slots_per_replica() {
        if signer.occupied_slots() == before_rotation {
            break;
        }
        while signer.bitmap.count(i) < 2 {
            signer.bitmap.increment(i);
        }
    }
    assert_eq!(signer.occupied_slots(), before_rotation);
    let fresh = signer.sign(&msg).unwrap();
    assert_ne!(fresh.allocation.index, first.index);
    assert!(layout.range(0).unwrap().contains(&fresh.allocation.index));
    assert_eq!(signer.occupied_slots(), layout.rotation_limit());
    let total: usize = (0..layout.slots_per_replica())
        .map(|i| usize::from(signer.bitmap.count(i)))
        .sum();
    assert_eq!(total, 2 * layout.rotation_limit() - 1);
    assert_eq!(signer.sign(&[1; 40]), Err(Error::RotationRequired));
    let hit = signer.sign(&msg).unwrap();
    assert_eq!(hit.signature, fresh.signature);
    assert_eq!(hit.allocation.attempts, 0);
    assert_eq!(signer.occupied_slots(), layout.rotation_limit());

    for i in 0..layout.slots_per_replica() {
        while signer.bitmap.count(i) < 2 {
            signer.bitmap.increment(i);
        }
    }

    assert_eq!(signer.occupied_slots(), layout.slots_per_replica());
    let before = signer.bitmap().to_vec();
    assert_eq!(
        signer.allocate_slot_only(&msg),
        Err(Error::RotationRequired)
    );
    assert_eq!(signer.sign(&[1; 40]), Err(Error::RotationRequired));
    assert_eq!(before, signer.bitmap());
}

#[test]
fn cap_one_rotates_on_the_l_th_distinct_slot() {
    let layout = Layout::new(Profile::Standard, Cap::One, 16).unwrap();
    let limit = layout.rotation_limit();
    assert_eq!(limit, 58_982);
    assert_eq!(layout.allocation_bound(), 16 * limit);
    let mut keys = ReplicaSet::new([0; 32], layout);
    assert!(matches!(keys.take(16), Err(Error::InvalidReplicaId)));
    let mut signer = keys.take(15).unwrap();
    let range = layout.range(15).unwrap();
    for i in 0..limit - 1 {
        signer.bitmap.increment(i);
    }
    let allocation = signer.allocate_slot_only(&[0; 40]).unwrap();
    assert!(range.contains(&allocation.index));
    let local = allocation.index - range.start;
    assert!(local >= limit - 1);
    assert_eq!(signer.bitmap.count(local), 1);
    assert_eq!(signer.occupied_slots(), limit);
    let total: usize = (0..layout.slots_per_replica())
        .map(|i| usize::from(signer.bitmap.count(i)))
        .sum();
    assert_eq!(total, limit);
    let before = signer.bitmap().to_vec();
    for message in [[0; 40], [1; 40]] {
        assert_eq!(
            signer.allocate_slot_only(&message),
            Err(Error::RotationRequired)
        );
        assert_eq!(signer.sign(&message), Err(Error::RotationRequired));
    }
    assert_eq!(before, signer.bitmap());
    drop(signer);
    assert!(matches!(keys.take(15), Err(Error::ReplicaTaken)));
}

#[test]
fn retry_cache_is_bounded_lru() {
    let layout = Layout::new(Profile::Standard, Cap::One, 1).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let mut signer = keys.take(0).unwrap();
    let fake = |n: u16| -> Message {
        let mut m = [0xff; 40];
        m[..2].copy_from_slice(&n.to_be_bytes());
        m
    };
    // Placeholder entries are distinguishable from any real signature.
    let placeholder = Signed {
        signature: [0; SIG_LEN],
        allocation: Allocation {
            randomizer: [0; N],
            index: 0,
            attempts: 1,
        },
    };
    for n in 0..CACHE_SIZE as u16 {
        signer
            .cache
            .push_front((fake(n), Box::new(placeholder.clone())));
    }

    // A hit returns the stored entry, promotes it and spends nothing.
    let hit = signer.sign(&fake(0)).unwrap();
    assert_eq!(hit.signature, placeholder.signature);
    assert_eq!(hit.allocation.attempts, 0);
    assert_eq!(signer.cache.front().unwrap().0, fake(0));
    assert_eq!(signer.cache.back().unwrap().0, fake(1));
    assert_eq!(signer.occupied_slots(), 0);

    // A fresh signature evicts the least recently used entry only.
    let fresh = signer.sign(&[0; 40]).unwrap();
    assert_eq!(signer.cache.len(), CACHE_SIZE);
    assert_eq!(signer.cache.front().unwrap().0, [0; 40]);
    assert_eq!(signer.cache.back().unwrap().0, fake(2));
    assert!(signer.cache.iter().all(|(m, _)| *m != fake(1)));
    assert!(signer.cache.iter().any(|(m, _)| *m == fake(0)));
    assert_eq!(signer.occupied_slots(), 1);

    let retry = signer.sign(&[0; 40]).unwrap();
    assert_eq!(retry.signature, fresh.signature);
    assert_eq!(retry.allocation.attempts, 0);
    assert_eq!(signer.occupied_slots(), 1);
}

#[test]
fn allocations_stay_in_their_shards() {
    let layout = Layout::new(Profile::Standard, Cap::One, 4).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let mut indices = Vec::new();
    for id in 0..4 {
        let mut signer = keys.take(id).unwrap();
        let allocation = signer.allocate_slot_only(&[0; 40]).unwrap();
        assert!(layout.range(id).unwrap().contains(&allocation.index));
        let local = allocation.index - layout.range(id).unwrap().start;
        assert_eq!(signer.bitmap()[local / 8], 1 << (local % 8));
        assert_eq!(signer.bitmap().len(), (128 << 10) / 4);
        assert!(!indices.contains(&allocation.index));
        indices.push(allocation.index);
    }
}

#[test]
fn a_nonzero_shard_skips_a_slot_at_capacity() {
    let layout = Layout::new(Profile::Standard, Cap::Two, 4).unwrap();
    let mut keys = ReplicaSet::new([0; 32], layout);
    let mut signer = keys.take(3).unwrap();
    let range = layout.range(3).unwrap();
    let message = [0; MSG_LEN];

    let first = signer.allocate_slot_only(&message).unwrap();
    assert_eq!(signer.allocate_slot_only(&message).unwrap(), first);
    assert!(range.contains(&first.index));

    let signed = signer.sign(&message).unwrap();
    let next = signed.allocation;
    assert!(range.contains(&next.index));
    assert_ne!(next.index, first.index);
    assert_ne!(next.randomizer, first.randomizer);
    assert!(next.attempts > first.attempts);
    assert_eq!(signer.bitmap.count(first.index - range.start), 2);
    assert_eq!(signer.bitmap.count(next.index - range.start), 1);
    assert_eq!(signer.occupied_slots(), 2);
    assert!(verify(&keys.public_key(), &message, &signed.signature));
}
