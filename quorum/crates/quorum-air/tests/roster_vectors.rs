use pq_field::{Fp, P};
use pq_hash::poseidon2_w12::Poseidon2W12Sponge;
use quorum_air::{
    encoding::{Hash, Mode, Policy, PolicyError, TREE_DEPTH, Word, decode_hash, encode_hash, w32},
    roster::{
        EMPTY_LEAF_TAG, KEY_ID_TAG, Member, NODE_TAG, OCCUPIED_LEAF_TAG, ROSTER_SIZE, Roster,
        RosterError, empty_leaf, key_id, node, occupied_leaf,
    },
};

fn reference(tag: u32, parts: &[Fp]) -> Hash {
    let mut sponge = Poseidon2W12Sponge::new(tag);
    sponge.absorb(parts);
    sponge.finish()
}

#[test]
fn w32_limb_width_and_hash_word_canonicality() {
    let bytes = core::array::from_fn(|i| i as u8);
    assert_eq!(
        w32(&bytes).map(Fp::as_u64),
        [
            0x0001_0203_0405,
            0x0607_0809_0a0b,
            0x0c0d_0e0f_1011,
            0x1213_1415_1617,
            0x1819_1a1b_1c1d,
            0x1e1f
        ],
    );
    assert_eq!(
        w32(&[255; 32]).map(Fp::as_u64),
        [
            (1 << 48) - 1,
            (1 << 48) - 1,
            (1 << 48) - 1,
            (1 << 48) - 1,
            (1 << 48) - 1,
            65535
        ]
    );
    for i in 0..6 {
        for invalid in [P, P + 1, u64::MAX] {
            let mut word = [0; 48];
            word[8 * i..8 * i + 8].copy_from_slice(&invalid.to_be_bytes());
            assert!(decode_hash(&word).is_err());
        }
        let mut word = [0; 48];
        word[8 * i..8 * i + 8].copy_from_slice(&(P - 1).to_be_bytes());
        assert_eq!(encode_hash(decode_hash(&word).unwrap()), word);
    }
}

#[test]
fn poseidon_domains_and_stable_vectors() {
    assert_eq!(
        [KEY_ID_TAG, OCCUPIED_LEAF_TAG, NODE_TAG, EMPTY_LEAF_TAG],
        [0x514b0201, 0x514b0202, 0x514b0203, 0x514b0204]
    );
    let key = core::array::from_fn(|i| i as u8);
    let id = key_id(&key);
    assert_eq!(id, reference(0x514b0201, &w32(&key)));
    let leaf = occupied_leaf(id, 17);
    assert_eq!(
        leaf,
        reference(
            0x514b0202,
            &[id[0], id[1], id[2], id[3], id[4], id[5], Fp::from(17u32)]
        )
    );
    let empty = empty_leaf();
    assert_eq!(empty, reference(0x514b0204, &[]));
    let branch = node(leaf, empty);
    assert_eq!(branch, reference(0x514b0203, [leaf, empty].as_flattened()));
    assert_ne!(branch, node(empty, leaf));

    let roster = Roster::new(&[
        Member {
            public_key: [0xff; 32],
            weight: u32::MAX,
        },
        Member {
            public_key: key,
            weight: 17,
        },
        Member {
            public_key: [0; 32],
            weight: 1,
        },
    ])
    .unwrap();
    assert_eq!(
        [id, leaf, empty, branch, roster.root()].map(|h| h.map(Fp::as_u64)),
        [
            [
                1377149053511844918,
                7338117869181718871,
                17792973004123346872,
                7844616051055541085,
                1052279337317452749,
                15565149101159388867
            ],
            [
                8926914225866868314,
                11834557715751303100,
                16842141142010388506,
                6634019510126890393,
                3148521440782660572,
                6535195530314277546
            ],
            [
                7150106324805434476,
                9133228894268543127,
                12909372111501401540,
                1088362347800011613,
                12818815248953571535,
                9760961243021037562
            ],
            [
                3863110691008722190,
                7358646059083225044,
                3952635509968010377,
                17460845124210874595,
                11919318364458005402,
                6667690745634849139
            ],
            [
                13165520353970707754,
                7683577369840517295,
                13561284535554002592,
                16209953726787782073,
                2822843032440398425,
                10762730487664038792
            ]
        ]
    );
}

#[test]
fn sorted_depth_seven_roster_and_membership_paths() {
    let members: [Member; ROSTER_SIZE] = core::array::from_fn(|i| Member {
        public_key: [(127 - i) as u8; 32],
        weight: i as u32 + 1,
    });
    for input in [&members[..3], &members] {
        let roster = Roster::new(input).unwrap();
        let ordered = roster.members();
        assert!(ordered.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let reversed: Vec<_> = input.iter().rev().copied().collect();
        assert_eq!(roster.root(), Roster::new(&reversed).unwrap().root());

        let mut level: Vec<_> = ordered
            .iter()
            .map(|(id, member)| occupied_leaf(decode_hash(id).unwrap(), member.weight))
            .collect();
        level.resize(ROSTER_SIZE, empty_leaf());
        for _ in 0..TREE_DEPTH {
            level = level
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| node(p[0], p[1]))
                .collect();
        }
        assert_eq!(level, [roster.root()]);

        for (i, (id, member)) in ordered.iter().enumerate() {
            let path = roster.path(id).unwrap();
            assert_eq!(usize::from(path.index), i);
            assert_eq!(path.siblings.len(), 7);
            let id = decode_hash(id).unwrap();
            assert!(path.verify(roster.root(), id, member.weight));
            assert!(!path.verify(roster.root(), [Fp::ZERO; 6], member.weight));
            assert!(!path.verify(roster.root(), id, member.weight + 1));
            let mut wrong_index = path;
            wrong_index.index ^= 1;
            assert!(!wrong_index.verify(roster.root(), id, member.weight));
            wrong_index.index = 128;
            assert!(!wrong_index.verify(roster.root(), id, member.weight));
        }
    }
    assert!(matches!(
        Roster::new(&[members[0], members[0]]),
        Err(RosterError::DuplicateId)
    ));
    assert!(matches!(
        Roster::new(&[Member {
            weight: 0,
            ..members[0]
        }]),
        Err(RosterError::ZeroWeight)
    ));
    assert!(matches!(
        Roster::new(&[members[0]; ROSTER_SIZE + 1]),
        Err(RosterError::TooManyMembers)
    ));
}

#[test]
fn policy_wire_encoding_and_validation() {
    let policy = Policy::new(Mode::Weighted, 128, u32::MAX, u64::MAX).unwrap();
    let mut bytes: Word = [0; 32];
    bytes[..4].copy_from_slice(&[1, 1, 7, 128]);
    bytes[8..20].fill(255);
    assert_eq!(policy.to_bytes(), bytes);
    assert_eq!(Policy::from_bytes(&bytes), Ok(policy));
    assert_eq!(
        Policy::new(Mode::Unweighted, 16, 17, 1),
        Err(PolicyError::Threshold)
    );
    for (index, error) in [
        (0, PolicyError::Version),
        (1, PolicyError::Mode),
        (2, PolicyError::Depth),
        (3, PolicyError::Capacity),
        (4, PolicyError::Threshold),
        (31, PolicyError::Reserved),
    ] {
        let mut invalid = bytes;
        invalid[index] = 2;
        assert_eq!(Policy::from_bytes(&invalid), Err(error));
    }
    bytes[12..20].fill(0);
    assert_eq!(Policy::from_bytes(&bytes), Err(PolicyError::Epoch));
}
