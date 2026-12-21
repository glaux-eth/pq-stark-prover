use super::*;
use crate::{
    encoding::{Mode, Policy, encode_hash},
    fold::{FoldError, GroupSummary, Slot, Statement, summarize},
    roster::{Member, Roster},
};
use pq_hash::GenericMerkleTree;
use pq_hash::{GenericMerkleProof, StarkHasher, Transcript};
use quorum_zk::stark::{Key, Opening, Proof, Query, ood_len};

#[path = "../../tests/support/mod.rs"]
pub(super) mod support;

use support::Evaluation;

/// L0-shaped constant-polynomial proofs exercise transcript replay, the
/// full Merkle paths, DEEP and FRI without proving the SLH trace.
struct ConstantAir;

impl Air for ConstantAir {
    const DOMAIN: &'static [u8] = b"quorum.test.constant-l0";
    const MAIN_COLS: usize = SlhAir::MAIN_COLS;
    const PREP_COLS: usize = SlhAir::PREP_COLS;
    const AUX_COLS: usize = SlhAir::AUX_COLS;
    const NEXT_COLS: &'static [usize] = SlhAir::NEXT_COLS;
    const NUM_CONSTRAINTS: usize = SlhAir::NUM_CONSTRAINTS;
    const PUBLIC_INPUTS_LEN: usize = SlhAir::PUBLIC_INPUTS_LEN;
    const MAX_DEGREE: usize = SlhAir::MAX_DEGREE;
    fn eval_constraints<F: Field>(&self, _: Frame<'_, F>, mut emit: impl FnMut(F)) {
        for _ in 0..Self::NUM_CONSTRAINTS {
            emit(F::default());
        }
    }
}

struct ConstantChild;

impl ConstantChild {
    fn key() -> Key<Poseidon2W12> {
        Key {
            n: slh_air::SLH_L0_ROWS,
            period: slh_air::SLH_L0_PERIOD,
            params: Self::PARAMS,
            root: Some(Self::fixed_root()),
        }
    }
}

impl ChildSpec for ConstantChild {
    type Child = ConstantAir;
    const PARAMS: Params = crate::l0::SLH_L0_PARAMS;

    fn fixed_root() -> Digest {
        uniform_opening(66, 22).0
    }

    fn vk() -> Digest {
        Self::key().prefix::<ConstantAir>().unwrap().state()
    }

    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], emit: impl FnMut(F)) {
        ConstantAir.eval_constraints(frame, emit);
    }
}

pub(super) fn uniform_opening(len: usize, depth: usize) -> (Digest, Opening<Poseidon2W12>) {
    let row = vec![Fp::ZERO; len];
    let mut root = Poseidon2W12::hash_leaf(&row);
    let mut siblings = Vec::new();
    for _ in 0..depth {
        siblings.push(root);
        root = Poseidon2W12::hash_pair(root, root);
    }
    (
        root,
        Opening {
            salt: None,
            row,
            path: GenericMerkleProof { siblings },
        },
    )
}

// Zero polynomials still need distinct hashes at every projected index.
// These synthetic constant AIRs have no private inputs. Share their public
// test trees across the semantic mutations, never across prover attempts.
type ZeroTree = GenericMerkleTree<Poseidon2W12>;
pub(super) fn zeros<S: ChildSpec>(
    words: &[Fp],
    key: Key<Poseidon2W12>,
    air: &S::Child,
) -> SlhProof {
    use std::sync::OnceLock;
    static L0: OnceLock<Vec<Option<ZeroTree>>> = OnceLock::new();
    static L1A: OnceLock<Vec<Option<ZeroTree>>> = OnceLock::new();
    let (layer, cache) = if S::HORNER_PUBLIC {
        (quorum_zk::Layer::L1a, &L1A)
    } else {
        (quorum_zk::Layer::L0, &L0)
    };
    let trees = cache.get_or_init(|| {
        S::OPENINGS
            .iter()
            .enumerate()
            .map(|(i, &(width, depth))| {
                if i == 1 {
                    return None;
                }
                let domain = crate::leaf_domain(layer, i).unwrap();
                let row = vec![Fp::ZERO; width];
                let mut hashes = vec![[Fp::ZERO; 6]; 1 << depth];
                std::thread::scope(|scope| {
                    let chunk = hashes.len().div_ceil(8);
                    for (j, part) in hashes.chunks_mut(chunk).enumerate() {
                        let row = &row;
                        scope.spawn(move || {
                            for (k, digest) in part.iter_mut().enumerate() {
                                *digest = domain
                                    .hash::<Poseidon2W12>((j * chunk + k) as u32, [0; 32], row)
                                    .unwrap();
                            }
                        });
                    }
                });
                ZeroTree::from_hashes(hashes)
            })
            .collect()
    });
    let root = |i: usize| trees[i].as_ref().unwrap().root();
    let mut proof = Proof {
        main: root(0),
        aux: Some(root(2)),
        quotient: root(3),
        ood: vec![Fp3::ZERO; ood_len::<S::Child>()],
        fri: (4..8).map(root).collect(),
        final_poly: vec![Fp3::ZERO; S::PARAMS.final_len],
        nonce: 0,
        queries: vec![],
    };
    let mut t = key.prefix::<S::Child>().unwrap();
    t.absorb_fp_slice(words);
    for (digest, count) in [(proof.main, 2), (root(2), 1), (proof.quotient, 1)] {
        t.absorb_digest(digest);
        for _ in 0..count {
            t.squeeze_fp3();
        }
    }
    t.absorb_fp3_slice(&proof.ood);
    for _ in 0..3 {
        t.squeeze_fp3();
    }
    for &v in &proof.fri {
        t.absorb_digest(v);
        t.squeeze_fp3();
    }
    t.absorb_fp3_slice(&proof.final_poly);
    proof.nonce = t.grind(S::PARAMS.grinding);
    t.absorb_bytes(&proof.nonce.to_be_bytes());
    for _ in 0..S::PARAMS.queries {
        let draw = t.squeeze_bits(22);
        let open = |i: usize| {
            let (width, depth) = S::OPENINGS[i];
            let index = crate::prefix(
                Some([0; 32]),
                width,
                u64::from(draw),
                depth,
                if i < 4 {
                    S::PARAMS.blowup.ilog2() as usize
                } else {
                    0
                },
            )
            .unwrap()[0]
                .as_u64() as usize;
            Opening {
                row: vec![Fp::ZERO; width],
                salt: Some([0; 32]),
                path: trees[i].as_ref().unwrap().open(index).unwrap(),
            }
        };
        let (w, h) = S::OPENINGS[1];
        proof.queries.push(Query {
            main: open(0),
            fixed: Some(uniform_opening(w, h).1),
            aux: Some(open(2)),
            quotient: open(3),
            fri: (4..8).map(open).collect(),
        });
    }
    quorum_zk::verify_blinded(air, &key, words, &proof).unwrap();
    proof
}

fn constant_proof(pair: &([u8; 32], [u8; 32])) -> SlhProof {
    zeros::<ConstantChild>(
        &slh_air::slh_public_words(&pair.0, &pair.1),
        ConstantChild::key(),
        &ConstantAir,
    )
}
#[test]
fn signed_four_slot_group_and_semantic_mutations() {
    let digest = [0x73; 32];
    let members = core::array::from_fn::<_, 4, _>(|i| {
        let seed = i as u8 + 1;
        let (pk, sk) = slh_dsa::keygen_internal([seed; 16], [seed + 4; 16], [seed + 8; 16]);
        let sig = slh_dsa::sign_pure(&sk, &digest, None);
        assert!(slh_dsa::verify_pure(&pk, &digest, &sig));
        Member {
            public_key: pk.to_bytes(),
            weight: u32::MAX,
        }
    });
    let roster = Roster::new(&members).unwrap();
    let mut pairs = core::array::from_fn(|i| (roster.members()[i].1.public_key, digest));
    let slots = core::array::from_fn(|i| {
        Slot::active(u32::MAX, roster.path(&roster.members()[i].0).unwrap())
    });
    let statement = Statement {
        roster_root: encode_hash(roster.root()),
        action_digest: digest,
        policy_word: Policy::new(Mode::Weighted, 128, u32::MAX, pq_field::P)
            .unwrap()
            .to_bytes(),
    };
    let summary = summarize(&statement, &pairs, &slots).unwrap();
    assert_eq!(summary.count, 4);
    assert_eq!(summary.weight, 4 * u64::from(u32::MAX));
    let public = summary.public_words(&statement).unwrap();
    let proofs = core::array::from_fn(|i| constant_proof(&pairs[i]));
    let air = Engine::<ConstantChild>::new().unwrap();
    let fixed = air.fixed_columns();
    let main = air
        .build_trace(proofs.each_ref(), &pairs, &slots, &statement, &public)
        .unwrap();
    let eval = Evaluation::new(&air, &public, &main);
    eval.assert_trace(&main, &fixed);
    drop(main);

    // Locate rows of the actual compiled operations. The operands and
    // reciprocal witnesses are regenerated for each mutated trace.
    let assert_rejected = |label: &str,
                           failure: FoldError,
                           statement: Statement,
                           pairs: [_; 4],
                           slots: [_; 4],
                           children: [&SlhProof; 4],
                           summary: GroupSummary| {
        assert_eq!(
            summarize(&statement, &pairs, &slots),
            Err(failure),
            "{label}"
        );
        if failure == FoldError::RootEncoding {
            assert_eq!(summary.public_words(&statement), Err(Error::Shape));
            return;
        }
        let public = summary.public_words(&statement).unwrap();
        let main = air
            .build_trace(children, &pairs, &slots, &statement, &public)
            .unwrap();
        let evaluation = Evaluation::new(&air, &public, &main);
        let failed = (0..SLOT_COUNT).any(|s| {
            air.program.lanes.iter().enumerate().any(|(l, lane)| {
                let col = 145 + 12 * l;
                lane.iter().enumerate().any(|(r, inst)| {
                    let row = s * PERIOD + r;
                    let a = main[col][row];
                    let failed = match inst.op {
                        fp3_alu::Op::Equal => a != main[col + 3][row],
                        fp3_alu::Op::Inv => {
                            a == Fp::ZERO
                                && main[col + 1][row] == Fp::ZERO
                                && main[col + 2][row] == Fp::ZERO
                        }
                        _ => false,
                    };
                    failed
                        && evaluation
                            .row(&main, &fixed, row)
                            .iter()
                            .any(|&v| v != Fp3::ZERO)
                })
            })
        });
        assert!(failed, "{label}");
    };

    let mut duplicate = slots;
    duplicate[2] = duplicate[1];
    let mut children = proofs.each_ref();
    children[2] = children[1];
    let mut repeated = pairs;
    repeated[2] = repeated[1];
    assert_rejected(
        "duplicate key ID",
        FoldError::KeyOrder,
        statement,
        repeated,
        duplicate,
        children,
        summary,
    );

    let mut descending = slots;
    descending.swap(1, 2);
    pairs.swap(1, 2);
    let mut children = proofs.each_ref();
    children.swap(1, 2);
    assert_rejected(
        "descending key IDs",
        FoldError::KeyOrder,
        statement,
        pairs,
        descending,
        children,
        summary,
    );
    pairs.swap(1, 2);

    let mut bad = slots;
    bad[1].path.siblings[3][2] += Fp::ONE;
    assert_rejected(
        "bad sibling",
        FoldError::Membership,
        statement,
        pairs,
        bad,
        proofs.each_ref(),
        summary,
    );

    let mut wrong = statement;
    let mut root = roster.root();
    root[0] += Fp::ONE;
    wrong.roster_root = encode_hash(root);
    assert_rejected(
        "bad root",
        FoldError::Membership,
        wrong,
        pairs,
        slots,
        proofs.each_ref(),
        summary,
    );
    wrong.roster_root[..8].copy_from_slice(&pq_field::P.to_be_bytes());
    assert_rejected(
        "noncanonical root",
        FoldError::RootEncoding,
        wrong,
        pairs,
        slots,
        proofs.each_ref(),
        summary,
    );

    let mut bad = slots;
    bad[1].weight = 0;
    assert_rejected(
        "zero active weight",
        FoldError::Weight,
        statement,
        pairs,
        bad,
        proofs.each_ref(),
        summary,
    );
    bad[1].weight = 1u64 << 32;
    assert_rejected(
        "out-of-range weight",
        FoldError::Weight,
        statement,
        pairs,
        bad,
        proofs.each_ref(),
        summary,
    );

    let mut wrong = statement;
    wrong.action_digest[31] ^= 1;
    assert_rejected(
        "wrong signed digest",
        FoldError::Digest,
        wrong,
        pairs,
        slots,
        proofs.each_ref(),
        summary,
    );
    wrong = statement;
    wrong.policy_word[0] = 2;
    assert_rejected(
        "invalid policy byte",
        FoldError::Policy,
        wrong,
        pairs,
        slots,
        proofs.each_ref(),
        summary,
    );

    let mut gap = slots;
    gap[1] = Slot::default();
    let mut partial = summary;
    partial.count -= 1;
    partial.weight -= u64::from(u32::MAX);
    assert_rejected(
        "active slot after closed",
        FoldError::InactiveGap,
        statement,
        pairs,
        gap,
        proofs.each_ref(),
        partial,
    );
}

#[test]
#[ignore = "commits two full-height L1a traces with reduced test FRI parameters"]
fn committed_duplicate_rejected_by_l1a_composition() {
    use crate::l1a::{PARAMS, ROWS};
    use crate::roster::key_id;

    let (pair, child) = support::real_child();
    let pairs = [pair; SLOT_COUNT];
    let children = [&child; SLOT_COUNT];
    let id = key_id(&pair.0);
    let roster = Roster::new(&[Member {
        public_key: pair.0,
        weight: 1,
    }])
    .unwrap();
    let path = roster.path(&encode_hash(id)).unwrap();
    let statement = Statement {
        roster_root: encode_hash(roster.root()),
        action_digest: pair.1,
        policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
    };
    let air = Engine::<L1aChild>::new().unwrap();
    let cache = stark_core::PreprocessedCommit::<Poseidon2W12>::new::<Engine<L1aChild>>(
        ROWS,
        Params {
            final_len: 64,
            blowup: 8,
            grinding: 0,
            queries: 4,
            ..PARAMS
        },
        air.fixed_columns(),
    )
    .unwrap();

    let mut slots = [Slot::default(); SLOT_COUNT];
    slots[0] = Slot::active(1, path);
    let valid = summarize(&statement, &pairs, &slots).unwrap();
    let public = valid.public_words(&statement).unwrap();
    let main = air
        .build_trace(children, &pairs, &slots, &statement, &public)
        .unwrap();
    let proof = stark_core::prove(&air, &cache, &public, main).unwrap();
    stark_core::verify(&air, &cache.key(), &public, &proof).unwrap();

    slots[1] = slots[0];
    let duplicate = GroupSummary {
        count: 2,
        weight: 2,
        ..valid
    };
    let public = duplicate.public_words(&statement).unwrap();
    let main = air
        .build_trace(children, &pairs, &slots, &statement, &public)
        .unwrap();
    let proof = stark_core::commit_invalid_trace(&air, &cache, &public, main).unwrap();
    assert_eq!(
        stark_core::verify(&air, &cache.key(), &public, &proof),
        Err(Error::Constraint),
    );
}
