//! Falcon-512 instance of the quartic quorum.
//!
//! The leaf proof verifies one Round-3 padded signature and exposes the same
//! twelve words as the SLH-DSA leaf, `w32(key commitment) || w32(message)`. The
//! roster, group, parent and single-slot relations therefore carry over. Only
//! the leaf AIR, the group period, the domains and the fixed programs differ.
//!
//! No commitment is pinned in this file. Every fixed root is recomputed from
//! the compiled program on first use and cached for the process.
use super::*;
use falcon_512_recursion::FalconAir;
use pq_hash::K320;
use std::sync::OnceLock;

pub const L0_ROWS: usize = falcon_512_recursion::ROWS;
/// The Falcon constraint program needs twice the SLH-DSA instruction lanes.
pub const FOLD_PERIOD: usize = 65_536;
pub const L2_ROWS: usize = single::ROWS;

pub type SignatureProof = Proof<Poseidon2W12, Fp4>;
pub type GroupProof = Proof<Poseidon2W12, Fp4>;
pub type ParentProof = Proof<Poseidon2W12, Fp4>;
pub type L2Cache = PreprocessedCommit<K320>;

type Memo<H> = OnceLock<Key<H>>;
static L0_KEY: Memo<Poseidon2W12> = OnceLock::new();
static L1A_KEY: Memo<Poseidon2W12> = OnceLock::new();
static L1B_KEYS: [Memo<Poseidon2W12>; 3] = [const { OnceLock::new() }; 3];
static L2_KEYS: [Memo<K320>; 3] = [const { OnceLock::new() }; 3];

const FIXED_PROFILE: &str = "the compiled Falcon profile is valid";

fn index<const M: usize>() -> usize {
    match M {
        4 => 0,
        16 => 1,
        32 => 2,
        _ => panic!("unsupported group count"),
    }
}

/// Later key lookups reuse the commitment that the prover already built.
fn remember<H: quorum_zk::LeafHasher>(
    slot: &Memo<H>,
    cache: PreprocessedCommit<H>,
) -> PreprocessedCommit<H> {
    let _ = slot.set(cache.key());
    cache
}

fn commit_l0() -> Result<Cache> {
    Cache::new_ext::<FalconAir, Fp4>(
        L0_ROWS,
        Layer::FalconL0.params_ext::<Fp4>(),
        falcon_512_recursion::fixed(),
    )
}

pub fn preprocess_l0() -> Result<Cache> {
    Ok(remember(&L0_KEY, commit_l0()?))
}

pub fn l0_key() -> Key<Poseidon2W12> {
    *L0_KEY.get_or_init(|| commit_l0().expect(FIXED_PROFILE).key())
}

pub fn l1a_key() -> Key<Poseidon2W12> {
    *L1A_KEY.get_or_init(|| {
        FalconFoldAir::new()
            .and_then(|air| air.commit())
            .expect(FIXED_PROFILE)
            .key()
    })
}

/// Panics unless `M` is 4, 16 or 32.
pub fn l1b_key<const M: usize>() -> Key<Poseidon2W12> {
    *L1B_KEYS[index::<M>()].get_or_init(|| {
        FalconL1bAir::<M>::new()
            .and_then(|air| air.commit())
            .expect(FIXED_PROFILE)
            .key()
    })
}

/// Trusted outer commitment. Panics unless `M` is 4, 16 or 32.
pub fn l2_key<const M: usize>() -> Key<K320> {
    *L2_KEYS[index::<M>()].get_or_init(|| {
        FalconL2::<M>::new([0; 32])
            .and_then(|air| air.commit())
            .expect(FIXED_PROFILE)
            .key()
    })
}

/// Prove one signature. The packed key and signature stay private.
pub fn prove_signature(
    cache: &Cache,
    pk: &[u8],
    message: &Word,
    signature: &[u8],
    slot: u32,
) -> Result<SignatureProof> {
    check_cache(cache, l0_key())?;
    falcon_512::verify_padded(pk, message, signature).map_err(|_| Error::Witness)?;
    let commitment = falcon_512_recursion::key_commitment(pk)?;
    prove_slot_ext(
        &FalconAir,
        cache,
        &falcon_512_recursion::public_words(&commitment, message),
        falcon_512_recursion::trace(pk, message, signature)?,
        slot,
    )
}

pub fn verify_signature(commitment: &Word, message: &Word, proof: &SignatureProof) -> Result<()> {
    verify_blinded_ext(
        &FalconAir,
        &l0_key(),
        &falcon_512_recursion::public_words(commitment, message),
        proof,
    )
}

struct Signature;
impl ChildSpec<Fp4> for Signature {
    type Child = FalconAir;
    const PARAMS: Params = Params {
        blowup: 512,
        queries: 30,
        dedup_queries: false,
        grinding: 24,
        arity: 8,
        final_len: 35,
    };
    const PERIOD: usize = FOLD_PERIOD;
    const ROWS: usize = L0_ROWS;
    const QUORUM_START: usize = FOLD_PERIOD - 2048;
    const OPENINGS: &'static [(usize, usize)] = &[
        (falcon_512_recursion::MAIN_COLS, 19),
        (falcon_512_recursion::FIXED_COLS, 19),
        (12, 19),
        (36, 19),
        (32, 16),
        (16, 14),
    ];
    fn layer() -> Layer {
        Layer::FalconL0
    }
    fn fixed_root() -> Digest {
        l0_key().root.expect(FIXED_PROFILE)
    }
    fn vk() -> Digest {
        l0_key()
            .prefix_ext::<FalconAir, Fp4>()
            .expect(FIXED_PROFILE)
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, public: &[F], emit: impl FnMut(F)) {
        falcon_512_recursion::eval_symbolic(
            frame.current,
            frame.next,
            public.try_into().unwrap(),
            frame.challenges,
            emit,
        )
    }
}

type Fold = Engine<Signature, 4, 62, Fp4>;
/// Four signature verifiers with roster membership, digest and ordering checks.
pub struct FalconFoldAir(Fold);
impl Air<Fp4> for FalconFoldAir {
    recursive_air!(b"glaux.quorum.falcon512.l1a.v1.fp4", 62, 314, 36);
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        Fold::evaluate_l1a(&self.0.vk, &Signature::fixed_root(), f, emit)
    }
}

impl FalconFoldAir {
    pub fn new() -> Result<Self> {
        Ok(Self(Fold::new()?))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    fn commit(&self) -> Result<Cache> {
        Cache::new_ext::<Self, Fp4>(
            4 * FOLD_PERIOD,
            Layer::FalconL1a.params_ext::<Fp4>(),
            self.0.fixed_columns(),
        )
    }
    pub fn preprocess(&self) -> Result<Cache> {
        Ok(remember(&L1A_KEY, self.commit()?))
    }
    /// Each pair holds a key commitment and message. Inactive slots may repeat
    /// any valid proof, since the relation ignores their public words.
    pub fn prove_group(
        &self,
        cache: &Cache,
        statement: &Statement,
        children: [&SignatureProof; 4],
        pairs: &[(Word, Word); 4],
        slots: &[Slot; 4],
        group: u32,
    ) -> Result<(GroupSummary, GroupProof)> {
        check_cache(cache, l1a_key())?;
        let summary = summarize(statement, pairs, slots).map_err(|_| Error::Witness)?;
        for (proof, (commitment, message)) in children.into_iter().zip(pairs) {
            verify_signature(commitment, message, proof)?;
        }
        let public = summary.public_words(statement)?;
        let main = self
            .0
            .build_trace(children, pairs, slots, statement, &public)
            .map_err(replay_error)?;
        Ok((summary, prove_slot_ext(self, cache, &public, main, group)?))
    }
}

struct Group;
impl ChildSpec<Fp4> for Group {
    type Child = FalconFoldAir;
    const PARAMS: Params = Params {
        queries: 51,
        final_len: 129,
        ..crate::l1a::PARAMS
    };
    const PERIOD: usize = L1B_PERIOD;
    const ROWS: usize = 4 * FOLD_PERIOD;
    const QUORUM_START: usize = 15_360;
    const OPENINGS: &'static [(usize, usize)] = &[
        (193, 24),
        (62, 22),
        (28, 24),
        (36, 24),
        (32, 21),
        (32, 18),
        (32, 15),
        (16, 13),
    ];
    const HORNER_PUBLIC: bool = true;
    fn layer() -> Layer {
        Layer::FalconL1a
    }
    fn fixed_root() -> Digest {
        l1a_key().root.expect(FIXED_PROFILE)
    }
    fn vk() -> Digest {
        l1a_key()
            .prefix_ext::<FalconFoldAir, Fp4>()
            .expect(FIXED_PROFILE)
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], emit: impl FnMut(F)) {
        Fold::evaluate_l1a(&Signature::vk(), &Signature::fixed_root(), frame, emit)
    }
}

type Parent<const M: usize> = Engine<Group, M, 59, Fp4>;
/// Folds `M` groups and checks the threshold. The proof is always private, so
/// its transcript is Poseidon2-W12.
pub struct FalconL1bAir<const M: usize>(Parent<M>);
impl<const M: usize> Air<Fp4> for FalconL1bAir<M> {
    recursive_air!(b"glaux.quorum.falcon512.l1b.v1.fp4", 59, 296, 18);
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, mut emit: impl FnMut(F)) {
        Parent::<M>::evaluate(&self.0.vk, &Group::fixed_root(), &f, &mut emit);
        recursion::parent::evaluate_parent_ext::<M, Group, F, Fp4>(&f, emit)
    }
}

impl<const M: usize> FalconL1bAir<M> {
    pub fn new() -> Result<Self> {
        Capacity::from_m(M)?;
        Ok(Self(Parent::new()?))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    fn commit(&self) -> Result<Cache> {
        Cache::new_ext::<Self, Fp4>(
            M * L1B_PERIOD,
            L1bSchedule::FP4_V060.params,
            self.0.fixed_columns(),
        )
    }
    pub fn preprocess(&self) -> Result<Cache> {
        Ok(remember(&L1B_KEYS[index::<M>()], self.commit()?))
    }
    pub fn prove(
        &self,
        cache: &Cache,
        statement: &Statement,
        children: [&GroupProof; M],
        groups: &[GroupSummary; M],
    ) -> Result<ParentProof> {
        check_cache(cache, l1b_key::<M>())?;
        summarize_parent(statement, groups).map_err(|_| Error::Witness)?;
        let child = FalconFoldAir::new()?;
        let mut words = [[Fp::ZERO; 36]; M];
        let mut carry = Carry::default();
        let mut values = Vec::with_capacity(M);
        for (i, &group) in groups.iter().enumerate() {
            words[i] = group.public_words(statement)?;
            verify_blinded_ext(&child, &l1a_key(), &words[i], children[i])?;
            let value = ParentValues::new::<M>(statement, i, group, carry)?;
            values.push((carry.words(), value));
            carry = values[i].1.end();
        }
        let carries = core::array::from_fn(|i| values[i].0);
        let main = self
            .0
            .build_trace_words(children, &words, &carries, |i, p| match p {
                Port::Parent(p) => values[i].1.port(p),
                _ => unreachable!(),
            })
            .map_err(replay_error)?;
        prove_blinded_ext(self, cache, &statement.checked_words()?, main)
    }
}

/// Native check of the private parent proof, before it is wrapped.
pub fn verify_parent<const M: usize>(statement: &Statement, proof: &ParentProof) -> Result<()> {
    if single::capacity(statement)?.m() != M {
        return Err(Error::Parameters);
    }
    verify_blinded_ext(
        &FalconL1bAir::<M>::new()?,
        &l1b_key::<M>(),
        &statement.checked_words()?,
        proof,
    )
}

struct Child<const M: usize>;
impl<const M: usize> ChildSpec<Fp4> for Child<M> {
    type Child = FalconL1bAir<M>;
    const PARAMS: Params = L1bSchedule::FP4_V060.params;
    const ROWS: usize = M * L1B_PERIOD;
    const PERIOD: usize = L2_ROWS;
    const QUORUM_START: usize = L2_ROWS;
    // The parent has the dimensions and parameters of the SLH-DSA parent.
    const OPENINGS: &'static [(usize, usize)] = <single::Child<M> as ChildSpec<Fp4>>::OPENINGS;
    const HORNER_PUBLIC: bool = true;
    const SINGLE: bool = true;
    fn layer() -> Layer {
        Layer::L1b(Capacity::from_m(M).unwrap().zk_capacity())
    }
    fn fixed_root() -> Digest {
        l1b_key::<M>().root.expect(FIXED_PROFILE)
    }
    fn vk() -> Digest {
        l1b_key::<M>()
            .prefix_ext::<Self::Child, Fp4>()
            .expect(FIXED_PROFILE)
            .state()
    }
    fn eval<F: Field>(frame: Frame<'_, F>, _: &[F], mut emit: impl FnMut(F)) {
        Parent::<M>::evaluate(&Group::vk(), &Group::fixed_root(), &frame, &mut emit);
        recursion::parent::evaluate_parent_ext::<M, Group, F, Fp4>(&frame, emit)
    }
}

type SlotVerifier<const M: usize> = Engine<Child<M>, 1, 59, Fp4>;
/// Outer proof of one parent verification. K320 absorbs the statement hash.
pub struct FalconL2<const M: usize>(SlotVerifier<M>, Word);
impl<const M: usize> Air<Fp4> for FalconL2<M> {
    recursive_air!(b"glaux.quorum.falcon512.l2.v1.fp4", 59, 253, 18);
    fn public_inputs_hash(&self) -> Option<Word> {
        Some(self.1)
    }
    fn eval_constraints<F: Field>(&self, f: Frame<'_, F>, emit: impl FnMut(F)) {
        SlotVerifier::<M>::evaluate(&self.0.vk, &Child::<M>::fixed_root(), &f, emit)
    }
}

impl<const M: usize> FalconL2<M> {
    pub fn new(hash: Word) -> Result<Self> {
        Capacity::from_m(M)?;
        Ok(Self(SlotVerifier::new()?, hash))
    }
    pub fn geometry(&self) -> ScheduleGeometry {
        self.0.geometry
    }
    fn commit(&self) -> Result<L2Cache> {
        L2Cache::new_ext::<Self, Fp4>(
            L2_ROWS,
            Layer::SingleStatementL2.params_ext::<Fp4>(),
            self.0.fixed_columns(),
        )
    }
    pub fn preprocess(&self) -> Result<L2Cache> {
        Ok(remember(&L2_KEYS[index::<M>()], self.commit()?))
    }
    /// Verify the parent natively, wrap it, and verify the result.
    pub fn prove(
        &self,
        cache: &L2Cache,
        statement: &Statement,
        proof: &ParentProof,
    ) -> Result<Vec<u8>> {
        check_cache(cache, l2_key::<M>())?;
        verify_parent::<M>(statement, proof)?;
        let words = statement.checked_words()?;
        let main = self
            .0
            .build_trace_words([proof], &[words], &[[Fp::ZERO; 8]], |_, _| unreachable!())
            .map_err(replay_error)?;
        let outer = prove_blinded_ext(self, cache, &words, main)?;
        let key = cache.key();
        verify_blinded_ext(self, &key, &words, &outer)?;
        outer.to_multiproof_bytes(self, &key, &words)
    }
    pub fn verify(&self, statement: &Statement, bytes: &[u8]) -> Result<()> {
        if single::capacity(statement)?.m() != M {
            return Err(Error::Parameters);
        }
        let key = l2_key::<M>();
        let words = statement.checked_words()?;
        let proof = Proof::from_multiproof_bytes(self, &key, &words, bytes)?;
        verify_blinded_ext(self, &key, &words, &proof)
    }
}

/// Fixed-layout decoders. Verify the result against its public inputs before use.
pub fn decode_signature(bytes: &[u8]) -> Result<SignatureProof> {
    crate::l0::decode_fixed::<FalconAir, Fp4>(bytes, Signature::PARAMS, Signature::OPENINGS)
}
pub fn decode_group(bytes: &[u8]) -> Result<GroupProof> {
    crate::l0::decode_fixed::<FalconFoldAir, Fp4>(bytes, Group::PARAMS, Group::OPENINGS)
}
pub fn decode_parent<const M: usize>(bytes: &[u8]) -> Result<ParentProof> {
    Capacity::from_m(M)?;
    crate::l0::decode_fixed::<FalconL1bAir<M>, Fp4>(bytes, Child::<M>::PARAMS, Child::<M>::OPENINGS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        encoding::{Mode, encode_hash},
        roster::{Member, Roster, key_id},
    };
    use falcon_512_recursion::{key_commitment, synthetic};

    #[test]
    fn leaf_interface_matches_the_shared_encoding() {
        let commitment: Word = core::array::from_fn(|i| 251 - i as u8);
        let message: Word = core::array::from_fn(|i| 17u8.wrapping_mul(i as u8));
        assert_eq!(
            falcon_512_recursion::public_words(&commitment, &message),
            slh_air::slh_public_words(&commitment, &message)
        );
    }

    #[test]
    fn parameters_match_the_blinded_layers() {
        assert_eq!(Signature::PARAMS, Layer::FalconL0.params_ext::<Fp4>());
        assert_eq!(Group::PARAMS, Layer::FalconL1a.params_ext::<Fp4>());
        assert_eq!(<Signature as ChildSpec<Fp4>>::BITS, 19);
        assert_eq!(<Group as ChildSpec<Fp4>>::BITS, 24);
        for cap in Capacity::ALL {
            assert_eq!(
                L1bSchedule::FP4_V060.params,
                Layer::L1b(cap.zk_capacity()).params_ext::<Fp4>()
            );
        }
    }

    #[test]
    fn group_program_fits() {
        let g = FalconFoldAir::new().unwrap().geometry();
        println!(
            "L1a verifier {} quorum {} lanes {:?}",
            g.verifier_end, g.quorum_end, g.alu_lanes
        );
        assert!(g.verifier_end < Signature::QUORUM_START && g.quorum_end < FOLD_PERIOD);
        assert!(g.alu_lanes.into_iter().all(|n| n < FOLD_PERIOD));
    }

    #[test]
    fn parent_and_outer_programs_fit() {
        fn check<const M: usize>() {
            let g = FalconL1bAir::<M>::new().unwrap().geometry();
            println!(
                "L1b M={M} verifier {} quorum {} lanes {:?}",
                g.verifier_end, g.quorum_end, g.alu_lanes
            );
            assert!(g.verifier_end < Group::QUORUM_START && g.quorum_end < L1B_PERIOD);
            assert!(g.alu_lanes.into_iter().all(|n| n < L1B_PERIOD));
            let g = FalconL2::<M>::new([0; 32]).unwrap().geometry();
            println!(
                "L2 M={M} verifier {} lanes {:?}",
                g.verifier_end, g.alu_lanes
            );
            assert!(g.alu_lanes.into_iter().all(|n| n < L2_ROWS));
        }
        for cap in Capacity::ALL {
            crate::by_capacity!(cap, check());
        }
    }

    #[test]
    fn unsupported_group_counts_are_rejected() {
        assert!(FalconL1bAir::<8>::new().is_err());
        assert!(FalconL2::<8>::new([0; 32]).is_err());
        assert!(decode_parent::<8>(&[]).is_err());
        assert!(decode_signature(&[]).is_err());
        assert!(decode_group(&[0; 48]).is_err());
    }

    /// One enrolled signer in slot 0. The other slots repeat its proof.
    fn one_signer(message: Word, commitment: &Word) -> (Statement, [Slot; 4]) {
        let roster = Roster::new(&[Member {
            public_key: *commitment,
            weight: 1,
        }])
        .unwrap();
        let path = roster.path(&encode_hash(key_id(commitment))).unwrap();
        let mut slots = [Slot::default(); 4];
        slots[0] = Slot::active(1, path);
        let policy = Policy::new(Mode::Unweighted, 16, 1, 1).unwrap();
        (
            Statement {
                roster_root: encode_hash(roster.root()),
                action_digest: message,
                policy_word: policy.to_bytes(),
            },
            slots,
        )
    }

    fn satisfied(air: &FalconFoldAir, main: &Columns<Fp>, public: &[Fp; 36]) -> bool {
        const WIDTH: usize = 193 + 62 + 7;
        let rows = 4 * FOLD_PERIOD;
        let challenges = [
            Fp4([fp(11), fp(7), fp(3), fp(1)]),
            Fp4([fp(5), fp(13), fp(17), fp(2)]),
        ];
        let Ok(aux) = air.auxiliary(main, public, challenges) else {
            return false;
        };
        let at = |j: usize, k: usize| match j {
            0..193 => Fp4::lift(main[j][k]),
            193..255 => Fp4::lift(air.0.fixed[k % FOLD_PERIOD][j - 193]),
            _ => aux[j - 255][k],
        };
        let public_eval = air.public_eval(public, challenges);
        let mut x = Fp::ONE;
        for i in 0..rows {
            let current: [Fp4; WIDTH] = core::array::from_fn(|j| at(j, i));
            let next: [Fp4; 40] =
                core::array::from_fn(|j| at(FalconFoldAir::NEXT_COLS[j], (i + 1) % rows));
            let mut valid = true;
            let mut count = 0;
            air.eval_constraints(
                Frame {
                    x: Fp4::lift(x),
                    current: &current,
                    next: &next,
                    public,
                    public_eval,
                    challenges,
                },
                |r| {
                    valid &= r == Fp4::ZERO;
                    count += 1;
                },
            );
            assert_eq!(count, FalconFoldAir::NUM_CONSTRAINTS);
            if !valid {
                return false;
            }
            x *= stark_core::root(rows);
        }
        true
    }

    /// Skips the native child verifier, so a rejection comes from the AIR.
    #[test]
    #[ignore = "proves one Falcon-512 leaf and evaluates 262,144 rows several times"]
    fn group_relation_rejects_tampered_children() {
        let message = [0x5c; 32];
        let (pk, sig) = synthetic::sign(1, &message);
        let commitment = key_commitment(&pk).unwrap();
        let cache = preprocess_l0().unwrap();
        let proof = prove_signature(&cache, &pk, &message, &sig, 0).unwrap();
        verify_signature(&commitment, &message, &proof).unwrap();
        let decoded = decode_signature(&proof.to_bytes()).unwrap();
        assert_eq!(decoded.to_bytes(), proof.to_bytes());
        for (key, digest) in [([0; 32], message), (commitment, [0; 32])] {
            assert!(verify_signature(&key, &digest, &proof).is_err());
        }

        let (statement, slots) = one_signer(message, &commitment);
        let air = FalconFoldAir::new().unwrap();
        let pairs = [(commitment, message); 4];
        let public = summarize(&statement, &pairs, &slots)
            .unwrap()
            .public_words(&statement)
            .unwrap();
        let trace = |child: &SignatureProof, pairs: &[(Word, Word); 4]| {
            air.0.build_trace(
                [child, &proof, &proof, &proof],
                pairs,
                &slots,
                &statement,
                &public,
            )
        };
        assert!(satisfied(&air, &trace(&proof, &pairs).unwrap(), &public));

        let mut tampered = Vec::new();
        let mut bad = proof.clone();
        bad.ood[0].0[0] += Fp::ONE;
        tampered.push(bad);
        let mut bad = proof.clone();
        bad.queries[0].main.row[0] += Fp::ONE;
        tampered.push(bad);
        let mut bad = proof.clone();
        bad.queries[29].fri[1].row[15] += Fp::ONE;
        tampered.push(bad);
        let mut bad = proof.clone();
        bad.final_poly[34].0[3] += Fp::ONE;
        tampered.push(bad);
        for bad in &tampered {
            if let Ok(main) = trace(bad, &pairs) {
                assert!(!satisfied(&air, &main, &public));
            }
        }
        // A valid proof for another key cannot fill the enrolled slot.
        let mut swapped = pairs;
        swapped[0].0[31] ^= 1;
        if let Ok(main) = trace(&proof, &swapped) {
            assert!(!satisfied(&air, &main, &public));
        }
    }
}
