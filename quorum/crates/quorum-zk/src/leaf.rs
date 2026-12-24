use crate::{
    Error, Layer, ProofRng,
    random::{Key, Purpose},
};
use pq_field::{Fp, Fp3};
use pq_hash::{
    GenericMerkleProof, K384, K384Tag, Poseidon2K384, Poseidon2W12, Poseidon2W12Sponge, StarkHasher,
};
use stark_core::ExtField;

/// Fixed preprocessing deliberately stays on StarkHasher::hash_leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tree {
    Main,
    Auxiliary,
    Quotient,
    Fri(u8),
}

impl Tree {
    pub(crate) fn tag(self) -> [u8; 2] {
        match self {
            Self::Main => [1, 0],
            Self::Auxiliary => [2, 0],
            Self::Quotient => [3, 0],
            Self::Fri(round) => [4, round],
        }
    }
}

/// Only the leaf blinding bytes and payload travel on the wire. The verifier derives the
/// domain, projected position and width from the layer and tree.
pub type LeafBlinding = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeafDomain {
    layer: Layer,
    tree: Tree,
    width: usize,
    version: u8,
}

impl LeafDomain {
    pub fn new(layer: Layer, tree: Tree) -> Result<Self, Error> {
        Self::new_ext::<Fp3>(layer, tree)
    }

    pub fn new_ext<E: ExtField>(layer: Layer, tree: Tree) -> Result<Self, Error> {
        if E::LIMBS != 4
            && matches!(
                layer,
                Layer::Fp4Compact128
                    | Layer::Fp4Compact128V2
                    | Layer::SingleStatementL2
                    | Layer::FalconL0
                    | Layer::FalconL1a
            )
        {
            return Err(Error::Parameters);
        }
        let width = match tree {
            Tree::Main => layer.dimensions::<E>().0,
            Tree::Auxiliary => match layer {
                Layer::L0 => 12 * E::LIMBS,
                Layer::FalconL0 => 3 * E::LIMBS,
                Layer::SingleStatementL2 | Layer::L1a | Layer::L1b(_) | Layer::FalconL1a => {
                    7 * E::LIMBS
                }
                Layer::L2 | Layer::Fp4Compact128 | Layer::Fp4Compact128V2 => {
                    return Err(Error::Shape);
                }
            },
            Tree::Quotient => (crate::CHUNKS + 1) * E::LIMBS,
            Tree::Fri(round) => E::LIMBS * layer.folds().get(round as usize).ok_or(Error::Shape)?,
        };
        Ok(Self {
            layer,
            tree,
            width,
            version: if E::LIMBS == 4 { 0x52 } else { 0x51 },
        })
    }

    pub fn width(self) -> usize {
        self.width
    }

    /// Blinding format version, layer (including capacity), oracle and zero-based round.
    pub fn tag(self) -> u32 {
        let [tree, round] = self.tree.tag();
        u32::from_be_bytes([self.version, self.layer.tag(), tree, round])
    }

    pub fn hash<H: LeafHasher>(
        self,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<H::Digest, Error> {
        if payload.len() != self.width || !H::supports(self.layer) {
            return Err(Error::Shape);
        }
        H::blinded_leaf(self.tag(), index, blinding, payload)
    }

    pub fn verify<H: LeafHasher>(
        self,
        root: H::Digest,
        size: usize,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
        proof: &GenericMerkleProof<H>,
    ) -> Result<(), Error> {
        if !size.is_power_of_two()
            || index as usize >= size
            || proof.siblings.len() != size.ilog2() as usize
        {
            return Err(Error::Shape);
        }
        let mut digest = self.hash::<H>(index, blinding, payload)?;
        let mut i = index;
        for &sibling in &proof.siblings {
            digest = if i & 1 == 0 {
                H::hash_pair(digest, sibling)
            } else {
                H::hash_pair(sibling, digest)
            };
            i >>= 1;
        }
        if digest != root {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

pub struct LeafKey {
    domain: LeafDomain,
    key: Key,
}

impl ProofRng {
    /// Derive once per commitment. Recompute salts by projected index for
    /// openings, including repeated draws of the same leaf.
    pub fn leaves(&mut self, tree: Tree) -> Result<LeafKey, Error> {
        self.leaves_ext::<Fp3>(tree)
    }

    pub fn leaves_ext<E: ExtField>(&mut self, tree: Tree) -> Result<LeafKey, Error> {
        let domain = LeafDomain::new_ext::<E>(self.layer, tree)?;
        Ok(LeafKey {
            domain,
            key: self.derive(tree, Purpose::Salt, 0),
        })
    }
}

impl LeafKey {
    pub fn domain(&self) -> LeafDomain {
        self.domain
    }

    pub(crate) fn opening_salt(&self, index: u32) -> Option<LeafBlinding> {
        (!self.domain.layer.unsalted()).then(|| self.blinding(index))
    }

    pub fn blinding(&self, index: u32) -> LeafBlinding {
        if self.domain.layer.unsalted() {
            return [0; 32];
        }
        let mut rng = self.key.stream(index);
        if self.domain.layer == Layer::L2 {
            return rng.block();
        }
        let words: [Fp; 4] = std::array::from_fn(|_| rng.fp());
        words
            .map(Fp::to_be_bytes)
            .as_flattened()
            .try_into()
            .unwrap()
    }

    pub fn hash<H: LeafHasher>(&self, index: u32, payload: &[Fp]) -> Result<H::Digest, Error> {
        self.domain.hash::<H>(index, self.blinding(index), payload)
    }

    /// Encode opened rows in increasing projected-index order. A draw can
    /// repeat a leaf, but it cannot supply a different payload for it.
    pub fn encode_openings(&self, rows: &[(u32, &[Fp])]) -> Result<Vec<u8>, Error> {
        let mut sorted = rows.to_vec();
        sorted.sort_unstable_by_key(|&(index, _)| index);
        let mut out = Vec::new();
        for group in sorted.chunk_by(|a, b| a.0 == b.0) {
            let (index, row) = group[0];
            if row.len() != self.domain.width || group.iter().any(|&(_, other)| other != row) {
                return Err(Error::Shape);
            }
            if let Some(s) = self.opening_salt(index) {
                out.extend(s);
            }
            out.extend(row.iter().flat_map(|x| x.to_be_bytes()));
        }
        Ok(out)
    }
}

/// Commitment backends retain their original internal node compression.
pub trait LeafHasher: StarkHasher {
    fn supports(layer: Layer) -> bool;
    fn blinded_leaf(
        tag: u32,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<Self::Digest, Error>;
}

impl LeafHasher for Poseidon2W12 {
    fn supports(layer: Layer) -> bool {
        matches!(
            layer,
            Layer::L0 | Layer::L1a | Layer::L1b(_) | Layer::FalconL0 | Layer::FalconL1a
        )
    }

    fn blinded_leaf(
        tag: u32,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<Self::Digest, Error> {
        let mut prefix = [Fp::ZERO; 6];
        prefix[0] = Fp::from(index);
        prefix[1] = Fp::from(payload.len() as u32);
        for (word, &bytes) in prefix[2..].iter_mut().zip(blinding.as_chunks::<8>().0) {
            *word = Fp::from_be_bytes_checked(bytes).ok_or(Error::Salt)?;
        }
        let mut sponge = Poseidon2W12Sponge::new(tag);
        sponge.absorb(&prefix);
        sponge.absorb(payload);
        Ok(sponge.finish())
    }
}

impl LeafHasher for Poseidon2K384 {
    fn supports(layer: Layer) -> bool {
        matches!(layer, Layer::L1b(_))
    }
    fn blinded_leaf(
        tag: u32,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<Self::Digest, Error> {
        Poseidon2W12::blinded_leaf(tag, index, blinding, payload)
    }
}

impl LeafHasher for K384 {
    fn supports(layer: Layer) -> bool {
        layer == Layer::L2
    }
    fn blinded_leaf(
        tag: u32,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<Self::Digest, Error> {
        // Typed index (domain:u32 || position:u32), width:u64, raw blinding bytes.
        let mut bytes = Vec::with_capacity(48 + 8 * payload.len());
        bytes.extend(tag.to_be_bytes());
        bytes.extend(index.to_be_bytes());
        bytes.extend((payload.len() as u64).to_be_bytes());
        bytes.extend(blinding);
        bytes.extend(payload.iter().flat_map(|x| x.to_be_bytes()));
        Ok(K384::hash(K384Tag::Leaf, &bytes))
    }
}

impl LeafHasher for pq_hash::K320 {
    fn supports(layer: Layer) -> bool {
        layer.unsalted()
    }
    fn blinded_leaf(
        tag: u32,
        index: u32,
        blinding: LeafBlinding,
        payload: &[Fp],
    ) -> Result<Self::Digest, Error> {
        if blinding != [0; 32] {
            return Err(Error::Salt);
        }
        let mut bytes = Vec::with_capacity(16 + 8 * payload.len());
        bytes.extend(tag.to_be_bytes());
        bytes.extend(index.to_be_bytes());
        bytes.extend((payload.len() as u64).to_be_bytes());
        bytes.extend(payload.iter().flat_map(|x| x.to_be_bytes()));
        Ok(Self::hash(K384Tag::Leaf, &bytes))
    }
}

#[test]
fn compact_commitment_is_typed_and_unsalted() {
    use pq_field::Fp4;
    use pq_hash::K320;
    let layer = Layer::Fp4Compact128;
    let domain = LeafDomain::new_ext::<Fp4>(layer, Tree::Fri(1)).unwrap();
    let row = [Fp::ONE; 64];
    let mut bytes = 0x52070401u32.to_be_bytes().to_vec();
    bytes.extend(9u32.to_be_bytes());
    bytes.extend(64u64.to_be_bytes());
    bytes.extend(row.map(Fp::to_be_bytes).as_flattened());
    let digest = domain.hash::<K320>(9, [0; 32], &row).unwrap();
    assert_eq!(digest, K384::hash(K384Tag::Leaf, &bytes)[..40]);
    assert!(domain.hash::<K320>(9, [1; 32], &row).is_err());
    assert!(domain.hash::<K384>(9, [0; 32], &row).is_err());
    assert!(LeafDomain::new(layer, Tree::Main).is_err());
    assert!(LeafDomain::new_ext::<Fp4>(layer, Tree::Fri(2)).is_err());
}

#[test]
fn compact_v2_domains() {
    use pq_field::Fp4;
    use pq_hash::K320;
    let layer = Layer::Fp4Compact128V2;
    for (tree, tag, width) in [
        (Tree::Main, 0x520b0100, 85),
        (Tree::Quotient, 0x520b0300, 36),
        (Tree::Fri(0), 0x520b0400, 32),
        (Tree::Fri(1), 0x520b0401, 32),
        (Tree::Fri(2), 0x520b0402, 16),
    ] {
        let domain = LeafDomain::new_ext::<Fp4>(layer, tree).unwrap();
        assert_eq!((domain.tag(), domain.width()), (tag, width));
        let row = vec![Fp::ONE; width];
        assert!(domain.hash::<K320>(0, [0; 32], &row).is_ok());
        assert!(domain.hash::<K320>(0, [1; 32], &row).is_err());
        assert!(domain.hash::<K320>(0, [0; 32], &row[1..]).is_err());
        assert!(domain.hash::<K384>(0, [0; 32], &row).is_err());
        assert!(LeafDomain::new(layer, tree).is_err());
    }
    for tree in [Tree::Auxiliary, Tree::Fri(3)] {
        assert!(LeafDomain::new_ext::<Fp4>(layer, tree).is_err());
    }
}
