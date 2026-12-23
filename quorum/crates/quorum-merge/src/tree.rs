//! Balanced tree construction. A caller can compute the expected root
//! independently from authenticated leaves before accepting a proof.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreePlan {
    count: usize,
    depth: u8,
}

impl TreePlan {
    pub fn new(count: usize) -> Result<Self> {
        if !count.is_power_of_two() || !(2..=16384).contains(&count) {
            return Err(Error::Parameters);
        }
        Ok(Self {
            count,
            depth: count.ilog2().div_ceil(2) as u8,
        })
    }

    pub fn depth(self) -> u8 {
        self.depth
    }

    fn groups(self, leaves: &[MergeNode]) -> Result<impl Iterator<Item = [MergeNode; 4]> + '_> {
        if leaves.len() != self.count
            || leaves.iter().any(|leaf| {
                leaf.summary.depth != 0
                    || leaf.summary.signer_count != 1
                    || leaf.summary.min_key_id != leaf.summary.max_key_id
                    || leaf.summary.scheme_id == 0
                    || !(1..=u64::from(u32::MAX)).contains(&leaf.summary.total_weight)
                    || leaf.chain != [Fp::ZERO; 6]
            })
        {
            return Err(Error::Witness);
        }
        let width = if self.count.ilog2() % 2 == 1 { 2 } else { 4 };
        Ok(leaves.chunks_exact(width).map(|g| match g {
            [a, b] => MergeNode::pair([*a, *b]),
            [a, b, c, d] => [*a, *b, *c, *d],
            _ => unreachable!(),
        }))
    }

    pub fn root(self, leaves: &[MergeNode]) -> Result<MergeNode> {
        let mut nodes = self
            .groups(leaves)?
            .map(MergeNode::merge)
            .collect::<Result<Vec<_>>>()?;
        while nodes.len() > 1 {
            nodes = nodes
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(MergeNode::merge)
                .collect::<Result<Vec<_>>>()?;
        }
        Ok(nodes[0])
    }

    /// Keep a single frontier and cache one preprocessing per level.
    /// The caller can instead distribute groups directly with Level::prove.
    pub fn prove<E: ExtField>(
        self,
        profile: Profile,
        leaves: &[MergeNode],
    ) -> Result<(MergeNode, MergeProof<E>)>
    where
        Poseidon2W12Transcript: ExtTranscript<E>,
    {
        let mut level = Level::<E>::base(profile)?;
        let mut nodes = self
            .groups(leaves)?
            .map(|g| level.prove(g, None))
            .collect::<Result<Vec<_>>>()?;
        while nodes.len() > 1 {
            level = level.parent()?;
            nodes = nodes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|g| {
                    let children = g.each_ref().map(|(node, _)| *node);
                    let proofs = g.each_ref().map(|(_, proof)| proof);
                    level.prove(children, Some(proofs))
                })
                .collect::<Result<Vec<_>>>()?;
        }
        nodes.pop().ok_or(Error::Shape)
    }

    /// Derive the verifier from a trusted plan and profile, never from a proof.
    pub fn verifier<E: ExtField>(self, profile: Profile) -> Result<Level<E>>
    where
        Poseidon2W12Transcript: ExtTranscript<E>,
    {
        let mut level = Level::base(profile)?;
        for _ in 1..self.depth {
            level = level.parent()?
        }
        Ok(level)
    }
}
