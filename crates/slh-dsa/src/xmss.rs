use super::*;
pub(super) fn tree(
    h: &mut Hashes,
    seed: Node,
    l: usize,
    t: u64,
    leaf: usize,
    path: &mut [Node; HP],
) -> Node {
    subtree(h, AdrsC::new(l, t, TREE, 0), 0, leaf, path, |h, i| {
        let tips = wots::derive(h, seed, l, t, i, [15; LEN]);
        h.tweak(AdrsC::new(l, t, WOTS_PK, i), &tips)
    })
}
