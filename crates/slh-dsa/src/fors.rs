use super::*;
pub(super) fn sign(
    h: &mut Hashes,
    seed: Node,
    tree: u64,
    leaf: usize,
    indices: [usize; K],
    sig: &mut Vec<Node>,
) -> Node {
    let addr = AdrsC::new(0, tree, FORS_TREE, leaf);
    let secret = |h: &mut Hashes, i: usize| {
        let mut prf = AdrsC::new(0, tree, FORS_PRF, leaf);
        prf.set_tree_index(i as u32);
        h.tweak(prf, &[seed])
    };
    let roots: [Node; K] = core::array::from_fn(|i| {
        let offset = i << A;
        sig.push(secret(h, offset + indices[i]));
        let mut path = [[0; N]; A];
        let root = subtree(h, addr, offset, indices[i], &mut path, |h, j| {
            let mut a = addr;
            a.set_tree_index(j as u32);
            let sk = secret(h, j);
            h.tweak(a, &[sk])
        });
        sig.extend(path);
        root
    });
    h.tweak(AdrsC::new(0, tree, FORS_ROOTS, leaf), &roots)
}
pub(super) fn recover(
    h: &mut Hashes,
    tree: u64,
    leaf: usize,
    indices: [usize; K],
    paths: &[[Node; A + 1]; K],
) -> Node {
    let roots: [Node; K] = core::array::from_fn(|i| {
        let idx = (i << A) + indices[i];
        let mut a = AdrsC::new(0, tree, FORS_TREE, leaf);
        a.set_tree_index(idx as u32);
        let node = h.tweak(a, &[paths[i][0]]);
        h.climb(a, idx, node, &paths[i][1..])
    });
    h.tweak(AdrsC::new(0, tree, FORS_ROOTS, leaf), &roots)
}
