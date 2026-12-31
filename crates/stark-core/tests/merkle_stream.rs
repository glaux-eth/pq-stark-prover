#![forbid(unsafe_code)]

use pq_field::Fp;
use pq_hash::{GenericMerkleTree, K384, Poseidon2W12};
use stark_core::{Error, Hash, merkle_stream::StreamingMerkleTree};
use std::collections::BTreeSet;

fn row(i: usize) -> [Fp; 3] {
    let x = Fp::from(i as u32);
    [x, x * x, -x - Fp::ONE]
}

// Independent reference from full paths. At each height a sibling is
// implicit when another queried leaf descends from it.
fn reference<H: Hash>(tree: &GenericMerkleTree<H>, ids: &[usize]) -> Vec<u8> {
    let unique: BTreeSet<_> = ids.iter().copied().collect();
    let mut out = Vec::new();
    let mut frontier = Vec::new();
    for i in unique {
        out.extend(row(i).into_iter().flat_map(Fp::to_be_bytes));
        frontier.push((i, tree.open(i).unwrap()));
    }
    for h in 0..frontier[0].1.siblings.len() {
        for (i, path) in &frontier {
            if !frontier.iter().any(|(j, _)| *j == i ^ 1) {
                H::encode(path.siblings[h], &mut out);
            }
        }
        for (i, _) in &mut frontier {
            *i /= 2;
        }
        frontier.dedup_by_key(|(i, _)| *i);
    }
    out
}

fn parity<H: Hash>() {
    for d in [4, 8, 12, 16] {
        let n = 1 << d;
        let full =
            GenericMerkleTree::<H>::from_hashes((0..n).map(|i| H::hash_leaf(&row(i))).collect())
                .unwrap();
        for k in [0, d / 2, d - 2, d] {
            let chunk = 1 << k;
            let mut next = 0;
            let tree = StreamingMerkleTree::<H>::commit(n, k, |i| {
                assert_eq!(i, next);
                next += 1;
                row(i)
            })
            .unwrap();
            assert_eq!(next, n);
            assert_eq!(tree.root(), full.root());
            assert_eq!(tree.full_tree_bytes(), (2 * n - 1) * 48);
            assert_eq!(tree.retained_bytes(), (2 * (n / chunk) - 1) * 48);
            assert_eq!(tree.scratch_bytes(), chunk * 48);
            let single = tree.open(n - 1, row).unwrap();
            assert_eq!(single.siblings, full.open(n - 1).unwrap().siblings);
            let ids = [n - 1, 1, 0, n / 2, n / 2 - 1, 1, 2, 3, n - 1];
            let paths = tree.open_many(&ids, row).unwrap();
            assert_eq!(paths.len(), ids.len());
            for (&i, path) in ids.iter().zip(paths) {
                assert_eq!(path.siblings, full.open(i).unwrap().siblings);
                assert!(path.verify(full.root(), n, i, &row(i)));
            }
            for queries in [&ids[..], &[0], &[2, 3], &[3, 3, 3]] {
                assert_eq!(
                    tree.multiproof(queries, row).unwrap(),
                    reference(&full, queries)
                );
            }
        }
    }
}

#[test]
fn k384_parity() {
    parity::<K384>();
}

#[test]
fn poseidon2_w12_parity() {
    parity::<Poseidon2W12>();
}

// Retained groups change memory and replay work, never a root or a path.
fn grouped_parity<H: Hash>() {
    for (d, k) in [(4, 4), (8, 6), (13, 13), (14, 12), (16, 14)] {
        let n = 1usize << d;
        let leaf = |i: usize| H::hash_leaf(&row(i));
        let full = GenericMerkleTree::<H>::from_hashes((0..n).map(leaf).collect()).unwrap();
        for g in [0, 1, 4, k - 1, k] {
            let tree = StreamingMerkleTree::<H>::commit_grouped(n, k, g, |start, buf| {
                assert_eq!(start % (1 << k), 0);
                buf.extend((start..start + (1 << k)).map(leaf));
                Ok(())
            })
            .unwrap();
            assert_eq!(tree.root(), full.root());
            assert_eq!(tree.group_len(), 1 << g);
            assert_eq!(tree.retained_bytes(), (2 * (n >> g) - 1) * 48);
            assert_eq!(tree.scratch_bytes(), (1 << k) * 48);
            let ids = [n - 1, 1, 0, n / 2, n / 2 - 1, 1, 2, 3, n - 1];
            let touched: BTreeSet<_> = ids.iter().map(|i| i >> g).collect();
            let expected: Vec<_> = touched
                .into_iter()
                .flat_map(|id| id << g..(id + 1) << g)
                .collect();
            let mut calls = Vec::new();
            let paths = tree
                .open_hashes(&ids, |i| {
                    calls.push(i);
                    leaf(i)
                })
                .unwrap();
            assert_eq!(calls, expected);
            assert_eq!(paths.len(), ids.len());
            for (&i, path) in ids.iter().zip(paths) {
                assert_eq!(path.siblings, full.open(i).unwrap().siblings);
            }
            assert_eq!(tree.multiproof(&ids, row).unwrap(), reference(&full, &ids));
            // A changed leaf in a touched group is rejected.
            assert_eq!(
                tree.open_hashes(&ids, |i| leaf(if i == 1 { 4 } else { i }))
                    .unwrap_err(),
                Error::Merkle
            );
        }
    }
}

#[test]
fn retained_groups_match_full_trees() {
    grouped_parity::<K384>();
    grouped_parity::<Poseidon2W12>();
}

#[test]
fn reject_groups_larger_than_chunks() {
    for (n, k, g) in [(16, 2, 3), (16, 4, 5), (16, 2, u32::MAX), (0, 0, 0)] {
        assert!(matches!(
            StreamingMerkleTree::<K384>::commit_grouped(n, k, g, |_, _| unreachable!()),
            Err(Error::Parameters)
        ));
    }
}

#[test]
fn only_touched_chunks_are_replayed_once() {
    let tree = StreamingMerkleTree::<K384>::commit(256, 4, row).unwrap();
    let ids = [255, 17, 16, 255, 19, 17, 240];
    let expected: Vec<_> = (16..32).chain(240..256).collect();
    let mut calls = Vec::new();
    tree.open_many(&ids, |i| {
        calls.push(i);
        row(i)
    })
    .unwrap();
    assert_eq!(calls, expected);
    calls.clear();
    tree.multiproof(&ids, |i| {
        calls.push(i);
        row(i)
    })
    .unwrap();
    assert_eq!(calls, expected);
}

#[test]
fn singleton_and_fully_opened_tree_have_no_missing_siblings() {
    for n in [1usize, 16] {
        let tree = StreamingMerkleTree::<Poseidon2W12>::commit(n, n.ilog2() / 2, row).unwrap();
        let ids: Vec<_> = (0..n).rev().collect();
        let bytes: Vec<_> = (0..n).flat_map(row).flat_map(Fp::to_be_bytes).collect();
        assert_eq!(tree.multiproof(&ids, row).unwrap(), bytes);
        assert!(
            tree.open(0, row)
                .unwrap()
                .verify(tree.root(), n, 0, &row(0))
        );
    }
}

#[test]
fn custom_leaf_hashes_preserve_paths_and_detect_changed_chunks() {
    let leaf = |i| K384::hash_leaf(&[Fp::ONE, Fp::from(i as u32)]);
    let tree = StreamingMerkleTree::<K384>::commit_from_hashes(64, 3, leaf).unwrap();
    let full = GenericMerkleTree::<K384>::from_hashes((0..64).map(leaf).collect()).unwrap();
    assert_eq!(tree.root(), full.root());
    let ids = [11, 48, 11];
    let paths = tree.open_hashes(&ids, leaf).unwrap();
    for (path, i) in paths.iter().zip(ids) {
        assert_eq!(path.siblings, full.open(i).unwrap().siblings);
    }
    assert_eq!(
        tree.open_hashes(&ids, |i| leaf(if i == 9 { 10 } else { i }))
            .unwrap_err(),
        Error::Merkle
    );
}

#[test]
fn reject_invalid_shapes_before_generating_leaves() {
    for (n, k) in [
        (0, 0),
        (3, 1),
        (8, 4),
        (8, u32::MAX),
        (1usize << (usize::BITS - 1), 0),
    ] {
        assert!(matches!(
            StreamingMerkleTree::<K384>::commit_from_hashes(n, k, |_| unreachable!()),
            Err(Error::Parameters)
        ));
    }
    let tree = StreamingMerkleTree::<K384>::commit(16, 2, row).unwrap();
    let unexpected = |_| -> [Fp; 3] { unreachable!() };
    assert_eq!(tree.open(16, unexpected).unwrap_err(), Error::Shape);
    for ids in [&[][..], &[0, 16], &[usize::MAX, 1]] {
        assert_eq!(tree.open_many(ids, unexpected).unwrap_err(), Error::Shape);
        assert_eq!(tree.multiproof(ids, unexpected), Err(Error::Shape));
    }
}

#[test]
fn reject_mixed_width_payloads_and_inconsistent_rows() {
    let rows = [vec![Fp::ONE], vec![Fp::ONE, Fp::ONE]];
    let tree = StreamingMerkleTree::<K384>::commit(2, 1, |i| &rows[i]).unwrap();
    assert_eq!(tree.multiproof(&[1, 0], |i| &rows[i]), Err(Error::Shape));
    assert_eq!(tree.multiproof(&[0], row), Err(Error::Merkle));
}

#[test]
fn bulk_generators_visit_each_chunk_once_and_check_lengths() {
    type Tree = StreamingMerkleTree<K384>;
    let mut starts = Vec::new();
    let mut fill = |start, buf: &mut Vec<_>| {
        starts.push(start);
        assert!(buf.is_empty());
        buf.extend((start..start + 8).map(|i| K384::hash_leaf(&row(i))));
        Ok(())
    };
    let tree = Tree::commit_from_chunks(32, 3, &mut fill).unwrap();
    let ids = [31, 8, 31, 11];
    let mut visits = Vec::new();
    let paths = tree
        .open_chunks(&ids, |start, buf, slots| {
            for &slot in slots {
                assert_eq!(ids[slot] / 8, start / 8);
                visits.push(slot);
            }
            fill(start, buf)
        })
        .unwrap();
    assert_eq!(starts, [0, 8, 16, 24, 8, 24]);
    visits.sort_unstable();
    assert_eq!(visits, [0, 1, 2, 3]);
    for (&i, path) in ids.iter().zip(paths) {
        assert!(path.verify(tree.root(), 32, i, &row(i)));
    }
    assert!(matches!(
        Tree::commit_from_chunks(32, 3, |_, _| Ok(())),
        Err(Error::Shape)
    ));
    assert_eq!(
        tree.open_chunks(&ids, |_, _, _| Ok(())).unwrap_err(),
        Error::Shape
    );
}
