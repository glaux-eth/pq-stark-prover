#![forbid(unsafe_code)]

use std::fmt::Write;

use pq_field::{Fp, Fp3, P};
use pq_hash::keccak256;
use quorum_air::l0::{self, SlhProof};
use quorum_air::{
    encoding::{Mode, Policy, encode_hash},
    fold::{FoldError, GroupSummary, Slot, summarize},
    l1b::summarize_parent,
    roster::{Member, Roster, RosterError, key_id},
    wrap::prove_wrap,
};
use quorum_prover::{
    ActionPreimage, Approval, Caches, Capacity, ParentStatement, ProveError, ProveRequest,
    QuorumCertificate, WireError, encode_quorum_proof,
    keys::{DUMMY_KEY_ID, DUMMY_MSG, DUMMY_PK},
    prove, verify, verify_quorum_proof,
    wire::{ACTION_TAG, PROGRAM_ID, statement_hash},
};

const DIGEST: [u8; 32] = [
    39, 7, 144, 41, 197, 125, 215, 64, 69, 160, 135, 162, 125, 213, 148, 105, 251, 145, 206, 138,
    248, 117, 169, 110, 92, 76, 156, 2, 242, 240, 84, 18,
];

fn request(capacity: Capacity) -> ProveRequest {
    request_with(capacity, u32::MAX, u32::MAX)
}

fn request_with(capacity: Capacity, weight: u32, threshold: u32) -> ProveRequest {
    let vectors = [
        include_bytes!("fixtures/approval-first.bin").as_slice(),
        include_bytes!("fixtures/approval-l0.bin").as_slice(),
    ];
    make_request(capacity, weight, threshold, vectors, |_, _| DIGEST)
}

fn make_request(
    capacity: Capacity,
    weight: u32,
    threshold: u32,
    proofs: [&[u8]; 2],
    digest: impl FnOnce([u8; 48], [u8; 32]) -> [u8; 32],
) -> ProveRequest {
    let mut proofs = proofs.into_iter();
    build_request(capacity, weight, threshold, digest, |_, _, _| {
        l0::decode_l0(proofs.next().unwrap()).unwrap()
    })
}

fn build_request(
    capacity: Capacity,
    weight: u32,
    threshold: u32,
    digest: impl FnOnce([u8; 48], [u8; 32]) -> [u8; 32],
    mut prove_l0: impl FnMut(&[u8; 32], &slh_dsa::SecretKey, &[u8; 32]) -> SlhProof,
) -> ProveRequest {
    let keys = [[1, 2, 3], [4, 5, 6]].map(|[a, b, c]| {
        let (public, secret) = slh_dsa::keygen_internal([a; 16], [b; 16], [c; 16]);
        (
            Member {
                public_key: public.to_bytes(),
                weight,
            },
            secret,
        )
    });
    let members = keys.each_ref().map(|(member, _)| *member);
    let roster = Roster::new(&members).unwrap();
    let roster_root = encode_hash(roster.root());
    let policy_word = Policy::new(Mode::Weighted, capacity as u8, threshold, 1)
        .unwrap()
        .to_bytes();
    let stmt = ParentStatement {
        roster_root,
        action_digest: digest(roster_root, policy_word),
        policy_word,
    };
    let mut approvals: Vec<_> = keys
        .iter()
        .map(|(member, secret)| {
            let path = roster
                .path(&encode_hash(key_id(&member.public_key)))
                .unwrap();
            Approval {
                public_key: member.public_key,
                weight: member.weight,
                index: path.index,
                path: path.siblings,
                l0: prove_l0(&member.public_key, secret, &stmt.action_digest),
            }
        })
        .collect();
    approvals.sort_unstable_by_key(|a| core::cmp::Reverse(a.index));
    ProveRequest {
        stmt,
        roster,
        approvals,
    }
}

#[test]
fn dummy() {
    let (pk, _) = slh_dsa::keygen_internal([0x51; 16], [0x52; 16], [0x53; 16]);
    assert_eq!(pk.to_bytes(), DUMMY_PK);
    assert_eq!(key_id(&DUMMY_PK), DUMMY_KEY_ID);
    assert_eq!(keccak256(b"glaux.quorum.dummy.l0.v1"), DUMMY_MSG);

    let proof = l0::decode_l0(include_bytes!("fixtures/dummy.bin")).unwrap();
    let member = Member {
        public_key: DUMMY_PK,
        weight: 1,
    };
    assert!(matches!(
        Roster::new(&[member]),
        Err(RosterError::DummyKeyEnrolled)
    ));

    let roster = Roster::new(&[]).unwrap();
    let statement = ParentStatement {
        roster_root: encode_hash(roster.root()),
        action_digest: DUMMY_MSG,
        policy_word: Policy::new(Mode::Unweighted, 16, 1, 1).unwrap().to_bytes(),
    };
    let pairs = [(DUMMY_PK, DUMMY_MSG); 4];
    let empty = [Slot::default(); 4];
    l0::verify_slh_l0(&l0::slh_l0_key(), &DUMMY_PK, &DUMMY_MSG, &proof).unwrap();
    let summary = summarize(&statement, &pairs, &empty).unwrap();
    assert_eq!(summary, GroupSummary::default());
    let mut active = empty;
    active[0] = Slot::active(1, Default::default());
    assert_eq!(
        summarize(&statement, &pairs, &active),
        Err(FoldError::DummyKeyEnrolled)
    );
}

/// Each defective request is refused before any recursive proof is built.
fn reject_requests(capacity: Capacity, caches: &Caches) {
    type MutationCase = (&'static str, fn(&mut ProveRequest), ProveError);
    let cases: [MutationCase; 9] = [
        (
            "no approvals",
            |r| r.approvals.clear(),
            ProveError::EmptyQuorum,
        ),
        (
            "policy version",
            |r| r.stmt.policy_word[0] = 2,
            ProveError::Policy,
        ),
        (
            "capacity of another key",
            |r| r.stmt.policy_word[3] = if r.stmt.policy_word[3] == 16 { 64 } else { 16 },
            ProveError::Capacity,
        ),
        (
            "foreign roster root",
            |r| r.stmt.roster_root[31] ^= 1,
            ProveError::NotEnrolled,
        ),
        (
            "claimed weight",
            |r| r.approvals[0].weight -= 1,
            ProveError::NotEnrolled,
        ),
        (
            "leaf index",
            |r| r.approvals[0].index ^= 1,
            ProveError::NotEnrolled,
        ),
        (
            "sibling",
            |r| r.approvals[0].path[0][0] += Fp::ONE,
            ProveError::NotEnrolled,
        ),
        (
            "signature over another digest",
            |r| r.stmt.action_digest[0] ^= 1,
            ProveError::BadSignature,
        ),
        (
            "repeated signer",
            |r| {
                let repeated = request(Capacity::C16).approvals.remove(0);
                r.approvals.push(repeated);
            },
            ProveError::DuplicateKey,
        ),
    ];
    for (label, change, error) in cases {
        let mut req = request(capacity);
        change(&mut req);
        assert!(
            matches!(prove(&req, caches), Err(actual) if actual == error),
            "{label}"
        );
    }
    // Two unit weights cannot reach a threshold of three.
    let short = request_with(capacity, 1, 3);
    assert!(matches!(prove(&short, caches), Err(ProveError::Threshold)));
}

/// The proof binds every statement field and the capacity, and no section
/// of the proof can be altered.
fn reject_tampering(mut certificate: QuorumCertificate) {
    // Roster root, action digest, mode, capacity, threshold and epoch.
    for byte in [0, 32, 47, 48, 81, 83, 91, 98] {
        certificate.statement[byte] ^= 1;
        assert!(verify(&certificate).is_err(), "statement byte {byte}");
        certificate.statement[byte] ^= 1;
    }

    let genuine = certificate.capacity;
    let other = Capacity::ALL.into_iter().find(|&c| c != genuine).unwrap();
    certificate.capacity = other;
    assert_eq!(verify(&certificate), Err(ProveError::Capacity));
    certificate.statement[83] = other as u8;
    assert!(verify(&certificate).is_err(), "proof under another key");
    certificate.statement[83] = genuine as u8;
    certificate.capacity = genuine;

    certificate.l1b.nonce ^= 1;
    assert!(verify(&certificate).is_err(), "nonce");
    certificate.l1b.nonce ^= 1;

    certificate.l1b.main[0] += Fp::ONE;
    assert!(verify(&certificate).is_err(), "main commitment");
    certificate.l1b.main[0] -= Fp::ONE;

    for limb in [21, 24] {
        certificate.l1b.queries[0].quotient.row[limb] += Fp::ONE;
        assert!(verify(&certificate).is_err(), "quotient or mask");
        certificate.l1b.queries[0].quotient.row[limb] -= Fp::ONE;
    }
    certificate.l1b.queries[0].main.salt.as_mut().unwrap()[31] ^= 1;
    assert!(verify(&certificate).is_err(), "salt");
    certificate.l1b.queries[0].main.salt.as_mut().unwrap()[31] ^= 1;
    certificate.l1b.final_poly[64] += Fp3::ONE;
    assert!(verify(&certificate).is_err(), "highest coefficient");
    certificate.l1b.final_poly[64] -= Fp3::ONE;
    certificate.l1b.ood[258] += Fp3::ONE;
    assert!(verify(&certificate).is_err(), "U7");
    certificate.l1b.ood[258] -= Fp3::ONE;
    certificate.l1b.ood[0] += Fp3::ONE;
    assert!(verify(&certificate).is_err(), "out-of-domain value");
    certificate.l1b.ood[0] -= Fp3::ONE;

    certificate.l1b.final_poly[0] += Fp3::ONE;
    assert!(verify(&certificate).is_err(), "final polynomial");
    certificate.l1b.final_poly[0] -= Fp3::ONE;

    certificate.l1b.queries[0].main.row[0] += Fp::ONE;
    assert!(verify(&certificate).is_err(), "main opening");
    certificate.l1b.queries[0].main.row[0] -= Fp::ONE;

    verify(&certificate).unwrap();
}

fn e2e<const M: usize>(mut req: ProveRequest, capacity: Capacity) -> QuorumCertificate {
    let members = req.roster.members();
    assert!(members[0].0 < members[1].0);
    let mut groups = [GroupSummary::default(); M];
    groups[0] = GroupSummary {
        count: 2,
        weight: 2 * u64::from(u32::MAX),
        min: key_id(&members[0].1.public_key),
        max: key_id(&members[1].1.public_key),
    };
    assert_eq!(summarize_parent(&req.stmt, &groups).unwrap(), groups[0]);
    let caches = Caches::new(capacity).unwrap();
    reject_requests(capacity, &caches);
    let certificate = prove(&req, &caches).unwrap();
    assert_eq!(certificate.statement, req.stmt.to_bytes());
    verify(&certificate).unwrap();

    req.approvals[0].public_key = DUMMY_PK;
    req.approvals[0].l0 = l0::decode_l0(include_bytes!("fixtures/dummy.bin")).unwrap();
    assert!(matches!(
        prove(&req, &caches),
        Err(ProveError::DummyKeyEnrolled)
    ));
    certificate
}

fn execute_preimage(root: [u8; 48], policy: [u8; 32]) -> ActionPreimage {
    let mut words = [[0u8; 32]; 14];
    words[0] = ACTION_TAG;
    words[1][31] = 1;
    words[2][31] = 0x11;
    words[3] = PROGRAM_ID;
    words[4..6].as_flattened_mut()[..48].copy_from_slice(&root);
    words[6] = policy;
    words[8][31] = 0x22;
    words[10][24..].copy_from_slice(&100_000u64.to_be_bytes());
    words[11] = keccak256(b"");
    words[13][24..].copy_from_slice(&3600u64.to_be_bytes());
    ActionPreimage::Execute(words)
}

#[test]
#[ignore = "regenerates the execute approval proofs"]
fn export_wire_approvals() {
    let cache = l0::preprocess_slh_l0().unwrap();
    let mut i = 0;
    build_request(
        Capacity::C16,
        u32::MAX,
        u32::MAX,
        |root, policy| keccak256(execute_preimage(root, policy).as_bytes()),
        |public, secret, digest| {
            let signature = slh_dsa::sign_pure(secret, digest, None);
            let proof = l0::prove_slh_l0(&cache, public, digest, &signature).unwrap();
            i += 1;
            let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/wire-approval-{i}.bin"));
            std::fs::write(file, proof.to_bytes()).unwrap();
            proof
        },
    );
}

const CONTROLLER_CALLDATA: &[u8] = b"quorum";
const CONTROLLER_WIRE_BYTES: usize = 103_993;

fn controller_fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/quorum")
}

fn controller_preimage(root: [u8; 48], policy: [u8; 32]) -> ActionPreimage {
    let ActionPreimage::Execute(mut words) = execute_preimage(root, policy) else {
        unreachable!()
    };
    // The test deploys five helpers and the verifier before creating the controller.
    words[2][12..].copy_from_slice(&[
        0x1d, 0x14, 0x99, 0xe6, 0x22, 0xd6, 0x96, 0x89, 0xcd, 0xf9, 0x00, 0x4d, 0x05, 0xec, 0x54,
        0x7d, 0x65, 0x0f, 0xf2, 0x11,
    ]);
    words[7][31] = 1;
    words[8][30..].copy_from_slice(&0x1000u16.to_be_bytes());
    words[9][31] = 1;
    words[11] = keccak256(CONTROLLER_CALLDATA);
    ActionPreimage::Execute(words)
}

fn controller_fixture_metadata(action: &ActionPreimage, hash: [u8; 32], wire: &[u8]) -> String {
    let ActionPreimage::Execute(words) = action else {
        unreachable!()
    };
    let hex = |bytes: &[u8]| {
        let mut output = String::from("0x");
        for byte in bytes {
            write!(output, "{byte:02x}").unwrap();
        }
        output
    };
    let number = |word: usize| u64::from_be_bytes(words[word][24..].try_into().unwrap());
    format!(
        r#"{{
  "statementHash": "{}",
  "policyWord": "{}",
  "rosterRoot": "{}",
  "wireBytes": {},
  "wireKeccak256": "{}",
  "chainId": {},
  "controller": "{}",
  "calldata": "{}",
  "action": {{
    "nonce": {},
    "target": "{}",
    "value": {},
    "gasLimit": {},
    "calldataHash": "{}",
    "validAfter": {},
    "validUntil": {}
  }}
}}
"#,
        hex(&hash),
        hex(&words[6]),
        hex(&words[4..6].as_flattened()[..48]),
        wire.len(),
        hex(&keccak256(wire)),
        number(1),
        hex(&words[2][12..]),
        hex(CONTROLLER_CALLDATA),
        number(7),
        hex(&words[8][12..]),
        number(9),
        number(10),
        hex(&words[11]),
        number(12),
        number(13)
    )
}

#[test]
fn verify_committed_controller_fixture() {
    let dir = controller_fixture_dir();
    let wire = std::fs::read(dir.join("controller-execute.bin")).unwrap();
    assert_eq!(wire.len(), CONTROLLER_WIRE_BYTES);

    let statement = wire.first_chunk::<112>().unwrap();
    let ParentStatement {
        roster_root,
        action_digest,
        policy_word,
    } = ParentStatement::from_bytes(*statement);
    let action = controller_preimage(roster_root, policy_word);
    assert_eq!(keccak256(action.as_bytes()), action_digest);
    assert_eq!(&wire[113..113 + 448], action.as_bytes());

    // The final eight bytes of the L2 header carry the grinding witness, pinned by wireKeccak256.
    let outer = 113 + 448 + quorum_air::wrap::CONTEXT_BYTES;
    assert_ne!(&wire[outer + 4752..outer + 4760], &[0u8; 8]);

    let hash = statement_hash(statement);
    verify_quorum_proof(hash, policy_word, &wire).unwrap();
    reject_wire_tampering(hash, policy_word, &wire);
    assert_eq!(
        std::fs::read_to_string(dir.join("controller-execute.json")).unwrap(),
        controller_fixture_metadata(&action, hash, &wire)
    );
}

#[test]
#[ignore = "regenerates the Solidity integration fixture"]
fn export_controller_fixture() {
    let capacity = Capacity::C16;
    let l0_cache = l0::preprocess_slh_l0().unwrap();
    let request = build_request(
        capacity,
        u32::MAX,
        u32::MAX,
        |root, policy| keccak256(controller_preimage(root, policy).as_bytes()),
        |public, secret, digest| {
            let signature = slh_dsa::sign_pure(secret, digest, None);
            let proof = l0::prove_slh_l0(&l0_cache, public, digest, &signature).unwrap();
            eprintln!("Proved one L0 approval");
            proof
        },
    );
    drop(l0_cache);
    let certificate = prove(&request, &Caches::new(capacity).unwrap()).unwrap();
    eprintln!("Proved the L1a and L1b folds");
    let hash = statement_hash(&certificate.statement);
    let wrapped = prove_wrap::<4>(&request.stmt, hash, &certificate.l1b).unwrap();
    let action = controller_preimage(request.stmt.roster_root, request.stmt.policy_word);
    let wire = encode_quorum_proof(&certificate.statement, &action, &wrapped);
    verify_quorum_proof(hash, request.stmt.policy_word, &wire).unwrap();
    let dir = controller_fixture_dir();
    std::fs::write(
        dir.join("controller-execute.json"),
        controller_fixture_metadata(&action, hash, &wire),
    )
    .unwrap();
    std::fs::write(dir.join("controller-execute.bin"), &wire).unwrap();
    println!(
        "Verified controller execute wire proof: {} bytes",
        wire.len()
    );
}

/// Every section of a complete execute proof is bound, and each check that
/// precedes proof verification reports its own error.
fn reject_wire_tampering(hash: [u8; 32], policy: [u8; 32], wire: &[u8]) {
    const PREIMAGE: usize = 113;
    const CONTEXT: usize = PREIMAGE + 448;
    const OUTER: usize = CONTEXT + quorum_air::wrap::CONTEXT_BYTES;
    const MULTIPROOF: usize = OUTER + 4760;
    let check = |bad: &[u8]| verify_quorum_proof(hash, policy, bad);
    let set = |at: usize, bytes: &[u8]| {
        let mut bad = wire.to_vec();
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        check(&bad)
    };
    let flip = |at: usize| set(at, &[wire[at] ^ 1]);

    let mut other = hash;
    other[0] ^= 1;
    assert_eq!(
        verify_quorum_proof(other, policy, wire),
        Err(WireError::Statement)
    );
    let mut other = policy;
    other[11] ^= 1;
    assert_eq!(
        verify_quorum_proof(hash, other, wire),
        Err(WireError::Policy)
    );
    for at in [0, 32, 47, 48, 80, 111] {
        assert_eq!(flip(at), Err(WireError::Statement), "statement byte {at}");
    }
    assert_eq!(set(112, &[3]), Err(WireError::Tag));
    // Both other layouts require a different domain from the action tag.
    assert_eq!(set(112, &[2]), Err(WireError::Preimage));
    assert_eq!(set(112, &[1]), Err(WireError::Preimage));
    assert_eq!(flip(PREIMAGE + 63), Err(WireError::Preimage));

    let modulus = P.to_be_bytes();
    for at in [CONTEXT, CONTEXT + 9016, OUTER + 96, OUTER + 4744] {
        assert_eq!(set(at, &modulus), Err(WireError::Canonical), "word {at}");
    }
    assert_eq!(flip(CONTEXT + 335), Err(WireError::UnusedRoot));

    // Roots, the first and last bytes of each field section, and both nonces.
    for at in [0, 48, 96, 144, 336, 7463, 7464, 9023, 9024, 9031] {
        assert!(flip(CONTEXT + at).is_err(), "context byte {at}");
    }
    for at in [0, 48, 96, 3047, 3048, 3192, 4751, 4752, 4759] {
        assert!(flip(OUTER + at).is_err(), "outer byte {at}");
    }

    // The header is intact, so these reach the multiproof decoder.
    assert_eq!(set(MULTIPROOF, &modulus), Err(WireError::Multiproof));
    assert_eq!(flip(MULTIPROOF + 7), Err(WireError::Multiproof));
    assert_eq!(flip(wire.len() - 1), Err(WireError::Multiproof));
}

#[test]
fn e2e_m4() {
    let capacity = Capacity::C16;
    let request = make_request(
        capacity,
        u32::MAX,
        u32::MAX,
        [
            include_bytes!("fixtures/wire-approval-1.bin"),
            include_bytes!("fixtures/wire-approval-2.bin"),
        ],
        |root, policy| keccak256(execute_preimage(root, policy).as_bytes()),
    );
    let statement = request.stmt;
    let certificate = e2e::<4>(request, capacity);
    let hash = statement_hash(&certificate.statement);
    let wrapped = prove_wrap::<4>(&statement, hash, &certificate.l1b).unwrap();
    let action = execute_preimage(statement.roster_root, statement.policy_word);
    let mut wire = encode_quorum_proof(&certificate.statement, &action, &wrapped);
    verify_quorum_proof(hash, statement.policy_word, &wire).unwrap();
    println!(
        "Complete quorum wire proof (capacity 16): {} bytes",
        wire.len()
    );
    reject_wire_tampering(hash, statement.policy_word, &wire);
    wire.push(0);
    assert_eq!(
        verify_quorum_proof(hash, statement.policy_word, &wire),
        Err(WireError::Multiproof)
    );
    wire.pop();
    wire.pop();
    assert_eq!(
        verify_quorum_proof(hash, statement.policy_word, &wire),
        Err(WireError::Multiproof)
    );
    reject_tampering(certificate);
}

#[test]
#[ignore = "full proving at capacity 64"]
fn e2e_m16() {
    reject_tampering(e2e::<16>(request(Capacity::C64), Capacity::C64));
}

#[test]
#[ignore = "full proving at capacity 128"]
fn e2e_m32() {
    reject_tampering(e2e::<32>(request(Capacity::C128), Capacity::C128));
}

/// A structural regression test only. Sampling two proofs cannot establish ZK.
#[test]
#[ignore = "two fresh four-layer proofs over disjoint subsets"]
fn disjoint_signer_subsets() {
    let keys = [(1, 3), (4, 1), (7, 1)].map(|(i, weight)| {
        let (pk, sk) = slh_dsa::keygen_internal([i; 16], [i + 1; 16], [i + 2; 16]);
        (
            Member {
                public_key: pk.to_bytes(),
                weight,
            },
            sk,
        )
    });
    let members = keys.each_ref().map(|(m, _)| *m);
    let roster = Roster::new(&members).unwrap();
    let roster_root = encode_hash(roster.root());
    let policy_word = Policy::new(Mode::Weighted, 16, 2, 1).unwrap().to_bytes();
    let action = execute_preimage(roster_root, policy_word);
    let action_digest = keccak256(action.as_bytes());
    let stmt = ParentStatement {
        roster_root,
        action_digest,
        policy_word,
    };
    let hash = statement_hash(&stmt.to_bytes());
    let caches = Caches::new(Capacity::C16).unwrap();
    let run = |subset: std::ops::Range<usize>| {
        let l0 = l0::preprocess_slh_l0().unwrap();
        let approvals = keys[subset]
            .iter()
            .map(|(m, sk)| {
                let path = roster.path(&encode_hash(key_id(&m.public_key))).unwrap();
                let sig = slh_dsa::sign_pure(sk, &action_digest, None);
                Approval {
                    public_key: m.public_key,
                    weight: m.weight,
                    index: path.index,
                    path: path.siblings,
                    l0: l0::prove_slh_l0(&l0, &m.public_key, &action_digest, &sig).unwrap(),
                }
            })
            .collect();
        drop(l0);
        let req = ProveRequest {
            stmt,
            roster: Roster::new(&members).unwrap(),
            approvals,
        };
        let cert = prove(&req, &caches).unwrap();
        let wrapped = prove_wrap::<4>(&stmt, hash, &cert.l1b).unwrap();
        let wire = encode_quorum_proof(&cert.statement, &action, &wrapped);
        verify_quorum_proof(hash, policy_word, &wire).unwrap();
        (wire, cert.l1b)
    };
    // One signer of weight three versus two signers of total weight two.
    let (a, left) = run(0..1);
    let (b, right) = run(1..3);
    assert_eq!(&a[..561], &b[..561]);
    // Multiproof lengths depend on query collisions, so compare fixed sections.
    let outer = 561 + quorum_air::wrap::CONTEXT_BYTES;
    for (offset, sections) in [
        (561, &[0, 48, 96, 144, 192, 240, 288, 336, 7464, 9024][..]),
        (outer, &[0, 48, 96, 3048, 3096, 3144, 3192, 4752][..]),
    ] {
        for w in sections.windows(2) {
            let range = offset + w[0]..offset + w[1];
            if offset == 561 && w[0] == 288 {
                assert_eq!(a[range.clone()], [0; 48]);
                assert_eq!(b[range], [0; 48]);
            } else {
                assert_ne!(a[range.clone()], b[range]);
            }
        }
    }
    for i in 0..17 {
        let start = outer + 4760 + i * 592;
        assert_ne!(a[start..start + 32], b[start..start + 32]);
    }
    for (l, r) in left.queries.iter().zip(&right.queries) {
        assert_ne!(l.main.salt, r.main.salt);
        assert_ne!(l.quotient.salt, r.quotient.salt);
        assert_ne!(l.aux.as_ref().unwrap().salt, r.aux.as_ref().unwrap().salt);
        for (x, y) in l.fri.iter().zip(&r.fri) {
            assert_ne!(x.salt, y.salt);
        }
    }
}
