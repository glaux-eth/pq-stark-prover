//! Pinned commitments and public padding statement.
pub use quorum_air::{
    l1b::{
        QUORUM_L1A_PREP_ROOT, QUORUM_L1A_VK_DIGEST, QUORUM_L1B_PREP_ROOTS, QUORUM_L1B_VK_DIGESTS,
        check_l1b_key, l1a_key, l1b_key,
    },
    roster::{DUMMY_KEY_ID, DUMMY_PK},
};

pub const DUMMY_MSG: [u8; 32] = [
    1, 233, 138, 182, 61, 68, 120, 250, 113, 134, 245, 254, 248, 92, 117, 167, 112, 166, 82, 232,
    15, 46, 167, 181, 184, 109, 81, 235, 95, 134, 69, 215,
];

/// Only the public dummy signature is reusable. Every slot gets a fresh proof.
pub fn dummy_signature() -> slh_dsa::Signature {
    let (_, sk) = slh_dsa::keygen_internal([0x51; 16], [0x52; 16], [0x53; 16]);
    slh_dsa::sign_pure(&sk, &DUMMY_MSG, None)
}
