use lean_sphincs_core::{DomainPad, MSG_LEN, N, PK_LEN, SIG_LEN, keccak};

pub const SIZE: usize = PK_LEN + MSG_LEN + SIG_LEN;
pub type Record = [u8; SIZE];

macro_rules! vector {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../../lean-sphincs-core/tests/vectors/",
            $file,
            ".bin"
        ))
    };
}

pub const VALID: [&Record; 10] = [
    vector!("key0_0"),
    vector!("key0_1"),
    vector!("key1_2"),
    vector!("key1_3"),
    vector!("second_counter"),
    vector!("counter_fedcc9c1"),
    vector!("top_leaf_fffff"),
    vector!("top_leaf_aa555"),
    vector!("top_leaf_55aaa"),
    vector!("top_leaf_80000"),
];

pub fn invalid() -> impl Iterator<Item = &'static Record> {
    let roots: &[u8; 21 * SIZE] = vector!("root_bits");
    roots.as_chunks::<SIZE>().0.iter().chain([
        vector!("sum_below_layer0"),
        vector!("sum_above_layer0"),
        vector!("sum_below_layer1"),
        vector!("sum_above_layer1"),
        vector!("sum_below_layer2"),
        vector!("sum_above_layer2"),
    ])
}

pub fn split(record: &Record) -> (&[u8; PK_LEN], &[u8; MSG_LEN], &[u8; SIG_LEN]) {
    let (pk, rest) = record.split_first_chunk().unwrap();
    let (msg, sig) = rest.split_first_chunk().unwrap();
    (pk, msg, sig.try_into().unwrap())
}

/// Synthetic SHAKE256 fixture derived with Python hashlib.shake_256.
/// All siblings, FORS openings and lower chain inputs are zero. The top
/// chains start at zero before signing. R selects top leaf 0x55aaa and the
/// three counters are the first big-endian counters giving digit sum 375.
pub fn shake() -> Record {
    let mut record = [0; SIZE];
    let (pk, rest) = record.split_at_mut(PK_LEN);
    let (msg, sig) = rest.split_at_mut(MSG_LEN);
    for (i, b) in pk[..N].iter_mut().enumerate() {
        *b = i as u8;
    }
    for (i, b) in msg.iter_mut().enumerate() {
        *b = i as u8;
    }
    pk[N..].copy_from_slice(&[
        139, 145, 115, 13, 220, 228, 147, 157, 164, 75, 177, 180, 158, 72, 146, 221, 159, 35, 217,
        215,
    ]);
    for (offset, n) in [(16, 3383588u32), (3760, 1803), (4664, 2687), (5568, 1981)] {
        sig[offset..offset + 4].copy_from_slice(&n.to_be_bytes());
    }
    let digits = [
        7, 13, 15, 13, 15, 13, 7, 10, 12, 5, 11, 5, 13, 14, 8, 0, 11, 11, 9, 12, 11, 14, 14, 12, 1,
        9, 6, 2, 1, 14, 11, 14, 8, 7, 2, 11, 0, 14, 14, 6,
    ];
    let mut buf = [0; 62];
    buf[..N].copy_from_slice(&pk[..N]);
    buf[20] = 2;
    buf[30..34].copy_from_slice(&0x55aaau32.to_be_bytes());
    for (j, d) in digits.into_iter().enumerate() {
        buf[37] = j as u8;
        buf[42..].fill(0);
        for step in 0..d {
            buf[41] = step;
            let hash = keccak::hash256(&buf, DomainPad::Shake256);
            buf[42..].copy_from_slice(&hash[..N]);
        }
        let start = 5572 + j * N;
        sig[start..start + N].copy_from_slice(&buf[42..]);
    }
    record
}
