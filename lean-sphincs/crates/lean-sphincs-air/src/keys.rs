//! Poseidon2W12 fixed commitments and transcript states before public inputs.
use crate::{DomainPad, LeanSphincsKey, PARAMS, PERIOD, ROWS};
use pq_field::Fp;

const ROOTS: [[u64; 6]; 2] = [
    [
        13887065854038596400,
        4919660243362533019,
        13834414542342890294,
        16678799074505115573,
        13865324532433570256,
        13724631973137116785,
    ],
    [
        2433961187516483416,
        4728452722618357612,
        13118580021825440760,
        18117859929854229629,
        13728448278784843648,
        9366549164435179754,
    ],
];
const PREFIXES: [[u64; 6]; 2] = [
    [
        11775338762035142297,
        4991038033930679818,
        9976851266047575764,
        14406184730343429621,
        5617023717326781235,
        6595678212724384447,
    ],
    [
        11427319135004197710,
        2014702724417910886,
        1093139424027456581,
        8705787986409875186,
        15954598790088251513,
        13082258575909646119,
    ],
];

fn profile(pad: DomainPad) -> usize {
    match pad {
        DomainPad::Keccak256 => 0,
        DomainPad::Shake256 => 1,
    }
}

pub fn lean_sphincs_l0_key(pad: DomainPad) -> LeanSphincsKey {
    LeanSphincsKey {
        n: ROWS,
        period: PERIOD,
        params: PARAMS,
        root: Some(ROOTS[profile(pad)].map(|x| Fp::from_canonical_checked(x).unwrap())),
    }
}

pub fn vk_digest_lean_sphincs_l0(pad: DomainPad) -> [Fp; 6] {
    PREFIXES[profile(pad)].map(|x| Fp::from_canonical_checked(x).unwrap())
}
