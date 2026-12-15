//! FIPS 205 §11.2 compressed SHA-2 addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdrsC(pub [u8; 22]);
pub const WOTS_HASH: u8 = 0;
pub const WOTS_PK: u8 = 1;
pub const TREE: u8 = 2;
pub const FORS_TREE: u8 = 3;
pub const FORS_ROOTS: u8 = 4;
pub const WOTS_PRF: u8 = 5;
pub const FORS_PRF: u8 = 6;
impl AdrsC {
    pub fn new(layer: usize, tree: u64, ty: u8, keypair: usize) -> Self {
        let mut a = Self::default();
        a.set_layer(layer as u8);
        a.set_tree(tree);
        a.set_type_and_clear(ty);
        a.set_keypair(keypair as u32);
        a
    }
    pub fn set_layer(&mut self, l: u8) {
        self.0[0] = l
    }
    pub fn set_tree(&mut self, t: u64) {
        self.0[1..9].copy_from_slice(&t.to_be_bytes())
    }
    pub fn set_type_and_clear(&mut self, t: u8) {
        self.0[9] = t;
        self.0[10..].fill(0)
    }
    pub fn set_keypair(&mut self, x: u32) {
        self.0[10..14].copy_from_slice(&x.to_be_bytes())
    }
    pub fn set_chain(&mut self, x: u32) {
        self.0[14..18].copy_from_slice(&x.to_be_bytes())
    }
    pub fn set_tree_height(&mut self, x: u32) {
        self.set_chain(x)
    }
    pub fn set_hash(&mut self, x: u32) {
        self.0[18..].copy_from_slice(&x.to_be_bytes())
    }
    pub fn set_tree_index(&mut self, x: u32) {
        self.set_hash(x)
    }
}
