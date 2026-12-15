//! Translate public batch data into ordered signature verification inputs.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod erc4337_glaux_v1;

pub trait StatementBridge {
    type Statement;
    type Error;
    fn reconstruct_statement(
        public_inputs_hash: [u8; 32],
        program_id: [u8; 32],
        scheme_id: u8,
        bridge_bytes: &[u8],
    ) -> Result<Self::Statement, Self::Error>;
}
pub mod erc4337_glaux_slh_v1;
pub mod erc4337_glaux_v2;
