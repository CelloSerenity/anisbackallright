//! AES-128 decryption of SPIM's 16-byte server challenge (offsets 248..264).

use crate::ProvisioningBinding;
use crate::algorithms::block_cipher;

// Fixed protocol parameter recovered from the macOS reference's generated
// AES tables and independently checked round-key schedule. This is not a
// provisioned account or device key. See provisioning-binding-vectors.json.
const KEY: [u8; 16] = [
    0x15, 0xd6, 0x65, 0xc6, 0x29, 0x35, 0x7e, 0xa0, 0xa1, 0x6e, 0x56, 0xfc, 0xb8, 0xc4, 0x52, 0x3b,
];

impl ProvisioningBinding {
    pub fn new_from_server_block(server_block: &[u8; 16]) -> Self {
        Self::new_from_bytes(block_cipher::decrypt(&KEY, server_block))
    }
}
