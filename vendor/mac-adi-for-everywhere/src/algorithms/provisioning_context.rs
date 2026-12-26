//! SHA-256 context binding for provisioning-start CPIM.

use crate::{ProvisioningBinding, ProvisioningContext, ProvisioningMessage};
use sha2::{Digest, Sha256};

// The native hash XOR-encodes and permutes its state and constants; without
// them it's plain SHA-256. Its XOR-0xe8 boundary lives in buffers.rs, and I
// decode the fixed native suffix once at compile time.
const FIXED_SUFFIX: [u8; 24] = {
    let mut bytes = [
        0xdf, 0x7d, 0xea, 0xe4, 0xed, 0x1f, 0x98, 0xe1, 0x23, 0x16, 0x42, 0x90, 0x4d, 0x54, 0x5b,
        0xff, 0xb3, 0x45, 0x88, 0x51, 0x36, 0x42, 0x42, 0x65,
    ];
    let mut index = 0;
    while index < bytes.len() {
        bytes[index] ^= 0xe8;
        index += 1;
    }
    bytes
};

impl ProvisioningContext {
    pub fn new_from_message(message: &ProvisioningMessage, binding: &ProvisioningBinding) -> Self {
        let mut hash = Sha256::new();
        hash.update(message);
        hash.update(binding);
        hash.update(FIXED_SUFFIX);
        Self::new_from_bytes(hash.finalize().into())
    }
}
