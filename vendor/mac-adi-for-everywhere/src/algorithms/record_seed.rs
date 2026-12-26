//! AES-128-CBC encryption of the record's 32-byte OTP seed (field `320a3030`).

use crate::algorithms::block_cipher;
use crate::{EncryptedOtpSeed, OtpSeed};

const KEY: [u8; 16] = [
    0xe3, 0xcb, 0x86, 0x96, 0xdc, 0xd6, 0x92, 0x40, 0x31, 0x00, 0x91, 0xae, 0x69, 0xed, 0x2a, 0xc2,
];
const IV: [u8; 16] = [
    0x5c, 0x02, 0x2d, 0x99, 0x0d, 0xfa, 0xac, 0xbe, 0xa6, 0x94, 0xe4, 0x4d, 0x35, 0xc3, 0x31, 0x87,
];

/// Decode the observed 32-byte ciphertext field into the OTP record input.
impl OtpSeed {
    pub fn new_from_encrypted(ciphertext: &EncryptedOtpSeed) -> Self {
        let mut output = *ciphertext.as_bytes();
        block_cipher::decrypt_cbc(&KEY, &IV, &mut output);
        Self::new_from_bytes(output)
    }
}

impl EncryptedOtpSeed {
    pub fn new_from_seed(seed: &OtpSeed) -> Self {
        let mut output = *seed.as_bytes();
        block_cipher::encrypt_cbc(&KEY, &IV, &mut output);
        Self::new_from_bytes(output)
    }
}
