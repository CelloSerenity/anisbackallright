//! AES-128-CBC layer of the legacy OTP payload, with a fixed protocol key and IV.

use crate::algorithms::block_cipher;

const KEY: [u8; 16] = [
    0xb4, 0x35, 0x01, 0xb1, 0xd2, 0x26, 0xeb, 0x95, 0x62, 0x18, 0x97, 0xb0, 0x2e, 0xbd, 0x69, 0xcc,
];
const IV: [u8; 16] = [
    0xa3, 0x04, 0xb2, 0x26, 0x62, 0x11, 0x5c, 0xe0, 0xc8, 0x41, 0x2c, 0x44, 0x42, 0x30, 0x6c, 0x46,
];

pub use crate::algorithms::block_cipher::InvalidBlockLength;

/// Decrypt complete legacy payload blocks without removing padding.
pub fn decrypt_blocks(ciphertext: &mut [u8]) -> Result<(), InvalidBlockLength> {
    block_cipher::decrypt_cbc_blocks(&KEY, &IV, ciphertext)
}

/// Decrypt a 272-byte payload, or an extended 400-byte fixture whose last 128 bytes go unused.
pub fn decrypt<const N: usize>(ciphertext: &[u8; N]) -> [u8; N] {
    let mut output = *ciphertext;
    block_cipher::decrypt_cbc(&KEY, &IV, &mut output);
    output
}
