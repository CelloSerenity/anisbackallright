//! AES-128-CBC decryption of the modern OTP payload, with a fixed protocol key and IV.

use crate::algorithms::block_cipher;

const KEY: [u8; 16] = [
    0x00, 0x08, 0x5c, 0xf1, 0x7b, 0x4a, 0x1e, 0x59, 0x6f, 0x79, 0xa1, 0xe8, 0x60, 0x8e, 0x74, 0x6e,
];
const IV: [u8; 16] = [
    0xbc, 0x3c, 0x96, 0x88, 0x4c, 0xa7, 0x84, 0x6c, 0x37, 0x84, 0xa3, 0xda, 0x59, 0xf6, 0xe3, 0xef,
];

pub use crate::algorithms::block_cipher::InvalidBlockLength;

/// Decrypt the 400-byte payload.
pub fn decrypt(ciphertext: &[u8; 400]) -> [u8; 400] {
    let mut output = *ciphertext;
    block_cipher::decrypt_cbc(&KEY, &IV, &mut output);
    output
}

/// Decrypt nonempty complete ciphertext blocks; retain all plaintext bytes.
pub fn decrypt_blocks(ciphertext: &mut [u8]) -> Result<(), InvalidBlockLength> {
    block_cipher::decrypt_cbc_blocks(&KEY, &IV, ciphertext)
}

/// Match the native boundary: ciphertext XOR e8 to plaintext XOR b4.
pub fn decrypt_encoded_blocks(buffer: &mut [u8]) -> Result<(), InvalidBlockLength> {
    block_cipher::validate_block_length(buffer)?;
    for byte in buffer.iter_mut() {
        *byte ^= 0xe8;
    }
    decrypt_blocks(buffer)?;
    for byte in buffer {
        *byte ^= 0xb4;
    }
    Ok(())
}
