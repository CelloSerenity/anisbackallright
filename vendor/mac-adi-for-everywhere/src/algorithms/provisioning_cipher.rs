//! AES-128-CBC decryption of the SPIM cipher field, with a fixed protocol key and IV.

use crate::ProvisioningPayload;
use crate::algorithms::{block_cipher, word_tables};

impl ProvisioningPayload {
    /// Decode the cipher field after validating its enclosing SPIM.
    pub fn new_from_ciphertext(ciphertext: [u8; 240]) -> Self {
        let mut output = ciphertext;
        block_cipher::decrypt_cbc(&KEY, &IV, &mut output);
        Self::new_from_bytes(output)
    }
}

// These fixed protocol parameters are recovered from the reference program's
// whitening/key schedule and initialization, not from an account or device.
// analysis/verify_aes_cbc.py checks all ten rounds and the CBC output against
// original-code traces; analysis/cbc-results.json records their fingerprints.
const KEY: [u8; 16] = [
    0x5b, 0x9c, 0x0d, 0x23, 0x43, 0xa4, 0xf2, 0xa1, 0xa1, 0x28, 0xe1, 0x0d, 0x95, 0xfa, 0xa9, 0x0a,
];
const IV: [u8; 16] = [
    0xdc, 0x8e, 0xb0, 0x99, 0xf5, 0xe5, 0x5f, 0x7c, 0x31, 0x7d, 0x1d, 0xbf, 0x37, 0xc7, 0x01, 0x6a,
];

pub use crate::algorithms::block_cipher::InvalidBlockLength;

/// The two observed copies use the same cipher with different output biases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisioningPhase {
    Start,
    End,
}

/// Decrypt nonempty whole blocks from the SPIM ciphertext field in place.
///
/// The caller must validate the enclosing message separately. The result is
/// the decoded AES output, before subsequent provisioning transformations.
pub fn decrypt_blocks(ciphertext: &mut [u8]) -> Result<(), InvalidBlockLength> {
    block_cipher::decrypt_cbc_blocks(&KEY, &IV, ciphertext)
}

/// Decrypt the SPIM ciphertext field to its clear AES plaintext.
///
/// Unlike `decrypt_encoded_blocks`, this does not re-encode the result in the
/// daemon's in-memory representation.
pub use decrypt_blocks as decrypt_clear_blocks;

/// Equivalent operation at the reference daemon's encoded buffer boundary.
///
/// The input is ciphertext XOR 0xe8. The output uses the recovered per-byte
/// affine maps and reverses the four bytes within each word. This entry point
/// supports differential comparison and substitution in the offline emulator.
pub fn decrypt_encoded_blocks(
    buffer: &mut [u8],
    phase: ProvisioningPhase,
) -> Result<(), InvalidBlockLength> {
    block_cipher::validate_block_length(buffer)?;
    for byte in buffer.iter_mut() {
        *byte ^= 0xe8;
    }
    decrypt_blocks(buffer)?;
    let bias = match phase {
        ProvisioningPhase::Start => [0x1d, 0xd9, 0xf1, 0xc2],
        ProvisioningPhase::End => [0x80, 0xf3, 0xbb, 0x93],
    };
    for word in buffer.as_chunks_mut().0 {
        *word = word_tables::encode_output_word(*word, bias);
    }
    Ok(())
}
