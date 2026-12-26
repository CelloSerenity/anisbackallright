//! Whole AES-128 blocks and CBC without padding, through RustCrypto.

use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
    block_padding::NoPadding,
};
use thiserror::Error;

pub(crate) const BLOCK_BYTES: usize = 16;

pub(crate) fn encrypt(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let mut block = (*input).into();
    aes::Aes128::new(&(*key).into()).encrypt_block(&mut block);
    block.into()
}

pub(crate) fn decrypt(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let mut block = (*input).into();
    aes::Aes128::new(&(*key).into()).decrypt_block(&mut block);
    block.into()
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("CBC input is not a nonempty sequence of complete AES blocks")]
pub struct InvalidBlockLength;

pub(crate) fn validate_block_length(input: &[u8]) -> Result<(), InvalidBlockLength> {
    if input.is_empty() || !input.len().is_multiple_of(BLOCK_BYTES) {
        Err(InvalidBlockLength)
    } else {
        Ok(())
    }
}

pub(crate) fn encrypt_cbc_blocks(
    key: &[u8; 16],
    iv: &[u8; 16],
    buffer: &mut [u8],
) -> Result<(), InvalidBlockLength> {
    validate_block_length(buffer)?;
    let length = buffer.len();
    cbc::Encryptor::<aes::Aes128>::new(&(*key).into(), &(*iv).into())
        .encrypt_padded::<NoPadding>(buffer, length)
        .map(drop)
        .map_err(|_| InvalidBlockLength)
}

pub(crate) fn decrypt_cbc_blocks(
    key: &[u8; 16],
    iv: &[u8; 16],
    buffer: &mut [u8],
) -> Result<(), InvalidBlockLength> {
    validate_block_length(buffer)?;
    cbc::Decryptor::<aes::Aes128>::new(&(*key).into(), &(*iv).into())
        .decrypt_padded::<NoPadding>(buffer)
        .map(drop)
        .map_err(|_| InvalidBlockLength)
}

/// CBC-encrypt a buffer whose whole-block length is checked at compile time.
pub(crate) fn encrypt_cbc<const N: usize>(key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8; N]) {
    const {
        assert!(
            N > 0 && N.is_multiple_of(BLOCK_BYTES),
            "CBC buffers are whole AES blocks."
        )
    };
    encrypt_cbc_blocks(key, iv, buffer).expect("The buffer is whole AES blocks.");
}

/// CBC-decrypt a buffer whose whole-block length is checked at compile time.
pub(crate) fn decrypt_cbc<const N: usize>(key: &[u8; 16], iv: &[u8; 16], buffer: &mut [u8; N]) {
    const {
        assert!(
            N > 0 && N.is_multiple_of(BLOCK_BYTES),
            "CBC buffers are whole AES blocks."
        )
    };
    decrypt_cbc_blocks(key, iv, buffer).expect("The buffer is whole AES blocks.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_cbc_lengths_leave_buffers_unchanged() {
        for transform in [encrypt_cbc_blocks, decrypt_cbc_blocks] {
            for length in [0, 1, 15, 17, 31] {
                let original = vec![0xa5; length];
                let mut buffer = original.clone();
                assert_eq!(
                    transform(&[0; 16], &[0; 16], &mut buffer),
                    Err(InvalidBlockLength)
                );
                assert_eq!(buffer, original);
            }
        }
    }
}
