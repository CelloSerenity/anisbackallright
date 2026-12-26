//! AES-CBC and CBC-MAC over eleven independent round keys.

use crate::algorithms::aes_core::{encrypt_with_round_keys, xor_blocks};

// The legacy and provisioning natives rotate each column's rows by one and
// accumulate a column turn every round. I convert their keys once per chain and
// keep the feedback in ordinary CBC coordinates.

/// Rotate each column's rows by one, then turn the columns by `columns`.
pub(super) fn rotate_rows_and_columns(bytes: &[u8; 16], columns: usize) -> [u8; 16] {
    std::array::from_fn(|i| bytes[4 * ((i / 4 + columns) % 4) + (i + 1) % 4])
}

/// Undo the accumulating column turn of native expanded keys.
pub(super) fn canonical_keys(keys: &[[u8; 16]; 11]) -> [[u8; 16]; 11] {
    std::array::from_fn(|round| rotate_rows_and_columns(&keys[round], 3 * round))
}

/// Native feedback is the final-round state turned by two columns and one row.
pub(super) fn canonical_feedback(native: &[u8; 16]) -> [u8; 16] {
    rotate_rows_and_columns(native, 2)
}

pub(super) fn encrypt_cbc_block(
    previous: &[u8; 16],
    message: &[u8; 16],
    keys: &[[u8; 16]; 11],
) -> [u8; 16] {
    encrypt_with_round_keys(xor_blocks(previous, message), keys)
}

/// Raw CBC-MAC: the last CBC ciphertext block, or `iv` for an empty message.
pub(super) fn cbc_mac(iv: [u8; 16], message: &[u8], keys: &[[u8; 16]; 11]) -> [u8; 16] {
    let (blocks, remainder) = message.as_chunks();
    assert!(remainder.is_empty(), "CBC-MAC input is whole AES blocks.");
    blocks
        .iter()
        .fold(iv, |state, block| encrypt_cbc_block(&state, block, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algorithms::block_cipher;
    use crate::test_support::{XorShift, expand_aes128_key};

    #[test]
    fn standard_schedules_make_aes128_cbc() {
        let mut random = XorShift(0xcbc0_3ac5);
        for blocks in 1..=6 {
            for _ in 0..64 {
                let key = random.bytes();
                let iv = random.bytes();
                let message: Vec<u8> = (0..16 * blocks).map(|_| random.next_u32() as u8).collect();
                let mut expected = message.clone();
                block_cipher::encrypt_cbc_blocks(&key, &iv, &mut expected).unwrap();
                assert_eq!(
                    cbc_mac(iv, &message, &expand_aes128_key(key)),
                    expected[expected.len() - 16..]
                );
            }
        }
    }
}
