//! Payload layout of independent expanded keys and byte matrices, shared by legacy OTP and provisioning.

use crate::algorithms::byte_matrix::linear;

/// Each payload matrix column is stored with a bit-dependent byte rotation.
pub(super) fn matrices<const N: usize>(
    byte: impl Fn(usize) -> u8,
    offsets: &[[usize; 8]; N],
) -> [[u8; 8]; N] {
    offsets.map(|row| std::array::from_fn(|bit| byte(row[bit]).rotate_left(bit as u32)))
}

/// Decode eleven independent keys in AES column-major order.
pub(super) fn expanded_keys(
    byte: impl Fn(usize) -> u8,
    bias: &[[u8; 16]; 11],
    rows: &[[u8; 8]; 4],
) -> [[u8; 16]; 11] {
    std::array::from_fn(|round| {
        std::array::from_fn(|position| {
            let row = position % 4;
            let source = 16 * round + 4 * ((position / 4 + round) % 4) + [3, 0, 1, 2][row];
            linear(byte(source) ^ bias[round][position], &rows[row])
        })
    })
}
