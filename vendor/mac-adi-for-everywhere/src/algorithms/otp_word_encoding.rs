//! The byte map that the native two-layer OTP word tables reduce to.

use crate::algorithms::byte_matrix::{invert_fixed, linear};

const BASIS: [u8; 8] = [0xcd, 0x76, 0xda, 0x09, 0x2f, 0x56, 0x4c, 0x4f];
const INVERSE_BASIS: [u8; 8] = invert_fixed([BASIS])[0];

/// Linear part of the recovered byte map, with its affine bias removed.
pub const fn linear_byte(input: u8) -> u8 {
    linear(input, &BASIS)
}

/// Inverse linear map used to decode round state and final OTP bytes.
pub const fn inverse_linear_byte(input: u8) -> u8 {
    linear(input, &INVERSE_BASIS)
}

/// Normalized contribution of the native table at 1002891c0.
pub fn mix_byte(input: u8) -> u8 {
    linear_byte(input) ^ 0x94
}

/// First native two-layer word transform, excluding its separate XOR mask.
pub fn mix_word(input: u32) -> u32 {
    u32::from_le_bytes(input.to_le_bytes().map(linear_byte)) ^ 0xe617_a28e
}
