//! The 24 native storage words that the six-block consumer reads.

use crate::algorithms::{otp_payload, otp_word_encoding::linear_byte};

/// Construct the next stage's 192 bytes from clear hash states and fold words.
///
/// `states` uses the big-endian layout returned by `OtpSeed::derive_modern_hash_states`;
/// `folds` is the result of `otp_fold::combine`. The payload must already have
/// passed through `otp_payload::transform`.
pub fn build_from_hash_states(
    states: &[u8; 96],
    payload: &[u8; 400],
    folds: [u32; 5],
) -> [u8; 192] {
    let mut source = [0; 96];
    for (state, native) in states.as_chunks().0.iter().zip(source.as_chunks_mut().0) {
        *native = (u32::from_be_bytes(*state) ^ 0x6ed6_07aa).to_le_bytes();
    }
    build(
        &source,
        payload,
        folds[0] ^ folds[1] ^ folds[2] ^ folds[3],
        folds[4] as u8,
    )
}

const FIRST_BIASES: [u32; 4] = [0x8ef5_b239, 0x629e_705f, 0x33f5_9c04, 0x33a8_1802];

// Fixed affine offsets of the upper four bytes of each stored word.
const STREAM_BIAS: [u8; 96] = [
    0xbc, 0x82, 0x70, 0xee, 0x42, 0xa3, 0xca, 0x1d, 0x70, 0x9e, 0x90, 0x5b, 0xd6, 0x8d, 0x17, 0xf2,
    0xa2, 0x16, 0x5e, 0x33, 0xad, 0x71, 0x42, 0xd3, 0x18, 0xe5, 0x6c, 0x0e, 0xf7, 0x37, 0xe4, 0xc0,
    0x9f, 0x4c, 0x18, 0x95, 0xbe, 0xf6, 0xeb, 0xa7, 0x83, 0xac, 0xad, 0x01, 0x90, 0x2b, 0x04, 0x75,
    0x0b, 0x62, 0xc5, 0x7a, 0x6c, 0x7e, 0x25, 0xcf, 0xf8, 0x50, 0xf8, 0x20, 0x2a, 0xd8, 0x36, 0x48,
    0x51, 0x24, 0x63, 0x69, 0xeb, 0xd7, 0x51, 0x54, 0xb1, 0x91, 0xf7, 0x47, 0x36, 0x38, 0x83, 0xdc,
    0x7f, 0xf9, 0x8c, 0xbb, 0x63, 0x19, 0x39, 0x2f, 0x4d, 0xc4, 0xd6, 0xfd, 0xc5, 0x0a, 0xbe, 0x86,
];

/// Construct the original 192 storage bytes without native lookup tables.
/// `mask` is the XOR of the first four fold-combination words; `seed` is the
/// low byte of the fifth word.
pub fn build(source: &[u8; 96], payload: &[u8; 400], mask: u32, seed: u8) -> [u8; 192] {
    let mut output = [0; 192];
    let mask = mask.to_le_bytes();
    let mut state = seed;
    for (index, &byte) in source.iter().enumerate() {
        let word = index / 4;
        let lane = index % 4;
        let bias = FIRST_BIASES
            .get(word)
            .copied()
            .unwrap_or(0x32f2_e6d8)
            .to_le_bytes();
        let mut low = linear_byte(byte) ^ bias[lane];
        if index < 16 {
            let [mapped, first, second] = otp_payload::mask_sources(index);
            low ^= linear_byte(payload[mapped]) ^ payload[first] ^ payload[second] ^ mask[lane];
        }
        output[8 * word + lane] = low;
        // A singular linear step, similar to an eight-bit Galois LFSR with
        // x^8 + x^6 + x^5 + x^4 + x^3: three steps of tail, then period 31.
        // The upper halves only carry masks, which cancel downstream.
        state ^= linear_byte(state);
        output[8 * word + 4 + lane] = state ^ STREAM_BIAS[index];
    }
    output
}
