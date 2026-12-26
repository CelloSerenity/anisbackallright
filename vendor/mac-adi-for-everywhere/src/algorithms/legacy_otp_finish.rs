//! Final byte permutation and mask of the legacy OTP, checked at the native finish boundary.

const PERMUTATION: [usize; 16] = [9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4];
const MASK: [u8; 16] = [
    0x71, 0x85, 0x23, 0x53, 0xc6, 0x6c, 0x09, 0x8c, 0x44, 0xfd, 0x55, 0x1d, 0xe5, 0xbf, 0x89, 0xcf,
];

/// Convert the sixth normalized block output into the raw sixteen-byte OTP.
pub fn finish(state: &[u8; 16]) -> [u8; 16] {
    std::array::from_fn(|i| state[PERMUTATION[i]] ^ MASK[i])
}

/// Finish a normalized state when the forward/backward matrices are inverses.
pub fn finish_with_initial(state: &[u8; 16], initial: &[u8; 16]) -> [u8; 16] {
    std::array::from_fn(|i| state[PERMUTATION[i]] ^ initial[PERMUTATION[i]])
}
