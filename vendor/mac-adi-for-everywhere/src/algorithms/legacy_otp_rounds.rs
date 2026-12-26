//! One legacy OTP block: AES-128 with independent round keys, in native coordinates.

/// Encrypt one CBC block in native feedback coordinates, returning the next feedback.
// Native feedback is the previous state turned by two columns, and message
// words arrive in byte order 3/0/1/2.
pub fn transform_block(previous: &[u8; 16], message: &[u8; 16], keys: &[[u8; 16]; 11]) -> [u8; 16] {
    let state = std::array::from_fn(|i| {
        previous[(i + 8) % 16] ^ message[4 * (i / 4) + [3, 0, 1, 2][i % 4]]
    });
    crate::algorithms::aes_core::encrypt_with_round_keys(state, keys)
}
