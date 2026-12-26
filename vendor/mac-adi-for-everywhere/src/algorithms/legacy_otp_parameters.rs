//! Legacy OTP round keys, initial state and output matrices from the decrypted payload.

use crate::RawOtp;
use crate::algorithms::byte_matrix::{compose, invert_all, invert_fixed, linear, map_blocks};
use crate::algorithms::expanded_cbc::{canonical_feedback, canonical_keys, cbc_mac};
use crate::algorithms::{legacy_otp_cipher, payload_encoding};
use thiserror::Error;

// The payload holds eleven expanded key blocks, eight mask words and four
// forward/backward byte-matrix pairs. Forward matrices must be invertible, since
// singular maps leave native lookup slots unwritten; backward matrices are
// independent, may be singular, and only shape the final output.

// Numeric key/matrix encodings recovered from the fingerprinted macOS image.
const FORWARD_OFFSETS: [[usize; 8]; 4] = [
    [215, 233, 248, 249, 251, 213, 210, 262],
    [267, 209, 258, 231, 254, 228, 259, 221],
    [218, 264, 238, 227, 234, 230, 211, 240],
    [257, 255, 212, 245, 208, 216, 266, 256],
];
const BACKWARD_OFFSETS: [[usize; 8]; 4] = [
    [268, 239, 265, 271, 270, 261, 224, 226],
    [244, 250, 243, 246, 223, 269, 222, 263],
    [252, 217, 219, 225, 229, 242, 241, 220],
    [260, 247, 232, 235, 237, 236, 253, 214],
];
const COEFFICIENT_XOR: [u8; 64] = [
    1, 90, 120, 154, 94, 87, 240, 83, 25, 80, 238, 163, 250, 141, 216, 180, 17, 132, 246, 39, 161,
    24, 12, 225, 144, 152, 32, 91, 143, 73, 99, 224, 124, 147, 51, 35, 251, 199, 188, 244, 21, 80,
    107, 14, 18, 188, 98, 202, 234, 74, 69, 20, 210, 146, 159, 215, 223, 34, 214, 56, 229, 44, 80,
    161,
];
const KEY_ENCODING: [[u8; 8]; 4] = [
    [240, 3, 151, 10, 149, 130, 224, 173],
    [237, 79, 202, 58, 80, 132, 4, 66],
    [191, 247, 57, 186, 31, 151, 157, 104],
    [174, 166, 199, 59, 130, 71, 40, 100],
];
const KEY_DECODING: [[u8; 8]; 4] = invert_fixed(KEY_ENCODING);
const KEY_BIAS: [[u8; 16]; 11] = [
    [
        61, 70, 57, 95, 44, 75, 254, 64, 223, 213, 79, 67, 161, 83, 22, 40,
    ],
    [
        114, 34, 67, 255, 124, 134, 245, 193, 52, 148, 21, 148, 124, 246, 59, 116,
    ],
    [
        38, 104, 7, 112, 200, 81, 131, 121, 147, 217, 121, 159, 8, 79, 251, 48,
    ],
    [
        196, 185, 119, 234, 218, 81, 76, 244, 188, 79, 241, 187, 64, 199, 133, 113,
    ],
    [
        237, 107, 5, 129, 117, 83, 177, 228, 90, 191, 172, 203, 7, 108, 0, 120,
    ],
    [
        63, 35, 54, 218, 90, 206, 142, 66, 6, 211, 246, 64, 41, 172, 59, 116,
    ],
    [
        144, 141, 45, 86, 22, 222, 199, 21, 117, 193, 68, 67, 70, 76, 1, 167,
    ],
    [
        33, 252, 114, 7, 74, 31, 81, 111, 193, 36, 27, 38, 66, 198, 160, 192,
    ],
    [
        159, 32, 88, 136, 126, 104, 27, 237, 36, 227, 243, 158, 32, 107, 202, 216,
    ],
    [
        232, 135, 192, 52, 101, 92, 205, 190, 46, 207, 17, 152, 11, 83, 2, 115,
    ],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
];
const INITIAL_STATE: [u8; 16] = [
    29, 68, 253, 85, 207, 229, 191, 137, 83, 113, 133, 35, 140, 198, 108, 9,
];

// Remove the fixed inner encoding at compile time. At runtime both bias and
// payload then pass through the same payload-dependent map only once.
const DECODED_KEY_BIAS: [[u8; 16]; 11] = map_blocks(KEY_BIAS, &KEY_DECODING);
const DECODED_INITIAL_STATE: [u8; 16] = map_blocks([INITIAL_STATE], &KEY_DECODING)[0];

const PHYSICAL_ROWS: [usize; 4] = [0, 3, 2, 1];

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("Invalid legacy OTP payload length: {0}")]
    InvalidPayloadLength(usize),
    // The native builder would leave some generated lookup slots unwritten.
    #[error("Singular forward matrix in legacy OTP payload row {row}")]
    SingularForwardMatrix { row: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameters {
    initial: [u8; 16],
    keys: [[u8; 16]; 11],
    output_basis: [[u8; 8]; 4],
}

impl Parameters {
    /// Decrypt and decode a 272-byte payload or an extended 400-byte fixture.
    pub(crate) fn from_ciphertext(ciphertext: &[u8]) -> Result<Self, Error> {
        // Extended research fixtures carry more blocks, but CBC decryption of
        // the 272-byte prefix doesn't depend on them.
        match ciphertext.split_first_chunk::<272>() {
            Some((prefix, _)) if matches!(ciphertext.len(), 272 | 400) => {
                Self::from_payload(&legacy_otp_cipher::decrypt(prefix))
            }
            _ => Err(Error::InvalidPayloadLength(ciphertext.len())),
        }
    }

    /// Decode a clear 272-byte payload or extended 400-byte fixture; only the first 272 bytes matter.
    pub fn from_payload(payload: &[u8]) -> Result<Self, Error> {
        if !matches!(payload.len(), 272 | 400) {
            return Err(Error::InvalidPayloadLength(payload.len()));
        }
        let matrix = |offsets| {
            payload_encoding::matrices(
                |source| payload[source] ^ COEFFICIENT_XOR[source - 208],
                offsets,
            )
        };
        let forward = matrix(&FORWARD_OFFSETS);
        let backward = matrix(&BACKWARD_OFFSETS);
        let inverses = invert_all(forward).map_err(|row| Error::SingularForwardMatrix { row })?;
        let key_encoding: [[u8; 8]; 4] =
            std::array::from_fn(|row| compose(&KEY_ENCODING[row], &inverses[PHYSICAL_ROWS[row]]));
        let initial =
            std::array::from_fn(|i| linear(DECODED_INITIAL_STATE[i], &key_encoding[i % 4]));
        let keys = payload_encoding::expanded_keys(
            |source| payload[source] ^ payload[176 + source % 32],
            &DECODED_KEY_BIAS,
            &key_encoding,
        );
        let output_basis = std::array::from_fn(|row| {
            let physical = PHYSICAL_ROWS[row];
            compose(
                &KEY_ENCODING[row],
                &compose(
                    &backward[physical],
                    &compose(&forward[physical], &KEY_DECODING[row]),
                ),
            )
        });
        Ok(Self {
            initial,
            keys,
            output_basis,
        })
    }

    pub fn initial_state(&self) -> &[u8; 16] {
        &self.initial
    }

    pub fn expanded_keys(&self) -> &[[u8; 16]; 11] {
        &self.keys
    }

    /// The raw OTP is a CBC-MAC of the three hash states, with the initial state as IV.
    pub(crate) fn generate_from_states(&self, hash_states: &[u8; 96]) -> RawOtp {
        self.finish_cbc(&self.cbc_mac(canonical_feedback(&self.initial), hash_states))
    }

    /// Retain the CBC ciphertext after the four fixed seed-hash blocks.
    pub(crate) fn prefix_state(&self, seed_hash_states: &[u8; 64]) -> [u8; 16] {
        self.cbc_mac(canonical_feedback(&self.initial), seed_hash_states)
    }

    pub(crate) fn generate_after_prefix(
        &self,
        cbc_prefix: &[u8; 16],
        counter_hash_state: &[u8; 32],
    ) -> RawOtp {
        self.finish_cbc(&self.cbc_mac(*cbc_prefix, counter_hash_state))
    }

    fn cbc_mac(&self, iv: [u8; 16], message: &[u8]) -> [u8; 16] {
        cbc_mac(iv, message, &canonical_keys(&self.keys))
    }

    /// Convert the sixth normalized block to the raw OTP.
    pub fn finish(&self, state: &[u8; 16]) -> [u8; 16] {
        self.finish_cbc(&canonical_feedback(state)).into_bytes()
    }

    fn finish_cbc(&self, state: &[u8; 16]) -> RawOtp {
        let initial = canonical_feedback(&self.initial);
        RawOtp::new_from_bytes(std::array::from_fn(|i| {
            linear(state[i] ^ initial[i], &self.output_basis[(i + 1) % 4])
        }))
    }
}
