//! Provisioning-start cipher: payload-encoded AES-128 round keys, CBC and output maps.

use crate::algorithms::byte_matrix::{compose, invert_all, invert_fixed, linear, map_blocks};
use crate::algorithms::expanded_cbc::{canonical_feedback, canonical_keys, encrypt_cbc_block};
use crate::algorithms::provisioning_matrix::{Bank, Matrices};
use crate::algorithms::word_tables::{DECODE, ENCODE};
use crate::{ProvisioningMessage, ProvisioningSetup};
use thiserror::Error;

// Runtime word-map translations cancel in the normalized block operation, so
// no native lookup arrays or runtime maps survive here.

impl ProvisioningMessage {
    pub fn new_from_setup(setup: &ProvisioningSetup, parameters: &Parameters) -> Self {
        Self::new_from_bytes(parameters.transform_clear_blocks(setup.as_bytes()))
    }
}

const NONCE_SOURCE: [usize; 16] = [11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4];
const INITIAL_BIAS: [u8; 16] = [
    39, 176, 50, 126, 170, 85, 83, 104, 192, 159, 22, 21, 104, 30, 146, 81,
];
const INITIAL_INPUT_BIAS: [u8; 16] = map_blocks([INITIAL_BIAS], &DECODE)[0];

const OUTPUT_INPUT_BIAS: [u8; 16] = [
    130, 144, 105, 201, 17, 150, 213, 242, 56, 227, 19, 172, 98, 242, 244, 187,
];

const PHYSICAL_ROWS: [usize; 4] = [0, 3, 2, 1];
const KEY_ENCODING: [[u8; 8]; 4] = [
    [114, 228, 40, 103, 42, 108, 95, 195],
    [18, 122, 211, 111, 228, 31, 126, 138],
    [184, 177, 152, 227, 230, 132, 115, 73],
    [118, 14, 18, 8, 247, 121, 217, 201],
];
const KEY_DECODING: [[u8; 8]; 4] = invert_fixed(KEY_ENCODING);
const KEY_BIAS: [[u8; 16]; 11] = [
    [
        207, 134, 132, 36, 76, 157, 152, 108, 96, 166, 148, 199, 12, 106, 218, 232,
    ],
    [
        232, 239, 17, 181, 80, 224, 248, 240, 123, 75, 245, 139, 95, 37, 245, 161,
    ],
    [
        148, 153, 24, 19, 214, 18, 200, 146, 129, 243, 173, 124, 122, 28, 229, 168,
    ],
    [
        192, 165, 138, 72, 23, 126, 172, 17, 223, 230, 251, 187, 168, 186, 246, 170,
    ],
    [
        0, 95, 46, 39, 152, 129, 36, 146, 68, 97, 172, 7, 2, 98, 69, 45,
    ],
    [
        234, 178, 139, 119, 176, 91, 116, 77, 203, 160, 114, 139, 251, 141, 54, 104,
    ],
    [
        141, 118, 4, 153, 143, 30, 230, 174, 250, 218, 235, 118, 214, 35, 70, 43,
    ],
    [
        195, 170, 193, 223, 111, 195, 80, 204, 115, 14, 236, 71, 240, 233, 64, 148,
    ],
    [
        45, 32, 86, 40, 246, 161, 168, 161, 233, 113, 246, 14, 0, 129, 228, 13,
    ],
    [
        40, 237, 223, 177, 64, 118, 249, 14, 159, 0, 124, 136, 83, 111, 159, 75,
    ],
    [
        106, 159, 150, 125, 245, 94, 157, 90, 176, 40, 0, 105, 0, 0, 0, 0,
    ],
];

// Move fixed key biases through the inverse encoding once, at compile time.
// The payload-dependent map then consumes one XOR-combined input per key byte.
const KEY_INPUT_BIAS: [[u8; 16]; 11] = map_blocks(KEY_BIAS, &KEY_DECODING);

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    // Such a map leaves some native generated word slots unwritten.
    #[error("Singular forward matrix in provisioning payload row {row}")]
    SingularForwardMatrix { row: usize },
}

#[derive(Clone)]
pub struct Parameters {
    keys: [[u8; 16]; 11],
    initial_feedback: [u8; 16],
    to_aes: [[u8; 8]; 4],
    from_aes: [[u8; 8]; 4],
    output_encode: [[u8; 8]; 4],
    output_bias: [u8; 16],
}

impl Parameters {
    /// Decode expanded keys and initialize feedback from the CPIM prefix nonce.
    pub fn from_payload(payload: &[u8; 240], nonce: &[u8; 16]) -> Result<Self, Error> {
        let matrices = Matrices::from_payload(payload);
        let inverses: [[u8; 8]; 4] = invert_all(std::array::from_fn(|row| {
            *matrices.columns(Bank::ALL[2 * row])
        }))
        .map_err(|row| Error::SingularForwardMatrix { row })?;
        let to_aes: [[u8; 8]; 4] =
            std::array::from_fn(|row| compose(&KEY_ENCODING[row], &inverses[PHYSICAL_ROWS[row]]));
        let keys = crate::algorithms::payload_encoding::expanded_keys(
            |source| payload[source],
            &KEY_INPUT_BIAS,
            &to_aes,
        );
        // F K^-1 is shared by feedback and final output conversion. Only
        // their outer maps differ; neither assumes backward = forward^-1.
        let from_aes: [[u8; 8]; 4] = std::array::from_fn(|position| {
            compose(
                matrices.columns(Bank::ALL[2 * position]),
                &KEY_DECODING[PHYSICAL_ROWS[position]],
            )
        });
        let mut initial_feedback = [0; 16];
        for (i, source) in NONCE_SOURCE.iter().enumerate() {
            let position = i % 4;
            // The forward matrix and its inverse cancel from the nonce path.
            // The fixed nonce map is the inverse of the key encoding as well.
            initial_feedback[4 * (i / 4) + PHYSICAL_ROWS[position]] =
                nonce[*source] ^ linear(INITIAL_INPUT_BIAS[i], &to_aes[PHYSICAL_ROWS[position]]);
        }
        let output_matrix: [[u8; 8]; 4] = std::array::from_fn(|row| {
            let position = 3 - row;
            compose(
                &KEY_ENCODING[PHYSICAL_ROWS[position]],
                matrices.columns(Bank::ALL[2 * position + 1]),
            )
        });
        let output_encode =
            std::array::from_fn(|row| compose(&output_matrix[row], &from_aes[3 - row]));
        let output_bias =
            std::array::from_fn(|i| linear(OUTPUT_INPUT_BIAS[i], &output_matrix[i % 4]));
        Ok(Self {
            keys,
            initial_feedback,
            to_aes,
            from_aes,
            output_encode,
            output_bias,
        })
    }

    /// Feedback before the first block, in AES column-major order.
    pub fn initial_feedback(&self) -> [u8; 16] {
        self.initial_feedback
    }

    pub fn expanded_keys(&self) -> &[[u8; 16]; 11] {
        &self.keys
    }

    /// Convert a normalized final block to the bytes stored in the output buffer.
    pub fn encode_output_block(&self, state: &[u8; 16]) -> [u8; 16] {
        self.encode_clear_output_block(state)
            .map(|byte| byte ^ 0xe8)
    }

    pub(crate) fn encode_clear_output_block(&self, state: &[u8; 16]) -> [u8; 16] {
        self.encode_cbc_output_block(&canonical_feedback(state))
    }

    fn encode_cbc_output_block(&self, state: &[u8; 16]) -> [u8; 16] {
        std::array::from_fn(|i| linear(state[i], &self.output_encode[i % 4]) ^ self.output_bias[i])
    }

    /// Transform all ten blocks of the provisioning-start message buffer.
    /// The result is the native output buffer, before subsequent CPIM rewriting.
    pub fn transform_message(&self, message: &[u8; 160]) -> [u8; 160] {
        self.transform_clear_message(message)
            .map(|byte| byte ^ 0xe8)
    }

    /// The CPIM wire body and its SHA-256 binding both consume these clear bytes.
    pub(crate) fn transform_clear_message(&self, message: &[u8; 160]) -> [u8; 160] {
        self.transform_clear_blocks(message)
    }

    /// Start messages and finish tokens use the same cipher and output maps.
    pub(crate) fn transform_clear_blocks<const N: usize>(&self, message: &[u8; N]) -> [u8; N] {
        let keys = canonical_keys(&self.keys);
        let mut state = canonical_feedback(&self.initial_feedback);
        let mut output = [0; N];
        for (input, destination) in message.as_chunks().0.iter().zip(output.as_chunks_mut().0) {
            state = encrypt_cbc_block(&state, input, &keys);
            *destination = self.encode_cbc_output_block(&state);
        }
        output
    }

    /// Decode four unmasked, little-endian native feedback words to AES order.
    /// Native register XOR masks must be removed by the boundary adapter first.
    pub fn decode_native_state(&self, native: &[u8; 16]) -> [u8; 16] {
        let mut state = [0; 16];
        for (i, byte) in native.iter().enumerate() {
            let position = i % 4;
            state[4 * (i / 4) + PHYSICAL_ROWS[position]] = linear(
                linear(*byte, &DECODE[position]),
                &self.to_aes[PHYSICAL_ROWS[position]],
            );
        }
        state
    }

    /// Encode AES state to the same unmasked internal feedback word layout.
    pub fn encode_native_state(&self, state: &[u8; 16]) -> [u8; 16] {
        std::array::from_fn(|i| {
            let position = i % 4;
            linear(
                linear(
                    state[4 * (i / 4) + PHYSICAL_ROWS[position]],
                    &self.from_aes[position],
                ),
                &ENCODE[position],
            )
        })
    }
}
