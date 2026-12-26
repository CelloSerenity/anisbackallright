//! The native six-block OTP consumer: AES-128 with independent keys under whitebox masks.

use crate::algorithms::aes_core::inverse_mix_column;
use crate::algorithms::byte_matrix::linear;
use crate::algorithms::otp_word_encoding::inverse_linear_byte;

// Native code runs ten full rounds and cancels the last MixColumns with an
// encoded inverse; I run nine rounds and a final SubBytes/ShiftRows. The seed
// masks cancel across the chain, as otp_parameters' composed test shows.

const ROW_BYTES: [usize; 4] = [0, 3, 2, 1];
const INITIAL_BIAS: [u8; 16] = [
    0x69, 0x1c, 0xf6, 0xb9, 0x22, 0xb7, 0xfa, 0xfe, 0xed, 0xb5, 0x92, 0x25, 0x20, 0xf8, 0x34, 0x88,
];
const INITIAL_SEED: [[u8; 8]; 16] = [
    [0x67, 0x74, 0x7b, 0x0f, 0x94, 0xdd, 0xa9, 0xc1],
    [0xb5, 0xc1, 0x21, 0xe0, 0xef, 0x88, 0x49, 0x1c],
    [0xe0, 0x49, 0x55, 0x1c, 0xdd, 0xd2, 0x9b, 0x67],
    [0x1c, 0x9b, 0xfc, 0x67, 0x2e, 0xef, 0x74, 0x0f],
    [0x96, 0x55, 0x69, 0x97, 0xb8, 0x02, 0xf2, 0x56],
    [0xa6, 0xf3, 0xb5, 0x46, 0x74, 0x49, 0xba, 0x5a],
    [0x46, 0xba, 0xe0, 0x5a, 0xa9, 0x9b, 0x21, 0x3d],
    [0x5a, 0x21, 0xb7, 0x96, 0x87, 0x74, 0xfe, 0x99],
    [0x13, 0x32, 0x94, 0xa6, 0x9b, 0xc1, 0xf3, 0x46],
    [0x74, 0x46, 0xef, 0xa9, 0x0f, 0x1c, 0x5a, 0x87],
    [0xa9, 0x5a, 0xdd, 0x87, 0xc1, 0x67, 0x3d, 0x13],
    [0x87, 0x3d, 0x2e, 0x13, 0x49, 0x0f, 0x32, 0xa6],
    [0x9b, 0xa6, 0xd2, 0x74, 0x67, 0xe0, 0x46, 0xa9],
    [0x0f, 0xa9, 0x68, 0xc1, 0xb5, 0x2e, 0x87, 0x49],
    [0xc1, 0x87, 0xce, 0x49, 0xe0, 0x94, 0x13, 0x9b],
    [0x49, 0x13, 0x88, 0x9b, 0x1c, 0xb5, 0xa6, 0x74],
];
pub(super) const KEY_BIAS: [[u8; 16]; 9] = [
    [
        0xf2, 0xd7, 0xbc, 0x4f, 0xc5, 0x0a, 0xd8, 0x24, 0xb8, 0xbe, 0x4b, 0x64, 0xf1, 0x27, 0xda,
        0xa2,
    ],
    [
        0x39, 0x9c, 0x61, 0x9d, 0x3d, 0x30, 0x2b, 0xea, 0x16, 0x96, 0x8f, 0xd7, 0xda, 0xda, 0xdd,
        0x6a,
    ],
    [
        0xb1, 0x23, 0xd6, 0x46, 0x49, 0x43, 0x52, 0x88, 0xf6, 0xcb, 0xc7, 0xba, 0xc2, 0xae, 0xdc,
        0xe3,
    ],
    [
        0x76, 0x07, 0x4e, 0x6d, 0xe0, 0x91, 0x65, 0xcf, 0x2e, 0x23, 0xb5, 0x15, 0xe0, 0x0b, 0x35,
        0x90,
    ],
    [
        0x69, 0x36, 0xa5, 0x44, 0x11, 0x5a, 0x25, 0x6d, 0x51, 0xec, 0x54, 0x67, 0x1e, 0x35, 0x8c,
        0x80,
    ],
    [
        0xc9, 0x4b, 0x1f, 0x9d, 0xb7, 0x65, 0x86, 0x51, 0x47, 0x02, 0xe1, 0x90, 0x75, 0xea, 0x81,
        0x23,
    ],
    [
        0x15, 0x1b, 0x22, 0xef, 0x54, 0xdf, 0x37, 0x31, 0xf0, 0xd1, 0xaa, 0xce, 0x5d, 0x6a, 0x04,
        0x49,
    ],
    [
        0xcc, 0xda, 0x62, 0x5a, 0xdf, 0x59, 0xff, 0xe3, 0x1d, 0xed, 0x0b, 0xa3, 0x00, 0x28, 0xdb,
        0x90,
    ],
    [
        0x9a, 0xb1, 0x39, 0x89, 0x31, 0x5e, 0xc9, 0x58, 0xfa, 0xc3, 0x95, 0xf1, 0x40, 0xb6, 0x88,
        0x7e,
    ],
];

fn encode_column(column: [u8; 4]) -> u32 {
    u32::from_le_bytes(
        ROW_BYTES.map(|row| crate::algorithms::otp_word_encoding::linear_byte(column[row])),
    )
}

// E * InvMixColumns * E^-1, the linear part of the four final native tables.
pub(crate) fn inverse_mix_encoded_word(word: u32) -> u32 {
    let bytes = word.to_le_bytes();
    let column = ROW_BYTES.map(|byte| inverse_linear_byte(bytes[byte]));
    encode_column(inverse_mix_column(column))
}

/// State in the recovered native boundary encoding, ordered W16/W19/W28/W3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub words: [u32; 4],
    pub seed: u8,
}

/// Decoded round keys and output masks for one six-block operation.
pub struct Parameters {
    keys: [[u8; 16]; 9],
    output_masks: [u32; 4],
    fold_mask: u32,
}

// Fixed offsets after the encoded inverse-column map; its variable part is
// shared by all four output words.
const OUTPUT_BIAS: [u32; 4] = [0x801c_d786, 0x4ada_806e, 0xc893_9fa0, 0x7e6d_56b3];

impl Parameters {
    /// Remove the encodings of 36 native key words (round, then AES column).
    /// `output_masks` XORs the two final u32 words for each native state word.
    /// `fold_mask` is A XOR B XOR C XOR D from `otp_fold::combine`.
    pub fn from_encoded_words(
        words: [[u64; 4]; 9],
        output_masks: [u32; 4],
        fold_mask: u32,
    ) -> Self {
        Self::from_key_bytes(
            |round, column, lane| {
                let word = words[round][column];
                ((word ^ (word >> 32)) >> (8 * lane)) as u8
            },
            output_masks,
            fold_mask,
        )
    }

    /// Read each native key word's XOR halves without materializing the words.
    /// Both the payload reader and public word adapter share this byte decoder.
    pub(crate) fn from_key_bytes(
        byte: impl Fn(usize, usize, usize) -> u8,
        output_masks: [u32; 4],
        fold_mask: u32,
    ) -> Self {
        let keys = decode_keys(byte);
        let mapped_fold = inverse_mix_encoded_word(fold_mask);
        let output_masks = std::array::from_fn(|i| mapped_fold ^ OUTPUT_BIAS[i] ^ output_masks[i]);
        Self {
            keys,
            output_masks,
            fold_mask,
        }
    }

    /// Consume four consecutive u64 words from `otp_word_layout::build`.
    pub fn transform_block(&self, state: State, source: &[u64; 4]) -> State {
        let mut bytes = INITIAL_BIAS;
        for column in 0..4 {
            let previous = state.words[[3, 0, 2, 1][column]];
            let source = source[[3, 0, 1, 2][column]];
            let word =
                (previous ^ source as u32 ^ (source >> 32) as u32 ^ self.fold_mask).to_le_bytes();
            for (row, byte) in ROW_BYTES.into_iter().enumerate() {
                let position = 4 * column + row;
                bytes[position] ^=
                    inverse_linear_byte(word[byte]) ^ linear(state.seed, &INITIAL_SEED[position]);
            }
        }
        bytes = transform_rounds(&self.keys, bytes);
        let words = std::array::from_fn(|index| {
            let column = [3, 1, 0, 2][index];
            encode_column(bytes.as_chunks().0[column]) ^ self.output_masks[index]
        });
        State {
            words,
            seed: advance_seed(state.seed),
        }
    }

    /// Process the complete 192-byte word-layout result in six chained blocks.
    pub fn transform_six(&self, mut state: State, source: &[u64; 24]) -> State {
        let (bytes, seed) = self.transform_decoded_blocks(
            state,
            source.chunks_exact(4).map(|block| {
                std::array::from_fn(|i| {
                    let word = block[[3, 0, 1, 2][i / 4]];
                    let input = (word as u32 ^ (word >> 32) as u32 ^ self.fold_mask).to_le_bytes();
                    inverse_linear_byte(input[ROW_BYTES[i % 4]])
                })
            }),
        );
        let (columns, _) = bytes.as_chunks();
        state.words = [1, 3, 2, 0].map(|column| encode_column(columns[column]));
        state.seed = seed;
        state
    }

    fn transform_decoded_blocks(
        &self,
        mut state: State,
        blocks: impl Iterator<Item = [u8; 16]>,
    ) -> ([u8; 16], u8) {
        // Keep the chaining state decoded between blocks. Encoding the output
        // and immediately decoding it would cancel E and E^-1 on every byte.
        let output_masks = decode_state_words(self.output_masks);
        let mut bytes = decode_state_words(state.words);
        for input in blocks {
            for position in 0..16 {
                bytes[position] ^= INITIAL_BIAS[position]
                    ^ input[position]
                    ^ linear(state.seed, &INITIAL_SEED[position]);
            }
            bytes = transform_rounds(&self.keys, bytes);
            // The boundary word permutations compose to a two-column turn.
            bytes = std::array::from_fn(|i| bytes[(i + 8) % 16] ^ output_masks[i]);
            state.seed = advance_seed(state.seed);
        }
        (bytes, state.seed)
    }
}

fn decode_state_words(words: [u32; 4]) -> [u8; 16] {
    std::array::from_fn(|i| {
        let bytes = words[[3, 0, 2, 1][i / 4]].to_le_bytes();
        inverse_linear_byte(bytes[ROW_BYTES[i % 4]])
    })
}

// Affine with the single fixed point 0x30. Around it, every state after the first
// step lies in a five-bit subspace where this is a Galois LFSR in a scrambled
// basis (primitive x^5 + x^3 + x^2 + x + 1, period 31). It only feeds masks.
fn advance_seed(seed: u8) -> u8 {
    linear(seed, &[0x21, 0xce, 0x9b, 0x55, 0x3d, 0x46, 0x88, 0xfc]) ^ 0x4b
}

/// Decode the nine independent payload-supplied round keys.
/// They are not assumed to form a standard AES key schedule.
pub(crate) fn decode_keys(byte: impl Fn(usize, usize, usize) -> u8) -> [[u8; 16]; 9] {
    let mut keys = KEY_BIAS;
    for (round, key) in keys.iter_mut().enumerate() {
        for column in 0..4 {
            for (row, lane) in ROW_BYTES.into_iter().enumerate() {
                key[4 * column + row] ^= inverse_linear_byte(byte(round, column, lane));
            }
        }
    }
    keys
}

/// Shared nonlinear core for the clear path and the native-boundary adapters.
pub(crate) fn transform_rounds(keys: &[[u8; 16]; 9], bytes: [u8; 16]) -> [u8; 16] {
    crate::algorithms::aes_core::encrypt_round_core(bytes, keys)
}
