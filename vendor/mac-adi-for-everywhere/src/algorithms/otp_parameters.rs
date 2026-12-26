//! Modern OTP round keys and masks from the decrypted, transformed payload.

use crate::algorithms::expanded_cbc::cbc_mac;
use crate::algorithms::otp_word_encoding::inverse_linear_byte;
use crate::algorithms::{otp_cipher, otp_finish, otp_payload, otp_rounds, otp_word_layout};
use crate::{ModernOtpPayload, RawOtp};

// The native prefix packs 288 distinct payload bytes into 36 encoded key words.
// Its other masks use payload words and the encoded inverse MixColumns of the
// combined fold mask, so I don't need the original table builder.

/// Explicit intermediate boundary values for the two recovered consumers.
pub struct Prepared {
    pub initial: otp_rounds::State,
    pub round_words: [[u64; 4]; 9],
    pub round_masks: [u32; 4],
    pub finish_words: [u32; 12],
    fold_mask: u32,
}

impl Prepared {
    /// Consume the complete word-layout result and return 16 raw OTP bytes.
    pub fn generate(&self, source: &[u64; 24]) -> [u8; 16] {
        let rounds = otp_rounds::Parameters::from_encoded_words(
            self.round_words,
            self.round_masks,
            self.fold_mask,
        );
        let state = rounds.transform_six(self.initial, source);
        otp_finish::Parameters::from_encoded_words(self.finish_words).finish(state.words)
    }

    /// Serialize the original boundary values for independent reference checks.
    pub fn boundary_bytes(&self) -> [u8; 369] {
        let mut output = [0; 369];
        for (i, word) in self.initial.words.into_iter().enumerate() {
            output[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        output[16] = self.initial.seed;
        for (i, word) in self.round_words.iter().flatten().enumerate() {
            output[17 + 8 * i..25 + 8 * i].copy_from_slice(&word.to_le_bytes());
        }
        for (i, word) in self.round_masks.into_iter().enumerate() {
            output[305 + 4 * i..309 + 4 * i].copy_from_slice(&word.to_le_bytes());
        }
        for (i, word) in self.finish_words.into_iter().enumerate() {
            output[321 + 4 * i..325 + 4 * i].copy_from_slice(&word.to_le_bytes());
        }
        output
    }
}

/// Pack parameters from the payload after `otp_payload::transform`.
/// The fold mask is A XOR B XOR C XOR D; the seed is the fifth fold's low byte.
pub fn prepare(payload: &[u8; 400], fold_mask: u32, seed: u8) -> Prepared {
    let round_words = std::array::from_fn(|round| {
        std::array::from_fn(|column| {
            let index = 4 * round + column;
            u64::from_le_bytes(std::array::from_fn(|lane| {
                payload[otp_payload::key_source(index, lane)]
            })) ^ key_word_mask(index)
        })
    });
    let (round_masks, finish_words) = output_words(payload, fold_mask);
    Prepared {
        initial: initial_state(seed),
        round_words,
        round_masks,
        finish_words,
        fold_mask,
    }
}

const fn key_word_mask(index: usize) -> u64 {
    match index {
        0 | 4 | 11 | 15 | 17 | 18 => 0x31d8_fa46_7316_bcef,
        1 | 6 | 19 | 22 => 0,
        2 => 0x4334_b379_a7b4_97bf,
        20 => 0x72ec_493f_d5b6_57c9,
        26 => 0x0407_2627_36c9_dbab,
        32 => 0x9b29_8462_7316_bcef,
        _ => 0x72ec_493f_d4a2_2b50,
    }
}

fn initial_state(seed: u8) -> otp_rounds::State {
    otp_rounds::State {
        words: [0x1131_6f13, 0x8077_ea02, 0x9498_d02d, 0xa685_4d2c],
        seed: seed ^ 0xa5,
    }
}

/// The chaining masks and final conversion share the same payload words.
fn output_words(payload: &[u8; 400], fold_mask: u32) -> ([u32; 4], [u32; 12]) {
    let mixed = otp_rounds::inverse_mix_encoded_word(fold_mask) ^ fold_mask;
    let output_bias = [0x14ec_a403, 0xb46a_56a5, 0xbe55_967a, 0x25ec_1a23];
    let round_masks = std::array::from_fn(|i| {
        u32::from_le_bytes(std::array::from_fn(|lane| {
            otp_payload::field_byte(payload, 4 * [0, 2, 1, 3][i] + 3 - lane)
        })) ^ mixed
            ^ output_bias[i]
    });
    let mapped: [u32; 4] = std::array::from_fn(|word| {
        u32::from_le_bytes(std::array::from_fn(|byte| {
            payload[otp_payload::mask_sources(4 * word + byte)[0]]
        }))
    });
    let direct: [u32; 4] = std::array::from_fn(|word| {
        u32::from_le_bytes(std::array::from_fn(|byte| {
            let [_, first, second] = otp_payload::mask_sources(4 * word + byte);
            payload[first] ^ payload[second]
        })) ^ fold_mask
    });
    (
        round_masks,
        [
            direct[0] ^ 0xe11f_91d8,
            direct[1] ^ 0x1eb5_e3db,
            mixed ^ 0xda40_24ef,
            direct[2] ^ 0x99fc_16f6,
            direct[3] ^ 0x743a_280c,
            direct[3] ^ 0x2536_b59a,
            mapped[0],
            mapped[1] ^ 0x17c4_c2e8,
            mapped[2] ^ 0xe1b1_62ea,
            mapped[3] ^ 0xc290_f6f6,
            mixed ^ 0xbe55_967a,
            mixed ^ 0xb46a_56a5,
        ],
    )
}

/// Complete the post-fold OTP path from all three clear hash states, the clear
/// transformed payload, and the five combined fold words.
pub fn generate_from_hash_states(
    states: &[u8; 96],
    payload: &[u8; 400],
    folds: [u32; 5],
) -> [u8; 16] {
    let bytes = otp_word_layout::build_from_hash_states(states, payload, folds);
    let (words, _) = bytes.as_chunks();
    let words = std::array::from_fn(|i| u64::from_le_bytes(words[i]));
    prepare(
        payload,
        folds[0] ^ folds[1] ^ folds[2] ^ folds[3],
        folds[4] as u8,
    )
    .generate(&words)
}

// The first-block and feedback offsets coincide in standard AES coordinates:
// the CBC IV is zero. The remaining offsets are the endpoint round keys.
const INITIAL_KEY_BIAS: [u8; 16] = [
    0x76, 0x1d, 0xd1, 0x67, 0xc2, 0xd2, 0xe2, 0xcd, 0x4f, 0x1d, 0x56, 0x88, 0x4f, 0x62, 0xed, 0xb2,
];
const FINAL_KEY_BIAS: [u8; 16] = [
    0x82, 0x5e, 0x2d, 0x95, 0x0b, 0xdd, 0x80, 0x38, 0x0a, 0x64, 0x88, 0x52, 0x1c, 0xbf, 0xdc, 0xaa,
];

// Compose the native word masks, row/column coordinates and byte decode once.
const ROUND_KEY_BIAS: [[u8; 16]; 9] = {
    let mut bias = [[0; 16]; 9];
    let mut index = 0;
    while index < 144 {
        let round = index / 16;
        let byte = index % 16;
        let column = (byte / 4 + 3 * round) % 4;
        let row = (byte + 1) % 4;
        let mask = key_word_mask(4 * round + column);
        let encoded = ((mask ^ (mask >> 32)) >> (8 * (3 - byte % 4))) as u8;
        bias[round][byte] =
            otp_rounds::KEY_BIAS[round][4 * column + row] ^ inverse_linear_byte(encoded);
        index += 1;
    }
    bias
};

/// Round keys of the OTP's AES-128 CBC-MAC, independent of the counter.
pub(crate) struct Parameters {
    // Saved server payloads hold standard AES-128 schedules, but arbitrary
    // payloads keep eleven independent keys, so I can't collapse them to one.
    keys: [[u8; 16]; 11],
}

impl Parameters {
    pub(crate) fn from_ciphertext(ciphertext: &ModernOtpPayload) -> Self {
        let mut payload = otp_cipher::decrypt(ciphertext.as_bytes());
        otp_payload::transform(&mut payload);
        Self::from_payload(&payload)
    }

    pub(crate) fn from_payload(payload: &[u8; 400]) -> Self {
        let byte = |index| otp_payload::field_byte(payload, index);
        let mask: [u8; 16] = std::array::from_fn(|i| {
            byte(otp_payload::INITIAL_MASK + i)
                ^ inverse_linear_byte(
                    byte(otp_payload::FIRST_KEYS + i) ^ byte(otp_payload::SECOND_KEYS + i),
                )
        });
        let keys = std::array::from_fn(|round| {
            std::array::from_fn(|i| match round {
                0 => mask[i] ^ INITIAL_KEY_BIAS[i],
                10 => mask[i] ^ inverse_linear_byte(byte(i)) ^ FINAL_KEY_BIAS[i],
                _ => {
                    inverse_linear_byte(
                        byte(otp_payload::FIRST_KEYS + 16 * round + i)
                            ^ byte(otp_payload::SECOND_KEYS + 16 * round + i),
                    ) ^ ROUND_KEY_BIAS[round - 1][i]
                }
            })
        });
        Self { keys }
    }

    /// The raw OTP is the zero-IV CBC-MAC of the three hash states.
    pub(crate) fn generate_from_states(&self, hash_states: &[u8; 96]) -> RawOtp {
        RawOtp::new_from_bytes(cbc_mac([0; 16], hash_states, &self.keys))
    }

    /// Retain the CBC ciphertext after the four fixed seed-hash blocks.
    pub(crate) fn prefix_state(&self, seed_hash_states: &[u8; 64]) -> [u8; 16] {
        cbc_mac([0; 16], seed_hash_states, &self.keys)
    }

    pub(crate) fn generate_after_prefix(
        &self,
        cbc_prefix: &[u8; 16],
        counter_hash_state: &[u8; 32],
    ) -> RawOtp {
        RawOtp::new_from_bytes(cbc_mac(*cbc_prefix, counter_hash_state, &self.keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::XorShift;

    #[test]
    fn composed_path_matches_the_native_boundaries() {
        // The fold words only feed masks that cancel, so random folds must not matter.
        let mut random = XorShift(0x6ad1_4059);
        for case in 0..256 {
            let payload = random.bytes();
            let parameters = Parameters::from_payload(&payload);
            for sample in 0..8 {
                let states = random.bytes();
                let folds = std::array::from_fn(|_| if case == 0 { 0 } else { random.next_u32() });
                assert_eq!(
                    parameters.generate_from_states(&states).into_bytes(),
                    generate_from_hash_states(&states, &payload, folds),
                    "case {case}, sample {sample}",
                );
                let prefix = parameters.prefix_state(&<[u8; 64]>::try_from(&states[..64]).unwrap());
                assert_eq!(
                    parameters
                        .generate_after_prefix(
                            &prefix,
                            &<[u8; 32]>::try_from(&states[64..]).unwrap()
                        )
                        .into_bytes(),
                    generate_from_hash_states(&states, &payload, folds),
                    "prefix case {case}, sample {sample}",
                );
            }
        }
    }
}
