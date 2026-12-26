//! Final conversion from the six-block consumer's native words to the raw OTP.

use crate::algorithms::otp_word_encoding::inverse_linear_byte;

fn decode_word(word: u32) -> u32 {
    u32::from_le_bytes(word.to_le_bytes().map(inverse_linear_byte))
}

// The table, byte and final offsets combine after the linear word decode.
// The first word also absorbs its input offset; the fourth cancels completely.
const OUTPUT_BIAS: [u32; 4] = [0x402a_3cea, 0xeeb3_c7c3, 0xe37f_e12d, 0];

/// Four output masks with the native boundary encodings removed.
pub struct Parameters {
    masks: [u32; 4],
}

impl Parameters {
    /// Decode twelve native u32 fields, in this stack-offset order:
    /// 1360, 1348, 1320, 1338, 1328, 1330, 1368, 1358, 1350, 1340, 13e8, 13f0.
    /// The final two fields remove chaining from the middle two state words.
    pub fn from_encoded_words(words: [u32; 12]) -> Self {
        let [
            first,
            second,
            shared,
            third,
            fourth,
            fourth_bit,
            out_first,
            out_second,
            out_third,
            out_fourth,
            chain_second,
            chain_third,
        ] = words;
        let fourth = (fourth ^ 0xa685_4d2c).wrapping_sub(2 * ((fourth ^ fourth_bit) & 1));
        let input_masks = [
            first,
            second ^ shared ^ chain_second,
            third ^ shared ^ chain_third,
            fourth,
        ];
        let output_masks = [out_first, out_second, out_third, out_fourth];
        Self {
            masks: std::array::from_fn(|i| {
                decode_word(input_masks[i]) ^ output_masks[i] ^ OUTPUT_BIAS[i]
            }),
        }
    }

    /// Convert the W16/W19/W28/W3 word order returned by `otp_rounds` to OTP.
    pub fn finish(&self, state: [u32; 4]) -> [u8; 16] {
        let mut output = [0; 16];
        for (i, word) in [state[0], state[2], state[1], state[3]]
            .into_iter()
            .enumerate()
        {
            output[4 * i..4 * i + 4]
                .copy_from_slice(&(decode_word(word) ^ self.masks[i]).to_be_bytes());
        }
        output
    }
}
