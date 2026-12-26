//! The modern OTP hash: SHA-256's skeleton with substituted operators and constants.

use crate::OtpSeed;
use crate::algorithms::otp_hash_common::{self, SHA256Variant};

// My searches found no byte, word or GF(2)-affine output encoding relating this
// to SHA-256, and the constants aren't SHA-2's prime roots either. Besides the
// constants, the deviations are the ones commented below; the rest is FIPS 180-4.
pub(crate) struct ModernHash;

impl SHA256Variant for ModernHash {
    const INITIAL_STATE: [u32; 8] = [
        0x3360fee1, 0x6a5d42ba, 0xbd465473, 0xe95b18d4, 0xa1855d86, 0xfc9b1de3, 0xb9f4601a,
        0xb664c489,
    ];
    const ROUND_CONSTANTS: [u32; 64] = [
        0x2cd39470, 0x32ce453d, 0xfed85f11, 0xcec3caac, 0x84b3b492, 0x681646a5, 0x9ace0336,
        0xa10e5838, 0x3326574b, 0xb780c8c9, 0xec1e6560, 0xd5fb1f47, 0x6faf2f10, 0x58ca1223,
        0xc8bcf0c8, 0xc8f04afa, 0xf4bb0e3a, 0xe5a6f87a, 0xf906432b, 0x11c9374c, 0x121d3024,
        0x2f482881, 0xe541bfdb, 0xa23a8a88, 0xb439346c, 0x1189e924, 0x2efe6ccb, 0xff64deb8,
        0x23d8e7e1, 0x84f27741, 0x0f7ffc14, 0xe108709d, 0x75e4a091, 0xeae66ff9, 0x58d64b23,
        0xc201d45b, 0xbbb273ea, 0x19809e53, 0xd106a10e, 0x15d30ab0, 0x0f5270aa, 0x0944af32,
        0x5c904dfd, 0x0ad8e46e, 0xc18e7215, 0x81a4cf9d, 0x605f4608, 0x7157269c, 0xec982070,
        0xd90d9b9f, 0x80d855f6, 0xd4c2e227, 0x27dd8e44, 0x0f57876d, 0x77467601, 0xb440ce26,
        0x3c37c3f9, 0x2cc81563, 0x52e9e84e, 0xdd4de751, 0x3b9c57a2, 0xfd1fea25, 0xb14c8252,
        0xe6b78ab5,
    ];

    fn schedule_word([oldest, a, previous, b]: [u32; 4]) -> u32 {
        // SHA-256 XORs all three σ0 terms and adds the four schedule terms; here
        // SHR3 is subtracted from σ0 and only W[t-16] is added to the XOR of the rest.
        let sigma_0 = (a.rotate_right(7) ^ a.rotate_right(18)).wrapping_sub(a >> 3);
        let sigma_1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        oldest.wrapping_add(sigma_0 ^ sigma_1 ^ previous)
    }

    fn round_terms([a, b, c, _, e, f, g, h]: [u32; 8], word: u32, constant: u32) -> (u32, u32) {
        // SHA-256 has T1 = h + Σ1(e) + Ch(e, f, g) + K + W and T2 = Σ0(a) + Maj(a, b, c).
        // Here Σ1 is ROTR6 - ROTR11 + ROTR25, h is XORed in, Ch becomes
        // -e - (e ^ f) + 2g, W is subtracted, and T2 XORs Σ0 with 2((a & c) - (a & b)).
        let sigma_0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let sigma_1 = e
            .rotate_right(6)
            .wrapping_sub(e.rotate_right(11))
            .wrapping_add(e.rotate_right(25));
        let first = (sigma_1 ^ h)
            .wrapping_sub(e)
            .wrapping_sub(f ^ e)
            .wrapping_add(g.wrapping_mul(2))
            .wrapping_sub(word)
            .wrapping_add(constant);
        let second = sigma_0 ^ (a & c).wrapping_sub(a & b).wrapping_mul(2);
        (first, second)
    }

    fn feed_forward([a, b, c, d, e, f, g, h]: [u32; 8], input: [u32; 8]) -> [u32; 8] {
        // SHA-256 adds every input word.
        [
            a.wrapping_sub(input[0]),
            b ^ input[1],
            c.wrapping_sub(input[2]),
            d ^ input[3],
            e.wrapping_add(input[4]),
            f ^ input[5],
            g.wrapping_sub(input[6]),
            h.wrapping_sub(input[7]),
        ]
    }
}

/// Expand one block into the modern 64-word schedule.
pub fn expand(block: &[u8; 64]) -> [u32; 64] {
    ModernHash::expand(block)
}

/// Compress one block with explicit constants, including the feed-forward.
pub fn compress(state: &mut [u32; 8], block: &[u8; 64], constants: &[u32; 64]) {
    ModernHash::compress(state, block, constants);
}

/// Mix the big-endian compression state into its 32-byte output.
pub fn mix_output(state: &[u32; 8]) -> [u8; 32] {
    otp_hash_common::mix_output(state)
}

/// Hash a 32-byte input and mix the result, as the first OTP stage does.
pub fn transform32(input: &[u8; 32]) -> [u8; 32] {
    mix_output(&ModernHash::digest(input))
}

/// Hash the second OTP stage's 64-byte message, without output mixing.
pub fn digest64(input: &[u8; 64]) -> [u8; 32] {
    otp_hash_common::serialize(&ModernHash::digest(input))
}

/// Hash the third OTP stage's 55-byte message, without output mixing.
pub fn digest55(input: &[u8; 55]) -> [u8; 32] {
    otp_hash_common::serialize(&ModernHash::digest(input))
}

impl OtpSeed {
    pub fn derive_modern_hash_states(&self, counter: u32) -> [u8; 96] {
        ModernHash::hash_states(self.as_bytes(), counter)
    }

    pub fn derive_modern_seed_states(&self) -> [u8; 64] {
        ModernHash::seed_states(self.as_bytes())
    }

    pub fn derive_modern_counter_state(&self, counter: u32) -> [u8; 32] {
        ModernHash::counter_state(self.as_bytes(), counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_modern_digests() {
        // Captured from the previous closure-based implementation.
        let input: [u8; 64] = std::array::from_fn(|i| (7 * i + 3) as u8);
        assert_eq!(
            hex::encode(digest64(&input)),
            "82a9f066519253f9b8f105dcf14409450c4cde179be39a6b07931c2853201c91"
        );
        assert_eq!(
            hex::encode(transform32(input[..32].try_into().unwrap())),
            "36952a2a494945e1c500b0df60f7fd61641094b88c3f4726ef51a5d206005a55"
        );
        assert_eq!(
            hex::encode(
                OtpSeed::new_from_bytes(input[..32].try_into().unwrap())
                    .derive_modern_hash_states(0x1234_5678)
            ),
            "7876581c49a707474847f9f0981fe3b40ec86c7a18a59515bf523e351db8ee9ec338da436ed3bf3059d1a5c073fa33dd9810ff1f006bdb38ef9dc22c056cf6b9b3effd3ecc7c721cadf307978ef5f69fab6558318d8123a076ea7e02f7e8455a"
        );
    }
}
