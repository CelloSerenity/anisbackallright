//! The legacy OTP hash: SHA-256's skeleton with its own substitutions and constants.

use crate::OtpSeed;
use crate::algorithms::otp_hash_common::SHA256Variant;

// Like the modern hash, this matches SHA-256 under no output encoding I tried,
// and the constants aren't SHA-2's prime roots. Besides the constants, the
// deviations are the ones commented below.
pub(crate) struct LegacyHash;

impl SHA256Variant for LegacyHash {
    const INITIAL_STATE: [u32; 8] = [
        0xa68565dc, 0xc7728228, 0x6f0d9521, 0xc9a5d106, 0xbca9309d, 0xdf9ba1ab, 0x52530915,
        0x6e751411,
    ];
    const ROUND_CONSTANTS: [u32; 64] = [
        0x21dc111c, 0xb76c57c1, 0x30e73308, 0x862b5795, 0x77599cb4, 0xc03ae423, 0x56d5b89e,
        0x2866da22, 0x9d7c4bfe, 0x31a60565, 0x22d50858, 0x5806ac8e, 0xec8bbc0d, 0xb1914964,
        0x7cecb88a, 0x8c083ab9, 0xd005ff2f, 0x4418c05d, 0xb6016fd4, 0x155fd05b, 0x62cdeef6,
        0xc7e6224c, 0xb32a3bbf, 0x7c394219, 0x31d26da9, 0x6620ffc3, 0xecc8a7c5, 0x4155ccf8,
        0xee9ad4d6, 0xde0aefa4, 0x7ad041aa, 0xff885909, 0xb729525f, 0xa138aa75, 0x125e51ad,
        0x89433297, 0xe0e7e5af, 0x50feb64a, 0xfe123e88, 0xd3f25b07, 0x8f758b70, 0xb1360268,
        0x2b18a51b, 0x7dde32ef, 0x7c5948d2, 0x1b97e53d, 0x1a107e97, 0x5b0b40c3, 0x10fb7ee4,
        0xbda3389f, 0x4f2d6cfe, 0xde3225ac, 0xa350f5bc, 0x58c946bb, 0xf4a9c1f4, 0x0a22df25,
        0xf99c3fbb, 0xb3de00e8, 0x0d7df081, 0x3b8b88c2, 0x6b0cd421, 0x4473345b, 0x0c8726e4,
        0x4d6f79bc,
    ];

    fn schedule_word([oldest, a, previous, b]: [u32; 4]) -> u32 {
        // SHA-256 XORs within σ0 and σ1 and adds the four schedule terms; here
        // σ0 is ROTR7 + ROTR18 - SHR3, σ1 is ROTR17 - ROTR19 - SHR10, they're
        // XORed together and W[t-16] is subtracted.
        let sigma_0 = a
            .rotate_right(7)
            .wrapping_add(a.rotate_right(18))
            .wrapping_sub(a >> 3);
        let sigma_1 = b
            .rotate_right(17)
            .wrapping_sub(b.rotate_right(19))
            .wrapping_sub(b >> 10);
        (sigma_0 ^ sigma_1)
            .wrapping_add(previous)
            .wrapping_sub(oldest)
    }

    fn round_terms([a, b, c, _, e, f, g, h]: [u32; 8], word: u32, constant: u32) -> (u32, u32) {
        // SHA-256 has T1 = h + Σ1(e) + Ch(e, f, g) + K + W and T2 = Σ0(a) + Maj(a, b, c).
        // Here Σ1 is (ROTR6 ^ ROTR11) + ROTR25, Ch becomes e + (e ^ f) + 2g,
        // Σ0 is ROTR2 - ROTR13 - ROTR22 and Maj becomes 2(b - (a & !c)).
        let first = h
            .wrapping_add(e)
            .wrapping_add(e ^ f)
            .wrapping_add(g.wrapping_mul(2))
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11))
            .wrapping_add(e.rotate_right(25))
            .wrapping_add(word)
            .wrapping_add(constant);
        let second = a
            .rotate_right(2)
            .wrapping_sub(a.rotate_right(13))
            .wrapping_sub(a.rotate_right(22))
            .wrapping_add(b.wrapping_sub(a & !c).wrapping_mul(2));
        (first, second)
    }

    fn feed_forward([a, b, c, d, e, f, g, h]: [u32; 8], input: [u32; 8]) -> [u32; 8] {
        // SHA-256 adds every input word.
        [
            a.wrapping_sub(input[0]),
            b.wrapping_sub(input[1]),
            c.wrapping_sub(input[2]),
            d.wrapping_add(input[3]),
            e.wrapping_sub(input[4]),
            f.wrapping_add(input[5]),
            g ^ input[6],
            h ^ input[7],
        ]
    }
}

/// Expand one block into the legacy 64-word schedule.
pub fn expand(block: &[u8; 64]) -> [u32; 64] {
    LegacyHash::expand(block)
}

/// Compress one block with explicit constants, including the feed-forward.
pub fn compress(state: &mut [u32; 8], block: &[u8; 64], constants: &[u32; 64]) {
    LegacyHash::compress(state, block, constants);
}

impl OtpSeed {
    pub fn derive_legacy_hash_states(&self, counter: u32) -> [u8; 96] {
        LegacyHash::hash_states(self.as_bytes(), counter)
    }

    pub fn derive_legacy_seed_states(&self) -> [u8; 64] {
        LegacyHash::seed_states(self.as_bytes())
    }

    pub fn derive_legacy_counter_state(&self, counter: u32) -> [u8; 32] {
        LegacyHash::counter_state(self.as_bytes(), counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_legacy_digests() {
        // Captured from the previous closure-based implementation.
        let seed = OtpSeed::new_from_bytes(std::array::from_fn(|i| (7 * i + 3) as u8));
        assert_eq!(
            hex::encode(seed.derive_legacy_hash_states(0x1234_5678)),
            "9737705aa0f3b10f9cb703722cc4c1eab2b311047364917d0eea22ae6cb170737cb4da93ff1ba0ee29756d847c667c817c6cdbd995c0014f53cfe898c9f561c4737905b3ccdc9e7f17f54d1b789177d533759d5bd9c79e5a02211b5b6bc80bef"
        );
    }
}
