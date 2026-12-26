//! SHA-256's (FIPS 180-4) schedule lags, round sequencing and padding, shared by the two OTP hashes.

/// A SHA-256 variant: its own constants, schedule word, round terms and feed-forward.
pub(crate) trait SHA256Variant {
    const INITIAL_STATE: [u32; 8];
    const ROUND_CONSTANTS: [u32; 64];

    /// W[t] from W[t-16], W[t-15], W[t-7] and W[t-2].
    fn schedule_word(lagged: [u32; 4]) -> u32;
    /// T1 and T2: `a` becomes T1 + T2 and `e` becomes d + T1.
    fn round_terms(state: [u32; 8], word: u32, constant: u32) -> (u32, u32);
    fn feed_forward(rounds: [u32; 8], input: [u32; 8]) -> [u32; 8];

    fn expand(block: &[u8; 64]) -> [u32; 64] {
        let mut words = [0; 64];
        for (word, bytes) in words.iter_mut().zip(block.as_chunks().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            words[i] =
                Self::schedule_word([words[i - 16], words[i - 15], words[i - 7], words[i - 2]]);
        }
        words
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64], constants: &[u32; 64]) {
        let mut rounds = *state;
        for (&word, &constant) in Self::expand(block).iter().zip(constants) {
            let (first, second) = Self::round_terms(rounds, word, constant);
            let [a, b, c, d, e, f, g, _] = rounds;
            rounds = [
                first.wrapping_add(second),
                a,
                b,
                c,
                d.wrapping_add(first),
                e,
                f,
                g,
            ];
        }
        *state = Self::feed_forward(rounds, *state);
    }

    /// Hash a message of up to 119 bytes, padded like SHA-256.
    fn digest(message: &[u8]) -> [u32; 8] {
        let length = (message.len() + 9).div_ceil(64) * 64;
        assert!(length <= 128, "OTP hash messages fit in two blocks.");
        let mut padded = [0; 128];
        padded[..message.len()].copy_from_slice(message);
        padded[message.len()] = 0x80;
        padded[length - 8..length].copy_from_slice(&(message.len() as u64 * 8).to_be_bytes());
        let mut state = Self::INITIAL_STATE;
        for block in padded[..length].as_chunks().0 {
            Self::compress(&mut state, block, &Self::ROUND_CONSTANTS);
        }
        state
    }

    /// The first two hash states depend only on the account seed.
    fn seed_states(record_input: &[u8; 32]) -> [u8; 64] {
        let first = Self::digest(record_input);
        let mixed = mix_output(&first);
        let second = Self::digest(&[mixed, mixed].concat());
        let mut states = [0; 64];
        states[..32].copy_from_slice(&serialize(&first));
        states[32..].copy_from_slice(&serialize(&second));
        states
    }

    /// Only the third hash consumes the counter-bearing message.
    fn counter_state(record_input: &[u8; 32], counter: u32) -> [u8; 32] {
        serialize(&Self::digest(&super::otp_message::build(
            record_input,
            counter,
        )))
    }

    fn hash_states(record_input: &[u8; 32], counter: u32) -> [u8; 96] {
        let mut states = [0; 96];
        states[..64].copy_from_slice(&Self::seed_states(record_input));
        states[64..].copy_from_slice(&Self::counter_state(record_input, counter));
        states
    }
}

pub(crate) fn serialize(state: &[u32; 8]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (target, word) in bytes.as_chunks_mut().0.iter_mut().zip(state) {
        *target = word.to_be_bytes();
    }
    bytes
}

/// Bespoke byte shuffle between the first two hashes; no standard construction matches it.
pub(crate) fn mix_output(state: &[u32; 8]) -> [u8; 32] {
    let bytes = serialize(state);
    std::array::from_fn(|i| bytes[(5 * i + 7) % 32] ^ bytes[(5 * i * i + 9) % 32].wrapping_add(42))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::XorShift;
    use sha2::Digest;

    /// floor(2^32 * frac(p^(1/degree))) for the first N primes, as FIPS 180-4 section 4.2.2 defines SHA-256's constants.
    const fn prime_roots<const N: usize>(degree: u32) -> [u32; N] {
        let mut roots = [0; N];
        let (mut count, mut prime) = (0, 2u128);
        while count < N {
            let mut divisor = 2;
            while divisor * divisor <= prime && prime % divisor != 0 {
                divisor += 1;
            }
            if divisor * divisor > prime {
                let target = prime << (32 * degree);
                let (mut low, mut high) = (0u128, 1u128 << 40);
                while high - low > 1 {
                    let middle = (low + high) / 2;
                    if middle.pow(degree) <= target {
                        low = middle;
                    } else {
                        high = middle;
                    }
                }
                roots[count] = low as u32;
                count += 1;
            }
            prime += 1;
        }
        roots
    }

    /// SHA-256's own functions (FIPS 180-4 sections 4.1.2 and 6.2.2) in the shared sequencing.
    struct SHA256;

    impl SHA256Variant for SHA256 {
        const INITIAL_STATE: [u32; 8] = prime_roots(2);
        const ROUND_CONSTANTS: [u32; 64] = prime_roots(3);

        fn schedule_word([oldest, a, previous, b]: [u32; 4]) -> u32 {
            let sigma_0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let sigma_1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            sigma_1
                .wrapping_add(previous)
                .wrapping_add(sigma_0)
                .wrapping_add(oldest)
        }

        fn round_terms([a, b, c, _, e, f, g, h]: [u32; 8], word: u32, constant: u32) -> (u32, u32) {
            let sigma_1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let sigma_0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            (
                h.wrapping_add(sigma_1)
                    .wrapping_add(choose)
                    .wrapping_add(constant)
                    .wrapping_add(word),
                sigma_0.wrapping_add(majority),
            )
        }

        fn feed_forward(rounds: [u32; 8], input: [u32; 8]) -> [u32; 8] {
            std::array::from_fn(|i| rounds[i].wrapping_add(input[i]))
        }
    }

    #[test]
    fn shared_sequencing_with_sha256_functions_is_sha256() {
        assert_eq!(SHA256::INITIAL_STATE[0], 0x6a09_e667);
        assert_eq!(SHA256::ROUND_CONSTANTS[63], 0xc671_78f2);
        let mut random = XorShift(0x5ea2_5600);
        for length in 0..=119 {
            for _ in 0..4 {
                let message: Vec<u8> = (0..length).map(|_| random.next_u32() as u8).collect();
                let expected: [u8; 32] = sha2::Sha256::digest(&message).into();
                assert_eq!(serialize(&SHA256::digest(&message)), expected);
            }
        }
    }
}
