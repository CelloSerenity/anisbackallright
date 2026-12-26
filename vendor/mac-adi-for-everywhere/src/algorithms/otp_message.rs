//! The counter-bearing message of the third OTP hash.

/// Start the 55-byte message from the counter's residues modulo four primes.
pub fn time_seed(counter: u32) -> [u8; 55] {
    // Each residue keeps its low 16 bits, big-endian. The divisors are all prime,
    // but no residue-number or CRT scheme uses them afterwards; the rest stays zero.
    let mut message = [0; 55];
    let primes: [u32; 4] = [1_000_001_393, 2_524_101_529, 69_541_079, 878_525_863];
    for (target, prime) in message[..8].as_chunks_mut().0.iter_mut().zip(primes) {
        *target = ((counter % prime) as u16).to_be_bytes();
    }
    message
}

/// Mix the record seed's odd bytes into the time seed, for the third OTP hash.
pub fn build(record_input: &[u8; 32], counter: u32) -> [u8; 55] {
    // Bespoke feedback: the sixteen odd input bytes repeat six times, and the
    // state keeps its low two bits set. The multiply carries, so this isn't a
    // GF(2) byte map either.
    let mut message = time_seed(counter);
    let mut state = 0x93_u8;
    for i in 0..96 {
        let destination = (i + 7) % 55;
        message[destination] ^= record_input[(2 * i + 1) % 32].wrapping_add(state);
        state ^= message[destination].wrapping_mul(0x44);
    }
    message
}
