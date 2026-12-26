//! FairPlay SAP-hash's scramble and reverse scramble, over ADI's buffer sizes.

// These are the two recurrences of the public SAP hash (playfair's sap_hash.c):
// same lags, rotations and operators. ADI runs them over a 384-byte message
// instead of 210 bytes and over 80..=256 or 20..=60 byte accumulators instead of
// a 16-byte key, and its first pass takes a true modulo where SAP wraps at 2^32.

#[derive(Clone, Copy)]
pub(super) enum Indexing {
    Circular,
    /// SAP's `((i - lag) & 0xffffffff) % length`.
    Wrapping32,
}

impl Indexing {
    /// Walk each lag around the ring, keeping the jump where `i - lag` wraps to zero.
    fn lagged_indices<const N: usize>(
        self,
        length: usize,
        lags: [u32; N],
        count: u32,
    ) -> impl Iterator<Item = (usize, [usize; N])> {
        let mut target = 0;
        let mut sources = lags.map(|lag| match self {
            Indexing::Circular => (length - lag as usize % length) % length,
            Indexing::Wrapping32 => (lag.wrapping_neg() % length as u32) as usize,
        });
        (0..count).map(move |index| {
            let current = (target, sources);
            target = advance(target, length);
            for (source, lag) in sources.iter_mut().zip(lags) {
                *source = match self {
                    Indexing::Wrapping32 if index + 1 == lag => 0,
                    _ => advance(*source, length),
                };
            }
            current
        })
    }
}

fn advance(index: usize, length: usize) -> usize {
    if index + 1 == length { 0 } else { index + 1 }
}

/// SAP's scramble: four sweeps of lags 13, 57 and 155.
pub(super) fn prepare<const N: usize>(buffer: &mut [u8; N], indexing: Indexing) {
    for (target, [a, b, c]) in indexing.lagged_indices(N, [13, 57, 155], 4 * N as u32) {
        let a = buffer[a].rotate_left(3);
        let b = buffer[b].rotate_left(5);
        let c = buffer[c].rotate_left(7);
        buffer[target] = (buffer[target] ^ a).wrapping_add(b).wrapping_sub(c);
    }
}

/// SAP's XOR fold of the garbled buffers, then 256 reverse-scramble steps of lags 7, 37 and 177.
pub(super) fn mix(
    fold_accumulator: &mut [u8],
    accumulation_inputs: [&[u8]; 3],
    indexing: Indexing,
) {
    let length = fold_accumulator.len();
    for input in accumulation_inputs {
        for chunk in input.chunks(length) {
            for (target, byte) in fold_accumulator.iter_mut().zip(chunk) {
                *target ^= byte;
            }
        }
    }
    // SAP runs 16 rounds over a 16-byte key; I run the same 256 steps around a ring of any length.
    for (target, [a, b, c]) in indexing.lagged_indices(length, [7, 37, 177], 256) {
        fold_accumulator[target] ^= fold_accumulator[a].rotate_left(1)
            ^ fold_accumulator[b].rotate_left(6)
            ^ fold_accumulator[c].rotate_left(5);
    }
}

pub(super) fn validate_length(
    length: usize,
    indexing: Indexing,
) -> Result<(), crate::InvalidIdentityFoldLength> {
    let bounds = match indexing {
        Indexing::Circular => 80..=256,
        Indexing::Wrapping32 => 20..=60,
    };
    if bounds.contains(&length) {
        Ok(())
    } else {
        Err(crate::InvalidIdentityFoldLength)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::XorShift;

    // The two loops of playfair's sap_hash.c (github.com/EstebanKubata/playfair),
    // written out index by index for any buffer length.
    fn lagged(index: u32, lag: u32, length: usize, wrapping: bool) -> usize {
        if wrapping {
            (index.wrapping_sub(lag) % length as u32) as usize
        } else {
            (i64::from(index) - i64::from(lag)).rem_euclid(length as i64) as usize
        }
    }

    fn sap_scramble(buffer: &mut [u8], wrapping: bool) {
        let length = buffer.len();
        for i in 0..4 * length as u32 {
            let x = buffer[lagged(i, 155, length, wrapping)];
            let y = buffer[lagged(i, 57, length, wrapping)];
            let z = buffer[lagged(i, 13, length, wrapping)];
            let w = buffer[lagged(i, 0, length, wrapping)];
            buffer[i as usize % length] = y
                .rotate_left(5)
                .wrapping_add(z.rotate_left(3) ^ w)
                .wrapping_sub(x.rotate_left(7));
        }
    }

    fn sap_finish(key: &mut [u8; 16], buffers: [&[u8]; 3]) {
        for buffer in buffers {
            for (i, byte) in buffer.iter().enumerate() {
                key[i % 16] ^= byte;
            }
        }
        for _ in 0..16 {
            for i in 0..16 {
                let x = key[lagged(i, 7, 16, true)];
                let y = key[i as usize];
                let z = key[lagged(i, 37, 16, true)];
                let w = key[lagged(i, 177, 16, true)];
                key[i as usize] = x.rotate_left(1) ^ y ^ z.rotate_left(6) ^ w.rotate_left(5);
            }
        }
    }

    // ADI's generalisation of the reverse scramble: 256 consecutive steps on a ring.
    fn ring_reverse_scramble(ring: &mut [u8], wrapping: bool) {
        let length = ring.len();
        for i in 0..256 {
            let x = ring[lagged(i, 7, length, wrapping)];
            let z = ring[lagged(i, 37, length, wrapping)];
            let w = ring[lagged(i, 177, length, wrapping)];
            ring[i as usize % length] ^= x.rotate_left(1) ^ z.rotate_left(6) ^ w.rotate_left(5);
        }
    }

    fn check_prepare<const N: usize>(random: &mut XorShift) {
        for (indexing, wrapping) in [(Indexing::Circular, false), (Indexing::Wrapping32, true)] {
            let mut expected: [u8; N] = random.bytes();
            let mut actual = expected;
            sap_scramble(&mut expected, wrapping);
            prepare(&mut actual, indexing);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn recurrences_are_sap_hash_scramble_and_finish() {
        let mut random = XorShift(0x05a9_ba54);
        for _ in 0..32 {
            check_prepare::<210>(&mut random);
            check_prepare::<384>(&mut random);
            let buffers: ([u8; 20], [u8; 35], [u8; 210]) =
                (random.bytes(), random.bytes(), random.bytes());
            let start: [u8; 16] = random.bytes();
            let mut expected = start;
            sap_finish(&mut expected, [&buffers.0, &buffers.1, &buffers.2]);
            // 2^32 is a multiple of 16, so both index rules agree on SAP's key.
            for indexing in [Indexing::Circular, Indexing::Wrapping32] {
                let mut actual = start;
                mix(&mut actual, [&buffers.0, &buffers.1, &buffers.2], indexing);
                assert_eq!(actual, expected);
            }
            // At ADI's own lengths the index rules differ, and lags can land on the target.
            for (length, indexing, wrapping) in [
                (20, Indexing::Wrapping32, true),
                (37, Indexing::Wrapping32, true),
                (60, Indexing::Wrapping32, true),
                (80, Indexing::Circular, false),
                (177, Indexing::Circular, false),
                (256, Indexing::Circular, false),
            ] {
                let mut expected: Vec<u8> = (0..length).map(|_| random.next_u32() as u8).collect();
                let mut actual = expected.clone();
                ring_reverse_scramble(&mut expected, wrapping);
                mix(&mut actual, [&[], &[], &[]], indexing);
                assert_eq!(actual, expected, "length {length}");
            }
        }
    }
}
