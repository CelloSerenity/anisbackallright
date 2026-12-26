//! Byte primitives of the identity garblers.

/// Low byte of floor(value² / 2), retaining the widened square's ninth bit.
pub(crate) fn half_square(value: u8) -> u8 {
    // For value = 2*a + b, b in {0,1}, floor(value²/2) = a*(value+b).
    (value >> 1).wrapping_mul(value.wrapping_add(value & 1))
}

/// SHA-2's Ch: each bit from `when_set` or `when_clear`, by the mask bit.
pub(crate) fn select(mask: u8, when_set: u8, when_clear: u8) -> u8 {
    when_clear ^ (mask & (when_set ^ when_clear))
}

/// SHA-2's Maj, bitwise.
pub(crate) fn majority(a: u8, b: u8, c: u8) -> u8 {
    (a & b) | (c & (a | b))
}

/// A rotation that gives zero for a zero count, like playfair's `weird_rol8`.
pub(crate) fn xor_rotate_left(value: u8, count: u8) -> u8 {
    // The garbler XORs two complementary shifts, which cancel at a zero count.
    let count = count & 7;
    if count == 0 {
        0
    } else {
        value.rotate_left(u32::from(count))
    }
}

pub(crate) fn xor_rotate_right(value: u8, count: u8) -> u8 {
    xor_rotate_left(value, count.wrapping_neg())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_square_preserves_multiply_before_divide_for_every_byte() {
        for value in 0..=u8::MAX {
            let widened = u16::from(value) * u16::from(value);
            assert_eq!(half_square(value), (widened / 2) as u8);
        }
        // Narrowing the square before division would discard this bit.
        assert_eq!(half_square(16), 128);
    }

    fn shift_right(value: u8, count: u8) -> u8 {
        value.checked_shr(u32::from(count)).unwrap_or(0)
    }

    fn shift_left(value: u8, count: u8) -> u8 {
        value.checked_shl(u32::from(count)).unwrap_or(0)
    }

    #[test]
    fn xor_rotations_preserve_the_original_byte_shifts_for_every_input() {
        for value in 0..=u8::MAX {
            for count in 0..=u8::MAX {
                assert_eq!(
                    xor_rotate_left(value, count),
                    shift_left(value, count & 7) ^ shift_right(value, count.wrapping_neg() & 7),
                );
                assert_eq!(
                    xor_rotate_right(value, count),
                    shift_right(value, count & 7) ^ shift_left(value, count.wrapping_neg() & 7),
                );
            }
        }
    }

    #[test]
    fn boolean_helpers_match_each_bit_truth_table() {
        for bit in 0..8 {
            for pattern in 0u8..8 {
                let a = (pattern & 1) << bit;
                let b = ((pattern >> 1) & 1) << bit;
                let c = ((pattern >> 2) & 1) << bit;
                assert_eq!(
                    majority(a, b, c),
                    u8::from(pattern.count_ones() >= 2) << bit
                );
                assert_eq!(select(a, b, c), if a != 0 { b } else { c });
            }
        }
    }
}
