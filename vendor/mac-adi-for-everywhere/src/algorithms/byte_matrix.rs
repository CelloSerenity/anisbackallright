//! GF(2) linear byte maps; a basis holds the images of bits 0..7 and `compose` applies its second map first.

pub const fn linear(value: u8, basis: &[u8; 8]) -> u8 {
    let mut result = 0;
    let mut bit = 0;
    while bit < 8 {
        result ^= basis[bit] & 0u8.wrapping_sub((value >> bit) & 1);
        bit += 1;
    }
    result
}

pub const fn compose(first: &[u8; 8], second: &[u8; 8]) -> [u8; 8] {
    let mut result = [0; 8];
    let mut column = 0;
    while column < 8 {
        result[column] = linear(second[column], first);
        column += 1;
    }
    result
}

pub const fn invert(mut columns: [u8; 8]) -> Option<[u8; 8]> {
    let mut inverse = [1, 2, 4, 8, 16, 32, 64, 128];
    let mut bit = 0;
    while bit < 8 {
        let mut pivot = bit;
        while pivot < 8 && columns[pivot] & (1 << bit) == 0 {
            pivot += 1;
        }
        if pivot == 8 {
            return None;
        }
        columns.swap(bit, pivot);
        inverse.swap(bit, pivot);
        let mut column = 0;
        while column < 8 {
            if column != bit && columns[column] & (1 << bit) != 0 {
                columns[column] ^= columns[bit];
                inverse[column] ^= inverse[bit];
            }
            column += 1;
        }
        bit += 1;
    }
    Some(inverse)
}

/// Invert a bank in order, reporting its first singular matrix.
pub(crate) const fn invert_all<const N: usize>(
    mut matrices: [[u8; 8]; N],
) -> Result<[[u8; 8]; N], usize> {
    let mut index = 0;
    while index < N {
        matrices[index] = match invert(matrices[index]) {
            Some(inverse) => inverse,
            None => return Err(index),
        };
        index += 1;
    }
    Ok(matrices)
}

/// Invert fixed encoding banks at compile time, rejecting singular constants.
pub(crate) const fn invert_fixed<const N: usize>(matrices: [[u8; 8]; N]) -> [[u8; 8]; N] {
    match invert_all(matrices) {
        Ok(inverses) => inverses,
        Err(_) => panic!("fixed byte encoding is invertible"),
    }
}

/// Apply each row's byte map to every column of the supplied blocks.
pub(crate) const fn map_blocks<const N: usize>(
    mut blocks: [[u8; 16]; N],
    rows: &[[u8; 8]; 4],
) -> [[u8; 16]; N] {
    let mut block = 0;
    while block < N {
        let mut byte = 0;
        while byte < 16 {
            blocks[block][byte] = linear(blocks[block][byte], &rows[byte % 4]);
            byte += 1;
        }
        block += 1;
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::XorShift;

    #[test]
    fn inverse_exists_exactly_for_byte_permutations() {
        const IDENTITY: [u8; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
        const BASIS: [u8; 8] = [0xcd, 0x76, 0xda, 0x09, 0x2f, 0x56, 0x4c, 0x4f];
        const INVERSE: [u8; 8] = invert(BASIS).expect("nonsingular test basis");
        const PRODUCT: [u8; 8] = compose(&BASIS, &INVERSE);
        assert_eq!(PRODUCT, IDENTITY);

        let mut random = XorShift(0x193e_f42d);
        for _ in 0..256 {
            let columns = random.bytes();
            let mut images = [false; 256];
            for value in 0..=u8::MAX {
                images[usize::from(linear(value, &columns))] = true;
            }
            let inverse = invert(columns);
            assert_eq!(inverse.is_some(), images.into_iter().all(|image| image));
            if let Some(inverse) = inverse {
                assert_eq!(compose(&columns, &inverse), IDENTITY);
                assert_eq!(compose(&inverse, &columns), IDENTITY);
                for value in 0..=u8::MAX {
                    assert_eq!(linear(linear(value, &columns), &inverse), value);
                }
            }
        }
    }
}
