//! Eight payload-selected byte matrices of the provisioning-start cipher.

use crate::algorithms::byte_matrix::linear;
use crate::algorithms::payload_encoding;
use crate::algorithms::word_tables::{DECODE, ENCODE};

// The last 64 payload bytes hold them. Each one is composed with a cipher byte
// encoding and a fixed bias, and two native banks add arithmetic storage
// permutations on top.

/// Native write order, with row numbers denoting physical bytes in a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bank {
    Forward0,
    Backward0,
    Forward1,
    Backward1,
    Forward2,
    Backward2,
    Forward3,
    Backward3,
}

impl Bank {
    pub const ALL: [Bank; 8] = [
        Bank::Forward0,
        Bank::Backward0,
        Bank::Forward1,
        Bank::Backward1,
        Bank::Forward2,
        Bank::Backward2,
        Bank::Forward3,
        Bank::Backward3,
    ];
}

const ROWS: [[usize; 8]; 8] = [
    [181, 197, 237, 190, 232, 227, 202, 187],
    [218, 223, 177, 186, 185, 189, 231, 238],
    [206, 196, 183, 191, 180, 220, 214, 213],
    [215, 239, 198, 184, 225, 219, 222, 199],
    [236, 226, 200, 193, 209, 204, 211, 217],
    [182, 207, 234, 203, 194, 229, 230, 216],
    [212, 195, 221, 178, 228, 205, 210, 201],
    [208, 235, 233, 188, 176, 224, 179, 192],
];
const COEFFICIENT_XOR: [u8; 64] = [
    252, 199, 215, 218, 123, 89, 161, 123, 77, 26, 122, 141, 63, 157, 243, 53, 84, 105, 13, 132, 3,
    25, 5, 229, 77, 55, 131, 108, 235, 167, 88, 23, 117, 82, 41, 93, 29, 53, 193, 198, 163, 107,
    205, 34, 173, 194, 126, 250, 117, 27, 7, 136, 209, 184, 51, 100, 60, 133, 162, 244, 147, 239,
    197, 50,
];
const BIAS: [u8; 8] = [184, 232, 232, 184, 222, 36, 160, 101];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Matrices {
    columns: [[u8; 8]; 8],
}

impl Matrices {
    /// Decode the matrix coefficients from an already decrypted payload.
    ///
    /// Singular matrices are represented faithfully. Their suitability for
    /// subsequent provisioning operations requires separate validation.
    pub fn from_payload(payload: &[u8; 240]) -> Self {
        Matrices {
            columns: payload_encoding::matrices(
                |source| payload[source] ^ COEFFICIENT_XOR[source - 176],
                &ROWS,
            ),
        }
    }

    /// Columns of the binary matrix before cipher encoding and byte bias.
    pub fn columns(&self, bank: Bank) -> &[u8; 8] {
        &self.columns[bank as usize]
    }

    /// Byte map with the two arithmetic storage permutations removed.
    pub fn normalized_value(&self, bank: Bank, index: u8) -> u8 {
        let position = bank as usize;
        let row = position / 2;
        let value = if position.is_multiple_of(2) {
            linear(linear(index, &self.columns[position]), &ENCODE[row])
        } else {
            linear(linear(index, &DECODE[row]), &self.columns[position])
        };
        value ^ BIAS[position]
    }

    /// Exact byte stored by the native builder, evaluated without lookup tables.
    pub fn encoded_value(&self, bank: Bank, index: u8) -> u8 {
        store(bank, self.normalized_value(bank, index))
    }
}

// The native builder spells these as mixed boolean-arithmetic expressions; with
// x ^ y = x + y - 2(x & y) they collapse to one XOR and one addition.
fn store(bank: Bank, value: u8) -> u8 {
    match bank {
        Bank::Forward2 => (value ^ 0x5e).wrapping_add(0xd3),
        Bank::Forward3 => (value ^ 0x20).wrapping_add(0x93),
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_permutations_match_the_native_expressions() {
        for value in 0..=u8::MAX {
            let forward2 = (value ^ 0xa1)
                .wrapping_add(value.wrapping_mul(2) ^ 0xbc)
                .wrapping_sub(0x2c);
            let forward3 = (value ^ 0xd3)
                .wrapping_add((value.wrapping_mul(2) & 0xe7) ^ 0x40)
                .wrapping_sub(0x60);
            assert_eq!(store(Bank::Forward2, value), forward2);
            assert_eq!(store(Bank::Forward3, value), forward3);
        }
    }
}
