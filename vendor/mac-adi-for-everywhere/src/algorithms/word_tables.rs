//! Encoded AES decryption T-tables (Td0..Td3 and the last round's Td4) behind the SPIM cipher.

use crate::algorithms::aes_core::{inverse_mix_column, inverse_substitute as inverse_sbox};
use crate::algorithms::byte_matrix::invert_fixed;
pub use crate::algorithms::{aes_core::inverse, byte_matrix::linear};

// Each table is a standard T-table wrapped in affine byte encodings, so I keep
// the encodings' small bases instead of the original 256-entry tables.

/// Td0..Td3 by native table: A is Td0, B Td3, C Td1 and D Td2.
#[derive(Debug, Clone, Copy)]
pub enum ProvisioningTable {
    /// Reference file offset 0x26e9a0.
    A,
    /// Reference file offset 0x2a5e40.
    B,
    /// Reference file offset 0x2ad360.
    C,
    /// Reference file offset 0x2ae230.
    D,
}

// Byte encodings recovered jointly from all four AES InvMixColumns tables.
// Rows of these arrays are physical little-endian byte positions in a word.
pub(crate) const ENCODE: [[u8; 8]; 4] = [
    [0x1d, 0x8e, 0x37, 0x21, 0x29, 0x33, 0xfe, 0x02],
    [0x6f, 0xaa, 0x63, 0xe7, 0x75, 0x24, 0x33, 0x54],
    [0xf5, 0xf6, 0x72, 0xb8, 0x94, 0x95, 0x26, 0x82],
    [0xed, 0x22, 0x01, 0x07, 0xbc, 0xc5, 0x8f, 0x37],
];
pub(crate) const DECODE: [[u8; 8]; 4] = invert_fixed(ENCODE);
const INPUT_POSITION: [usize; 4] = [3, 0, 2, 1];
const INPUT_XOR: [u8; 4] = [0x9b, 0x5f, 0xf5, 0xb5];
const OUTPUT_XOR: [u32; 4] = [0x0f0fb3c8, 0x829d5e6c, 0x8008646d, 0xe150567d];

pub(crate) fn encode_output_word(word: [u8; 4], bias: [u8; 4]) -> [u8; 4] {
    std::array::from_fn(|position| linear(word[3 - position], &ENCODE[position]) ^ bias[position])
}

fn inverse_substitute(index: u8, input_xor: u8, position: usize) -> u8 {
    let decoded = linear(index ^ input_xor, &DECODE[position]) ^ 0x63;
    inverse_sbox(decoded)
}

impl ProvisioningTable {
    pub const ALL: [ProvisioningTable; 4] = [
        ProvisioningTable::A,
        ProvisioningTable::B,
        ProvisioningTable::C,
        ProvisioningTable::D,
    ];

    /// Evaluate the table word after removing its arithmetic storage encoding.
    pub fn contribution(self, index: u8) -> u32 {
        let table = self as usize;
        let position = INPUT_POSITION[table];
        let substituted = inverse_substitute(index, INPUT_XOR[table], position);
        // AES rows are reversed relative to physical little-endian bytes.
        let mut column = [0; 4];
        column[3 - position] = substituted;
        let mixed = inverse_mix_column(column);
        let mut result = OUTPUT_XOR[table];
        for (row, encoding) in ENCODE.iter().enumerate() {
            let byte = linear(mixed[3 - row], encoding);
            result ^= u32::from(byte) << (row * 8);
        }
        result
    }

    /// Reconstruct a word in the original table's storage encoding, for emulator substitution.
    pub fn encoded_word(self, index: u8) -> u32 {
        let normalized = self.contribution(index);
        let index = u32::from(index);
        match self {
            ProvisioningTable::A => (normalized ^ index).wrapping_sub(index * index),
            ProvisioningTable::B => normalized.wrapping_add(index | 0xe9),
            ProvisioningTable::C => {
                // Invert I + T, T(x) = (x >> 1) XOR (x >> 5), using
                // (I + T)(I + T^2)(I + T^4)...; T^32 is zero.
                let mut value = normalized;
                value ^= (value >> 1) ^ (value >> 5);
                value ^= (value >> 2) ^ (value >> 10);
                value ^= (value >> 4) ^ (value >> 20);
                value ^= value >> 8;
                value ^= value >> 16;
                (value ^ 0xc32fe48c).wrapping_add(index | 8)
            }
            ProvisioningTable::D => {
                // The masked shift T has T^4 = 0, so (I + T)^-1 =
                // (I + T)(I + T^2).
                let mut value = normalized;
                value ^= (value << 1) & 0x5dadb5ba;
                value ^= (value << 2) & 0x19092130;
                (value ^ 0x58e3dd8e).wrapping_add(index | 0x36)
            }
        }
    }
}

/// Td4 (the last round's InvSubBytes) by native table and output row.
#[derive(Debug, Clone, Copy)]
pub enum FinalTable {
    /// Reference file offset 0x2ab7b0.
    A,
    /// Reference file offset 0x2ba980.
    B,
    /// Reference file offset 0x2a3450.
    C,
    /// Reference file offset 0x27dc20.
    D,
}

const FINAL_INPUT_XOR: [u8; 4] = [0x77, 0x47, 0x25, 0x4a];
const FINAL_OUTPUT_XOR: [u32; 4] = [0x361c44e5, 0xb3fb677b, 0x54093230, 0xd6f39bc7];

impl FinalTable {
    pub const ALL: [FinalTable; 4] = [FinalTable::A, FinalTable::B, FinalTable::C, FinalTable::D];

    pub fn contribution(self, index: u8) -> u32 {
        let table = self as usize;
        let position = INPUT_POSITION[table];
        let substituted = inverse_substitute(index, FINAL_INPUT_XOR[table], position);
        FINAL_OUTPUT_XOR[table]
            ^ (u32::from(linear(substituted, &ENCODE[position])) << (8 * position))
    }

    /// Reconstruct the original storage encoding for emulator substitution.
    pub fn encoded_word(self, index: u8) -> u32 {
        let normalized = self.contribution(index);
        let index = u32::from(index);
        match self {
            FinalTable::A => normalized.wrapping_add(index | 5),
            FinalTable::B => {
                // Invert y = x XOR (4*x*x), modulo 2^32. The initial value
                // agrees in two low bits; each iteration fixes three more.
                // For k >= 2, a == b mod 2^k implies
                // 4*a*a == 4*b*b mod 2^(k+3).
                let mut value = normalized;
                for _ in 0..10 {
                    value = normalized ^ value.wrapping_mul(value).wrapping_shl(2);
                }
                (value ^ 0x4c58911e).wrapping_sub(index * index)
            }
            FinalTable::C => {
                (normalized ^ (index ^ 0xd1).wrapping_add(0x8a08de37)).wrapping_add(index | 5)
            }
            FinalTable::D => {
                // The same inverse product terminates at T^8 = 0.
                let mut value = normalized;
                value ^= (value << 2) & 0xd4a8abe0;
                value ^= (value << 4) & 0x50a0ab80;
                value ^= (value << 8) & 0x0000a800;
                (value ^ 0x2eba46f9).wrapping_sub(index * index)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::XorShift;

    // Undo a table's input encoding for a clear state byte.
    fn table_index(input: u8, input_xor: u8, position: usize) -> u8 {
        linear(input ^ 0x63, &ENCODE[position]) ^ input_xor
    }

    // Undo a table's output encoding, returning AES rows in order.
    fn decode_column(word: u32) -> [u8; 4] {
        std::array::from_fn(|row| linear((word >> (8 * (3 - row))) as u8, &DECODE[3 - row]))
    }

    #[test]
    fn table_rows_compose_rustcrypto_decryption_rounds() {
        // This checks the T-table rows against whole RustCrypto rounds for every
        // index; the byte encodings themselves were matched to the native tables
        // in the research tree. InvShiftRows feeds output (row, column) from input
        // (row, column - row), and the four rows XOR into one output column.
        let mut random = XorShift(0x7d0_7ab1);
        for state in (0..4).flat_map(|_| {
            let offsets: [u8; 16] = random.bytes();
            (0..=u8::MAX).map(move |value| offsets.map(|offset| offset.wrapping_add(value)))
        }) {
            let mut round = state.into();
            aes::hazmat::equiv_inv_cipher_round(&mut round, &[0; 16].into());
            let mut last_round = round;
            aes::hazmat::mix_columns(&mut last_round);
            let (round, last_round): ([u8; 16], [u8; 16]) = (round.into(), last_round.into());
            for column in 0..4 {
                let mut mixed = [0; 4];
                let mut substituted = [0; 4];
                for (table, last) in ProvisioningTable::ALL.into_iter().zip(FinalTable::ALL) {
                    let position = INPUT_POSITION[table as usize];
                    let row = 3 - position;
                    let input = state[4 * ((column + 4 - row) % 4) + row];
                    let word =
                        table.contribution(table_index(input, INPUT_XOR[table as usize], position));
                    for (target, byte) in mixed
                        .iter_mut()
                        .zip(decode_column(word ^ OUTPUT_XOR[table as usize]))
                    {
                        *target ^= byte;
                    }
                    let word = last.contribution(table_index(
                        input,
                        FINAL_INPUT_XOR[last as usize],
                        position,
                    ));
                    for (target, byte) in substituted
                        .iter_mut()
                        .zip(decode_column(word ^ FINAL_OUTPUT_XOR[last as usize]))
                    {
                        *target ^= byte;
                    }
                }
                assert_eq!(mixed, round[4 * column..4 * column + 4]);
                assert_eq!(substituted, last_round[4 * column..4 * column + 4]);
            }
        }
    }
}
