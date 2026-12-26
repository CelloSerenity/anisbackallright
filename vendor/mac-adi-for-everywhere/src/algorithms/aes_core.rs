//! AES (FIPS 197) rounds over independently supplied round keys, in column-major state order.

/// Invert in AES's GF(2^8); zero maps to zero.
pub fn inverse(value: u8) -> u8 {
    // InvSubBytes undoes the S-box's affine map before taking the field inverse.
    inverse_substitute(
        value
            ^ value.rotate_left(1)
            ^ value.rotate_left(2)
            ^ value.rotate_left(3)
            ^ value.rotate_left(4)
            ^ 0x63,
    )
}

/// AES InvSubBytes of one byte.
pub(crate) fn inverse_substitute(value: u8) -> u8 {
    // ShiftRows keeps a uniform state uniform, and InvMixColumns keeps each
    // uniform column because its four coefficients XOR to one.
    let mut block = [value; 16].into();
    aes::hazmat::equiv_inv_cipher_round(&mut block, &[0; 16].into());
    block[0]
}

pub(crate) fn inverse_mix_column(column: [u8; 4]) -> [u8; 4] {
    let mut block = aes::Block::default();
    block[..4].copy_from_slice(&column);
    aes::hazmat::inv_mix_columns(&mut block);
    [block[0], block[1], block[2], block[3]]
}

pub(crate) fn xor_blocks(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Apply full keyed rounds, then the last round's SubBytes/ShiftRows without its key.
pub(crate) fn encrypt_round_core(state: [u8; 16], keys: &[[u8; 16]]) -> [u8; 16] {
    let mut block = state.into();
    for key in keys {
        aes::hazmat::cipher_round(&mut block, &(*key).into());
    }
    // RustCrypto has no final-round primitive, so I cancel the MixColumns of a
    // full unkeyed round instead.
    aes::hazmat::cipher_round(&mut block, &[0; 16].into());
    aes::hazmat::inv_mix_columns(&mut block);
    block.into()
}

/// AES-128 encryption whose eleven round keys need not follow the key schedule.
pub(crate) fn encrypt_with_round_keys(state: [u8; 16], keys: &[[u8; 16]; 11]) -> [u8; 16] {
    let state = encrypt_round_core(xor_blocks(&state, &keys[0]), &keys[1..10]);
    xor_blocks(&state, &keys[10])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{XorShift, expand_aes128_key, gf_multiply};
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    #[test]
    fn fips_197_field_substitution_and_columns() {
        assert_eq!(gf_multiply(0x57, 0x13), 0xfe);
        assert_eq!(encrypt_round_core([0x53; 16], &[]), [0xed; 16]);
        assert_eq!(
            inverse_mix_column([0x8e, 0x4d, 0xa1, 0xbc]),
            [0xdb, 0x13, 0x53, 0x45]
        );
        for value in 0..=255 {
            assert_eq!(gf_multiply(value, inverse(value)), u8::from(value != 0));
            assert_eq!(
                inverse_substitute(encrypt_round_core([value; 16], &[])[0]),
                value
            );
        }
        assert_eq!(inverse(0), 0);
    }

    #[test]
    fn fips_197_aes128_expanded_keys() {
        // Appendix A.1's key expansion and Appendix B's complete cipher example.
        let keys = expand_aes128_key(
            hex::decode("2b7e151628aed2a6abf7158809cf4f3c")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            keys.map(hex::encode),
            [
                "2b7e151628aed2a6abf7158809cf4f3c",
                "a0fafe1788542cb123a339392a6c7605",
                "f2c295f27a96b9435935807a7359f67f",
                "3d80477d4716fe3e1e237e446d7a883b",
                "ef44a541a8525b7fb671253bdb0bad00",
                "d4d1c6f87c839d87caf2b8bc11f915bc",
                "6d88a37a110b3efddbf98641ca0093fd",
                "4e54f70e5f5fc9f384a64fb24ea6dc4f",
                "ead27321b58dbad2312bf5607f8d292f",
                "ac7766f319fadc2128d12941575c006e",
                "d014f9a8c9ee2589e13f0cc8b6630ca6",
            ]
        );
        let input = hex::decode("3243f6a8885a308d313198a2e0370734")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(encrypt_with_round_keys(input, &keys)),
            "3925841d02dc09fbdc118597196a0b32"
        );
    }

    #[test]
    fn standard_schedules_reproduce_rustcrypto_aes128() {
        let mut random = XorShift(0x0a35_c0de);
        for _ in 0..512 {
            let key = random.bytes();
            let block = random.bytes();
            let mut expected = block.into();
            aes::Aes128::new(&key.into()).encrypt_block(&mut expected);
            let expected: [u8; 16] = expected.into();
            assert_eq!(
                encrypt_with_round_keys(block, &expand_aes128_key(key)),
                expected
            );
        }
    }
}
