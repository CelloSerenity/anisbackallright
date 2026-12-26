//! AES-128-CBC between fresh provisioning entropy and the OTP seed.

use crate::algorithms::block_cipher;
use crate::{EncryptedOtpSeed, OtpSeed, ProvisioningSeedInput};

// The native address-dependent memory protection between the two layers cancels.

const INNER_KEY: [u8; 16] = [
    0x44, 0x30, 0x93, 0x8f, 0x67, 0xd8, 0x44, 0x4c, 0xb5, 0x2c, 0xe2, 0x0a, 0x2b, 0xdd, 0xf2, 0x7e,
];
const INNER_IV: [u8; 16] = [
    0x5e, 0x5b, 0x8b, 0xe3, 0xa3, 0xa0, 0x0a, 0x91, 0x56, 0x32, 0xd1, 0xf3, 0xbf, 0xd3, 0x0f, 0xa5,
];

impl OtpSeed {
    pub fn new_from_provisioning_input(input: &ProvisioningSeedInput) -> Self {
        let mut output = *input.as_bytes();
        block_cipher::encrypt_cbc(&INNER_KEY, &INNER_IV, &mut output);
        Self::new_from_bytes(output)
    }
}

impl EncryptedOtpSeed {
    pub fn new_from_provisioning_input(input: &ProvisioningSeedInput) -> Self {
        Self::new_from_seed(&OtpSeed::new_from_provisioning_input(input))
    }
}
