//! Complete version-4 setup message, with DSID-selected OTP mode.

use crate::{
    ClientUuid, EncryptedOtpSeed, IdentityField, ProvisioningSeedInput, ProvisioningSetup,
};
use thiserror::Error;

pub const RANDOM_BYTES: usize = 116;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("Setup randomness contains a zero byte")]
pub struct ZeroRandomByte;

/// Flags selected by the fresh setup generator.
pub fn flags(account_id: i64) -> u32 {
    // The modern account range is distinct from the routing and Gen2FACode gates.
    if (-16..=-2).contains(&account_id) {
        0x8000_0001
    } else {
        1
    }
}

/// Encrypted OTP payload length of the account's mode.
pub(crate) fn payload_length(account_id: i64) -> usize {
    if flags(account_id) & 0x8000_0000 != 0 {
        400
    } else {
        272
    }
}

impl ProvisioningSetup {
    pub fn new_from_account(
        account_id: i64,
        uuid: &ClientUuid,
        unix_seconds: u32,
        random: &[u8; RANDOM_BYTES],
    ) -> Result<Self, ZeroRandomByte> {
        // Native generation rejects zero bytes, so I expect the caller to draw nonzero bytes
        // from a CSPRNG; no native PRNG state is needed.
        if random.contains(&0) {
            return Err(ZeroRandomByte);
        }
        let seed_input = ProvisioningSeedInput::try_from(&random[..32])
            .expect("The seed input is a fixed prefix of the random bytes");
        let mut setup = [0; 160];
        setup[..4].copy_from_slice(&32u32.to_be_bytes());
        setup[4..36]
            .copy_from_slice(EncryptedOtpSeed::new_from_provisioning_input(&seed_input).as_bytes());
        setup[36..40].copy_from_slice(&32u32.to_be_bytes());
        setup[40..72].copy_from_slice(&random[32..64]);
        setup[72..92].copy_from_slice(IdentityField::new_from_uuid(uuid).as_bytes());
        setup[92..132].copy_from_slice(&random[64..104]);
        setup[132..140].copy_from_slice(&account_id.to_be_bytes());
        setup[140..144].copy_from_slice(&unix_seconds.to_be_bytes());
        setup[144..148].copy_from_slice(&flags(account_id).to_be_bytes());
        setup[148..].copy_from_slice(&random[104..]);
        Ok(ProvisioningSetup::new_from_bytes(setup))
    }

    pub fn account_id(&self) -> i64 {
        i64::from_be_bytes(
            self.as_bytes()[132..140]
                .try_into()
                .expect("The setup message has a fixed layout"),
        )
    }
}
