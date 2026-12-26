//! Finalize a macOS Gen2FACode from the raw OTP value and machine identifier.

use crate::{MachineId, RawOtp};
use sha1::{Digest, Sha1};
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("Invalid account for the Gen2FACode request")]
pub struct InvalidAccount;

impl InvalidAccount {
    /// Status returned by the observed native Gen2FACode argument check.
    pub const STATUS: i32 = -45001;
}

/// Validate the account range of the observed macOS Gen2FACode request path.
pub fn validate_account_id(account_id: i64) -> Result<(), InvalidAccount> {
    // The clear XPC packet path checks this range; it is no storage lookup or UID authorization.
    match account_id {
        -16..=-1 => Ok(()),
        _ => Err(InvalidAccount),
    }
}

impl RawOtp {
    /// Return the six-digit code as a number; display it with zero padding.
    pub fn gen2fa(&self, mid: &MachineId) -> u32 {
        let digest = Sha1::new().chain_update(self).chain_update(mid).finalize();
        let prefix = u64::from_be_bytes(
            *digest
                .first_chunk()
                .expect("A SHA-1 digest is longer than eight bytes"),
        );
        (prefix % 1_000_000) as u32
    }
}
