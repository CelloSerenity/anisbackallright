//! Account validation of the observed macOS GetIDMSRouting request.

use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("Invalid account for the IDMS routing request")]
pub struct InvalidAccount;

impl InvalidAccount {
    /// Status returned by the observed native routing argument check.
    pub const STATUS: i32 = -45001;
}

/// Validate the account ID of the observed GetIDMSRouting request path.
pub fn validate_account_id(account_id: i64) -> Result<(), InvalidAccount> {
    // This is the clear XPC packet's argument branch, so it differs from Gen2FACode's range and
    // is neither a record lookup nor a UID authorization check.
    match account_id {
        -8 | -6 | -5 | -4 | -3 | -2 => Ok(()),
        _ => Err(InvalidAccount),
    }
}
