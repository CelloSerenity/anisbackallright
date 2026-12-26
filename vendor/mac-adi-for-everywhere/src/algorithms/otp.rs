//! The modern raw OTP from a decoded seed, encrypted payload and time counter.

use crate::algorithms::otp_parameters::Parameters;
use crate::{EncryptedOtpSeed, ModernOtpPayload, OtpSeed, RawOtp};

impl RawOtp {
    /// Calculate a modern OTP from a decoded seed and encrypted account payload.
    pub fn new_from_modern(seed: &OtpSeed, payload: &ModernOtpPayload, counter: u32) -> Self {
        let hash_states = seed.derive_modern_hash_states(counter);
        Parameters::from_ciphertext(payload).generate_from_states(&hash_states)
    }

    /// Decode the account seed field before calculating a modern OTP.
    pub fn new_from_record_fields(
        seed: &EncryptedOtpSeed,
        payload: &ModernOtpPayload,
        counter: u32,
    ) -> Self {
        Self::new_from_modern(&OtpSeed::new_from_encrypted(seed), payload, counter)
    }
}
