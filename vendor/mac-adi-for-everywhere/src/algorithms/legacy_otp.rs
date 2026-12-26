//! Legacy OTP calculation from decoded record fields.

use crate::algorithms::expanded_cbc::{canonical_feedback, canonical_keys, cbc_mac};
use crate::algorithms::legacy_otp_parameters::{Error, Parameters};
use crate::{EncryptedOtpSeed, LegacyOtpPayload, OtpSeed, RawOtp};

impl RawOtp {
    /// Decode the encrypted seed before calculating a legacy OTP.
    pub fn new_from_legacy_record_fields(
        seed: &EncryptedOtpSeed,
        ciphertext: &[u8],
        counter: u32,
    ) -> Result<Self, Error> {
        Self::new_from_legacy_ciphertext(&OtpSeed::new_from_encrypted(seed), ciphertext, counter)
    }

    /// Calculate a legacy OTP from its decoded seed and encrypted payload.
    pub fn new_from_legacy(
        seed: &OtpSeed,
        payload: &LegacyOtpPayload,
        counter: u32,
    ) -> Result<Self, Error> {
        Self::new_from_legacy_ciphertext(seed, payload.as_slice(), counter)
    }

    /// Accept 272-byte payloads or extended 400-byte offline ciphertext fixtures.
    pub fn new_from_legacy_ciphertext(
        seed: &OtpSeed,
        ciphertext: &[u8],
        counter: u32,
    ) -> Result<Self, Error> {
        let parameters = Parameters::from_ciphertext(ciphertext)?;
        Ok(parameters.generate_from_states(&seed.derive_legacy_hash_states(counter)))
    }
}

/// Generate a raw legacy OTP from a clear seed and native-coordinate keys.
///
/// This assumes inverse forward/backward matrix pairs; use `RawOtp::new_from_legacy_ciphertext` otherwise.
pub fn generate(
    seed: &[u8; 32],
    counter: u32,
    initial: &[u8; 16],
    keys: &[[u8; 16]; 11],
) -> [u8; 16] {
    let hash_states = OtpSeed::new_from_bytes(*seed).derive_legacy_hash_states(counter);
    let initial = canonical_feedback(initial);
    let state = cbc_mac(initial, &hash_states, &canonical_keys(keys));
    std::array::from_fn(|i| state[i] ^ initial[i])
}
