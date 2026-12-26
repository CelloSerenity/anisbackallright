//! Fresh account response fields and their connection to OTP inputs.

use crate::algorithms::legacy_otp_parameters::{self, Parameters as LegacyOtpParameters};
use crate::algorithms::otp_parameters::Parameters as ModernOtpParameters;
use crate::algorithms::provisioning_setup;
use crate::{
    EncryptedOtpSeed, LegacyOtpPayload, MachineId, ModernOtpPayload, OtpSeed, ProvisioningSetup,
    RawOtp,
};
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("Unsupported provisioning setup")]
    UnsupportedSetup,
    #[error("Unsupported provisioning response length")]
    UnsupportedResponseLength,
    #[error("Unsupported OTP payload length in the provisioning response")]
    UnsupportedPayloadLength,
    #[error("Invalid challenge length in the provisioning response")]
    InvalidChallengeLength,
    #[error("Provisioning response challenge does not match the session")]
    ChallengeMismatch,
    #[error("Provisioning response timestamp is outside the accepted window")]
    TimestampOutsideWindow,
}

/// Calculation inputs, without a claim that the enclosing response is authentic.
pub struct FreshOtpInputs {
    pub seed: OtpSeed,
    pub payload: ModernOtpPayload,
    pub mid: MachineId,
}

impl FreshOtpInputs {
    pub fn raw_otp(&self, counter: u32) -> RawOtp {
        RawOtp::new_from_modern(&self.seed, &self.payload, counter)
    }

    pub fn gen2fa(&self, counter: u32) -> u32 {
        self.raw_otp(counter).gen2fa(&self.mid)
    }
}

/// The two recovered payload modes have different ciphers and parameter sets.
pub(crate) enum OtpPayload {
    Modern(ModernOtpPayload),
    Legacy(LegacyOtpPayload),
}

impl OtpPayload {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            OtpPayload::Modern(bytes) => bytes.as_slice(),
            OtpPayload::Legacy(bytes) => bytes.as_slice(),
        }
    }
}

impl TryFrom<&[u8]> for OtpPayload {
    type Error = std::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        ModernOtpPayload::try_from(bytes)
            .map(OtpPayload::Modern)
            .or_else(|_| LegacyOtpPayload::try_from(bytes).map(OtpPayload::Legacy))
    }
}

/// Explicit OTP inputs of either mode; the seed is already decoded.
pub(crate) struct OtpInputs {
    pub seed: OtpSeed,
    pub payload: OtpPayload,
    pub mid: MachineId,
}

impl OtpInputs {
    pub fn prepare(&self) -> Result<PreparedOtp, legacy_otp_parameters::Error> {
        match &self.payload {
            OtpPayload::Modern(bytes) => {
                let parameters = ModernOtpParameters::from_ciphertext(bytes);
                Ok(PreparedOtp::Modern {
                    cbc_prefix: parameters.prefix_state(&self.seed.derive_modern_seed_states()),
                    parameters,
                })
            }
            OtpPayload::Legacy(bytes) => {
                let parameters = LegacyOtpParameters::from_ciphertext(bytes.as_slice())?;
                Ok(PreparedOtp::Legacy {
                    cbc_prefix: parameters.prefix_state(&self.seed.derive_legacy_seed_states()),
                    parameters,
                })
            }
        }
    }
}

/// Checked payload parameters with their CBC prefix over the account's fixed seed-hash blocks.
pub(crate) enum PreparedOtp {
    Modern {
        cbc_prefix: [u8; 16],
        parameters: ModernOtpParameters,
    },
    Legacy {
        cbc_prefix: [u8; 16],
        parameters: LegacyOtpParameters,
    },
}

impl RawOtp {
    pub(crate) fn new_from_prepared(prepared: &PreparedOtp, seed: &OtpSeed, counter: u32) -> Self {
        match prepared {
            PreparedOtp::Modern {
                cbc_prefix,
                parameters,
            } => parameters
                .generate_after_prefix(cbc_prefix, &seed.derive_modern_counter_state(counter)),
            PreparedOtp::Legacy {
                cbc_prefix,
                parameters,
            } => parameters
                .generate_after_prefix(cbc_prefix, &seed.derive_legacy_counter_state(counter)),
        }
    }
}

/// Check the anonymous account's response fields and derive explicit OTP inputs.
///
/// `setup` is the original message and `plaintext` the complete 448-byte decrypted PTM payload.
pub fn fresh_otp_inputs(
    setup: &[u8; 160],
    plaintext: &[u8],
    now_seconds: u32,
) -> Result<FreshOtpInputs, Error> {
    if setup[132..140] != (-2i64).to_be_bytes() {
        return Err(Error::UnsupportedSetup);
    }
    match account_otp_inputs(
        &ProvisioningSetup::new_from_bytes(*setup),
        plaintext,
        now_seconds,
    )? {
        OtpInputs {
            seed,
            payload: OtpPayload::Modern(payload),
            mid,
        } => Ok(FreshOtpInputs { seed, payload, mid }),
        OtpInputs {
            payload: OtpPayload::Legacy(_),
            ..
        } => Err(Error::UnsupportedSetup),
    }
}

/// Validate the response mode selected by the original setup and keep only its OTP inputs.
pub(crate) fn account_otp_inputs(
    setup: &ProvisioningSetup,
    plaintext: &[u8],
    now_seconds: u32,
) -> Result<OtpInputs, Error> {
    let length = provisioning_setup::payload_length(setup.account_id());
    let setup = setup.as_bytes();
    if setup[..4] != 32u32.to_be_bytes() || setup[36..40] != 32u32.to_be_bytes() {
        return Err(Error::UnsupportedSetup);
    }
    // The plaintext holds the payload, the session challenge and a timestamp, each behind its
    // length. Its final four bytes are not consumed here.
    if plaintext.len() != length + 48 {
        return Err(Error::UnsupportedResponseLength);
    }
    if plaintext[..4] != (length as u32).to_be_bytes() {
        return Err(Error::UnsupportedPayloadLength);
    }
    if plaintext[length + 4..length + 8] != 32u32.to_be_bytes() {
        return Err(Error::InvalidChallengeLength);
    }
    let difference = plaintext[length + 8..length + 40]
        .iter()
        .zip(&setup[40..72])
        .fold(0, |difference, (actual, expected)| {
            difference | (actual ^ expected)
        });
    if difference != 0 {
        return Err(Error::ChallengeMismatch);
    }
    let timestamp = u32::from_be_bytes(
        plaintext[length + 40..length + 44]
            .try_into()
            .expect("The response length is checked above"),
    );
    // The native comparison accepts a signed wrapping clock difference of at most 90 seconds.
    if (timestamp.wrapping_sub(now_seconds) as i32).unsigned_abs() > 90 {
        return Err(Error::TimestampOutsideWindow);
    }
    let encrypted_seed =
        EncryptedOtpSeed::try_from(&setup[4..36]).expect("The setup message has a fixed layout");
    Ok(OtpInputs {
        seed: OtpSeed::new_from_encrypted(&encrypted_seed),
        payload: OtpPayload::try_from(&plaintext[4..4 + length])
            .expect("The payload length matches a mode"),
        mid: setup[72..132]
            .try_into()
            .expect("The setup message has a fixed layout"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientUuid;

    #[test]
    fn legacy_fields_enforce_matching_challenge_mode_and_wrapping_time() {
        let report: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/legacy-otp.json")).unwrap();
        let payload =
            hex::decode(report["vectors"][0]["payload_ciphertext"].as_str().unwrap()).unwrap();
        for account in [-17, -1, 0, 42] {
            let setup = ProvisioningSetup::new_from_account(
                account,
                &ClientUuid::new_from_bytes([1; 16]),
                u32::MAX,
                &[1; 116],
            )
            .unwrap();
            let mut plain = 272u32.to_be_bytes().to_vec();
            plain.extend_from_slice(&payload);
            plain.extend_from_slice(&32u32.to_be_bytes());
            plain.extend_from_slice(&setup.as_bytes()[40..72]);
            plain.extend_from_slice(&u32::MAX.to_be_bytes());
            plain.extend_from_slice(&[0; 4]);
            let parsed = account_otp_inputs(&setup, &plain, 0).unwrap();
            parsed.prepare().unwrap();
            assert_eq!(parsed.payload.as_bytes(), payload);
            assert!(account_otp_inputs(&setup, &plain, 89).is_ok());
            assert_eq!(
                account_otp_inputs(&setup, &plain, 90).err(),
                Some(Error::TimestampOutsideWindow)
            );
            plain[280] ^= 1;
            assert_eq!(
                account_otp_inputs(&setup, &plain, 0).err(),
                Some(Error::ChallengeMismatch)
            );
            plain[280] ^= 1;
            plain[..4].copy_from_slice(&400u32.to_be_bytes());
            assert_eq!(
                account_otp_inputs(&setup, &plain, 0).err(),
                Some(Error::UnsupportedPayloadLength)
            );
        }
    }
}
