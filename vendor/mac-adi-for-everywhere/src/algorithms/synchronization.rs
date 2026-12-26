//! Recovered modern and legacy SIM/SRM framing.

use crate::RawOtp;
use crate::algorithms::provisioning_integrity;
use thiserror::Error;

pub const SIM_BYTES: usize = 32;
pub const PADDING_BYTES: usize = 13;
pub const SRM_BYTES: usize = 121;
pub const LEGACY_SRM_BYTES: usize = 117;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("Synchronization request is too short")]
    TooShort,
    #[error("Unsupported synchronization request version")]
    UnsupportedVersion,
    #[error("Invalid synchronization request length")]
    InvalidLength,
    #[error("Synchronization response padding contains a zero byte")]
    ZeroPaddingByte,
}

/// A checked borrowed SIM, passed from input validation through OTP and framing.
#[derive(Clone, Copy)]
pub struct SynchronizationRequest<'lt> {
    bytes: &'lt [u8; SIM_BYTES],
    counter: u32,
}

impl<'lt> SynchronizationRequest<'lt> {
    pub fn new_from_bytes(sim: &'lt [u8]) -> Result<Self, Error> {
        // A SIM is version 4, an eight-byte server counter, then 16 and four opaque bytes. I
        // don't infer their server semantics; SRM echoes and integrity-protects the whole SIM.
        match (sim.first_chunk(), sim.as_array()) {
            (Some(&version), _) if u32::from_be_bytes(version) != 4 => {
                Err(Error::UnsupportedVersion)
            }
            (_, Some(bytes)) => Ok(SynchronizationRequest {
                bytes,
                // Only the low 32 counter bits enter the second OTP calculation.
                counter: u64::from_be_bytes(
                    bytes[4..12].try_into().expect("The SIM has a fixed layout"),
                ) as u32,
            }),
            (Some(_), None) if sim.len() > SIM_BYTES => Err(Error::InvalidLength),
            _ => Err(Error::TooShort),
        }
    }

    pub fn counter(self) -> u32 {
        self.counter
    }

    pub fn build_modern_response(
        self,
        current_otp: &RawOtp,
        server_otp: &RawOtp,
        now_seconds: u32,
        flags: u32,
        response_padding: &[u8; PADDING_BYTES],
    ) -> Result<[u8; SRM_BYTES], Error> {
        self.frame(
            current_otp,
            server_otp,
            now_seconds,
            Some(flags),
            response_padding,
        )
    }

    pub fn build_legacy_response(
        self,
        current_otp: &RawOtp,
        server_otp: &RawOtp,
        now_seconds: u32,
        response_padding: &[u8; PADDING_BYTES],
    ) -> Result<[u8; LEGACY_SRM_BYTES], Error> {
        self.frame(current_otp, server_otp, now_seconds, None, response_padding)
    }

    fn frame<const N: usize>(
        self,
        current_otp: &RawOtp,
        server_otp: &RawOtp,
        now_seconds: u32,
        flags: Option<u32>,
        response_padding: &[u8; PADDING_BYTES],
    ) -> Result<[u8; N], Error> {
        if response_padding.contains(&0) {
            return Err(Error::ZeroPaddingByte);
        }
        // Both modes share the body, integrity tag and padding trailer; modern frames insert
        // their flags before the tag.
        let version = if flags.is_some() { 5u32 } else { 4u32 };
        let mut output = [0; N];
        output[..4].copy_from_slice(&version.to_be_bytes());
        output[4..8].copy_from_slice(&16u32.to_be_bytes());
        output[8..24].copy_from_slice(current_otp.as_bytes());
        output[24..28].copy_from_slice(&16u32.to_be_bytes());
        output[28..44].copy_from_slice(server_otp.as_bytes());
        output[44..48].copy_from_slice(&(SIM_BYTES as u32).to_be_bytes());
        output[48..80].copy_from_slice(self.bytes);
        output[80..84].copy_from_slice(&now_seconds.to_be_bytes());
        if let Some(flags) = flags {
            output[84..88].copy_from_slice(&flags.to_be_bytes());
        }
        let tag_start = N - PADDING_BYTES - 20;
        let tag = provisioning_integrity::tag(&output[4..tag_start]);
        output[tag_start..tag_start + 20].copy_from_slice(&tag);
        output[tag_start + 20..].copy_from_slice(response_padding);
        Ok(output)
    }
}
