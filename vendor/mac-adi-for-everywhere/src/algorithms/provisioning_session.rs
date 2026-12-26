//! Checked fresh macOS account provisioning without a native daemon or library.

use crate::algorithms::provisioning_response::{self, OtpInputs, OtpPayload, PreparedOtp};
use crate::algorithms::synchronization::{self, PADDING_BYTES, SynchronizationRequest};
use crate::algorithms::{
    legacy_otp_parameters, provisioning_integrity, provisioning_parameters, provisioning_setup,
};
use crate::{
    ClientUuid, Cpim, MachineId, ProvisioningBinding, ProvisioningMessage, ProvisioningNonce,
    ProvisioningPayload, ProvisioningSetup, ProvisioningToken, RawOtp, ServerEnvelope,
    TransformedToken,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const ACCOUNT_ID: i64 = -2;
pub const FRESH_FLAGS: u32 = 0x8000_0001;
pub const STATE_BYTES: usize = 544;
pub const ACCOUNT_STATE_BYTES: usize = 560;
pub const LEGACY_STATE_BYTES: usize = 432;

/// Compatibility name for the original anonymous-only session API.
pub type AnonymousSession = ProvisioningSession;
/// Compatibility name for the original anonymous-only state API.
pub type AnonymousState = ProvisionedState;

const STATE_MAGIC: &[u8; 8] = b"ADIRUST\0";

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("Failed to verify the SPIM: {0}")]
    SpimIntegrity(#[source] provisioning_integrity::Error),
    #[error("Unsupported SPIM layout")]
    UnsupportedSpimLayout,
    #[error("Provisioning randomness contains a zero byte")]
    ZeroRandomByte,
    #[error("Failed to derive the SPIM parameters: {0}")]
    StartParameters(#[from] provisioning_parameters::Error),
    #[error("Failed to verify the PTM: {0}")]
    PtmIntegrity(#[source] provisioning_integrity::Error),
    #[error("Unsupported PTM layout")]
    UnsupportedPtmLayout,
    #[error("Invalid TK length")]
    InvalidTokenLength,
    #[error("Failed to check the provisioning response: {0}")]
    Response(#[from] provisioning_response::Error),
    #[error("Failed to prepare the legacy OTP parameters: {0}")]
    LegacyParameters(#[from] legacy_otp_parameters::Error),
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    #[error("Invalid portable account state length")]
    InvalidLength,
    #[error("Invalid portable account state magic")]
    InvalidMagic,
    #[error("Unsupported portable account state version")]
    UnsupportedVersion,
    #[error("Portable account state checksum mismatch")]
    ChecksumMismatch,
    #[error("Portable account state does not match its account mode")]
    InvalidMode,
    #[error("Duplicate account in portable state")]
    DuplicateAccount,
}

/// Pending session material. It deliberately has no `Debug` or `Clone` impl.
#[must_use = "Retain the session until its matching PTM and TK arrive."]
pub struct ProvisioningSession {
    setup: ProvisioningSetup,
    payload: ProvisioningPayload,
}

impl ProvisioningSession {
    /// Start a session using distinct client-identity and nonce values.
    pub fn new_from_spim(
        account_id: i64,
        spim: &[u8],
        uuid: &ClientUuid,
        unix_seconds: u32,
        random: &[u8; provisioning_setup::RANDOM_BYTES],
        prefix_nonce: &ProvisioningNonce,
    ) -> Result<(Self, Cpim), Error> {
        let body = provisioning_integrity::verify_spim(spim).map_err(Error::SpimIntegrity)?;
        // The body is the 240-byte payload, a server block and the 60-byte envelope that CPIM
        // repeats verbatim.
        if body.len() != 320
            || body[..4] != 240u32.to_be_bytes()
            || body[260..264] != 52u32.to_be_bytes()
            || body[264..268] != 4u32.to_be_bytes()
        {
            return Err(Error::UnsupportedSpimLayout);
        }
        if prefix_nonce.as_bytes().contains(&0) || random.contains(&0) {
            return Err(Error::ZeroRandomByte);
        }
        let payload = ProvisioningPayload::new_from_ciphertext(
            body[4..244]
                .try_into()
                .expect("The SPIM layout is checked above"),
        );
        let parameters = provisioning_parameters::Parameters::from_payload(
            payload.as_bytes(),
            prefix_nonce.as_bytes(),
        )?;
        let setup = ProvisioningSetup::new_from_account(account_id, uuid, unix_seconds, random)
            .map_err(|_| Error::ZeroRandomByte)?;
        let cpim = Cpim::new_from_message(
            &ProvisioningMessage::new_from_setup(&setup, &parameters),
            &ProvisioningBinding::new_from_server_block(
                body[244..260]
                    .try_into()
                    .expect("The SPIM layout is checked above"),
            ),
            &ServerEnvelope::try_from(&body[260..]).expect("The SPIM layout is checked above"),
            prefix_nonce,
        );
        Ok((ProvisioningSession { setup, payload }, cpim))
    }

    /// Finish exactly this session using its matching server response, discarding it on failure.
    pub fn finish(
        self,
        ptm: &[u8],
        token: &[u8],
        now_seconds: u32,
    ) -> Result<ProvisionedState, Error> {
        self.check_finish(ptm, token, now_seconds)
    }

    /// Check a finish response while retaining the pending session for a native-like retry.
    ///
    /// No OTP state is exposed before the integrity, challenge and 90-second timestamp checks
    /// pass. The adapter must mark the session completed when it commits the returned state.
    pub fn check_finish(
        &self,
        ptm: &[u8],
        token: &[u8],
        now_seconds: u32,
    ) -> Result<ProvisionedState, Error> {
        let body = provisioning_integrity::verify_ptm(ptm).map_err(Error::PtmIntegrity)?;
        // The body is a CBC nonce, then the ciphertext and four more bytes behind its length.
        let (nonce, body) = body
            .split_first_chunk()
            .ok_or(Error::UnsupportedPtmLayout)?;
        let (length, body) = body
            .split_first_chunk()
            .ok_or(Error::UnsupportedPtmLayout)?;
        let length = u32::from_be_bytes(*length) as usize;
        if !matches!(length, 320 | 448) || body.len() != length + 4 {
            return Err(Error::UnsupportedPtmLayout);
        }
        let token = ProvisioningToken::try_from(token).map_err(|_| Error::InvalidTokenLength)?;
        let transformed = TransformedToken::new_from_token(&self.payload, &token)?;
        let mut plaintext = [0; 448];
        let plaintext = &mut plaintext[..length];
        plaintext.copy_from_slice(&body[..length]);
        transformed
            .decrypt_ptm_blocks(&ProvisioningNonce::new_from_bytes(*nonce), plaintext)
            .expect("Both PTM ciphertext lengths are whole AES blocks");
        let inputs =
            provisioning_response::account_otp_inputs(&self.setup, plaintext, now_seconds)?;
        Ok(ProvisionedState::from_inputs(
            self.setup.account_id(),
            inputs,
            0,
        )?)
    }
}

/// One account obtained from a checked fresh response; credentials never reach `Debug`.
pub struct ProvisionedState {
    account_id: i64,
    inputs: OtpInputs,
    otp: PreparedOtp,
    routing: u64,
}

impl ProvisionedState {
    fn from_inputs(
        account_id: i64,
        inputs: OtpInputs,
        routing: u64,
    ) -> Result<Self, legacy_otp_parameters::Error> {
        Ok(ProvisionedState {
            account_id,
            otp: inputs.prepare()?,
            inputs,
            routing,
        })
    }

    pub fn account_id(&self) -> i64 {
        self.account_id
    }

    pub fn is_modern(&self) -> bool {
        provisioning_setup::flags(self.account_id) & 0x8000_0000 != 0
    }

    fn raw_otp(&self, counter: u32) -> RawOtp {
        RawOtp::new_from_prepared(&self.otp, &self.inputs.seed, counter)
    }

    /// Answer a version-4 SIM with this account's SRM, sent along with [`Self::mid`].
    ///
    /// The caller supplies independent nonzero CSPRNG bytes for the response padding.
    pub fn synchronize_at(
        &self,
        sim: &[u8],
        unix_seconds: u64,
        response_padding: &[u8; PADDING_BYTES],
    ) -> Result<Vec<u8>, synchronization::Error> {
        self.synchronize_with_sim(
            SynchronizationRequest::new_from_bytes(sim)?,
            unix_seconds,
            response_padding,
        )
    }

    pub(crate) fn synchronize_with_sim(
        &self,
        sim: SynchronizationRequest<'_>,
        unix_seconds: u64,
        response_padding: &[u8; PADDING_BYTES],
    ) -> Result<Vec<u8>, synchronization::Error> {
        let server_counter = sim.counter();
        let counter = (unix_seconds / 30) as u32;
        let current = self.raw_otp(counter);
        let challenge = if server_counter == counter {
            current
        } else {
            self.raw_otp(server_counter)
        };
        if self.is_modern() {
            sim.build_modern_response(
                &current,
                &challenge,
                unix_seconds as u32,
                provisioning_setup::flags(self.account_id),
                response_padding,
            )
            .map(Vec::from)
        } else {
            sim.build_legacy_response(&current, &challenge, unix_seconds as u32, response_padding)
                .map(Vec::from)
        }
    }

    pub fn mid(&self) -> &MachineId {
        &self.inputs.mid
    }

    pub fn routing(&self) -> u64 {
        self.routing
    }

    /// Set the routing value returned alongside the fresh server response.
    pub fn set_routing(&mut self, routing: u64) {
        self.routing = routing;
    }

    pub fn raw_otp_at(&self, unix_seconds: u64) -> RawOtp {
        self.raw_otp((unix_seconds / 30) as u32)
    }

    /// Return the complete OTP frame in this account's protocol mode.
    pub fn request_otp_at(&self, unix_seconds: u64) -> Vec<u8> {
        // Fresh modern accounts use their setup flags; I leave synchronization-induced flag
        // changes out of this API.
        let raw = self.raw_otp_at(unix_seconds);
        if self.is_modern() {
            raw.modern_frame(provisioning_setup::flags(self.account_id))
                .to_vec()
        } else {
            raw.legacy_frame().to_vec()
        }
    }

    /// Return a six-digit code as a number; display it with leading zeroes.
    pub fn generate_2fa_code_at(&self, unix_seconds: u64) -> u32 {
        self.raw_otp_at(unix_seconds).gen2fa(self.mid())
    }

    /// Export this client's own credentials, which require private storage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.encoded_len());
        self.append_to(&mut output);
        output
    }

    pub(crate) fn encoded_len(&self) -> usize {
        if self.account_id == ACCOUNT_ID {
            STATE_BYTES
        } else {
            160 + self.inputs.payload.as_bytes().len()
        }
    }

    /// Append one independently checksummed record to a collection buffer.
    pub(crate) fn append_to(&self, output: &mut Vec<u8>) {
        // The unkeyed checksum detects corruption; it does not authenticate a writer. Neither
        // version imports Apple provisioning files.
        let start = output.len();
        output.reserve(self.encoded_len());
        output.extend_from_slice(STATE_MAGIC);
        match self.account_id {
            // Version 1 keeps the original 544-byte -2 encoding readable by existing clients.
            ACCOUNT_ID => output.extend_from_slice(&1u32.to_be_bytes()),
            account_id => {
                let length = provisioning_setup::payload_length(account_id) as u32;
                output.extend_from_slice(&2u32.to_be_bytes());
                output.extend_from_slice(&account_id.to_be_bytes());
                output.extend_from_slice(&provisioning_setup::flags(account_id).to_be_bytes());
                output.extend_from_slice(&length.to_be_bytes());
            }
        }
        output.extend_from_slice(self.inputs.seed.as_bytes());
        output.extend_from_slice(self.inputs.payload.as_bytes());
        output.extend_from_slice(self.inputs.mid.as_bytes());
        output.extend_from_slice(&self.routing.to_be_bytes());
        output.extend_from_slice(&Sha256::digest(&output[start..]));
    }

    /// Restore this implementation's own version-1 or version-2 account state.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        if !matches!(
            bytes.len(),
            STATE_BYTES | ACCOUNT_STATE_BYTES | LEGACY_STATE_BYTES
        ) {
            return Err(StateError::InvalidLength);
        }
        if bytes[..8] != *STATE_MAGIC {
            return Err(StateError::InvalidMagic);
        }
        let version = u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .expect("The state length is checked above"),
        );
        let (account_id, header_length) = match version {
            1 if bytes.len() == STATE_BYTES => (ACCOUNT_ID, 12),
            2 => {
                let account_id = i64::from_be_bytes(
                    bytes[12..20]
                        .try_into()
                        .expect("The state length is checked above"),
                );
                let length = provisioning_setup::payload_length(account_id);
                if bytes.len() != 160 + length {
                    return Err(StateError::InvalidLength);
                }
                if bytes[20..24] != provisioning_setup::flags(account_id).to_be_bytes()
                    || bytes[24..28] != (length as u32).to_be_bytes()
                {
                    return Err(StateError::InvalidMode);
                }
                (account_id, 28)
            }
            1 => return Err(StateError::InvalidLength),
            _ => return Err(StateError::UnsupportedVersion),
        };
        let (body, checksum) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(body).as_slice() != checksum {
            return Err(StateError::ChecksumMismatch);
        }
        let (seed, fields) = body[header_length..].split_at(32);
        let (payload, fields) = fields.split_at(provisioning_setup::payload_length(account_id));
        let (mid, routing) = fields.split_at(60);
        ProvisionedState::from_inputs(
            account_id,
            OtpInputs {
                seed: seed.try_into().expect("The state length is checked above"),
                payload: OtpPayload::try_from(payload).expect("The payload length matches a mode"),
                mid: mid.try_into().expect("The state length is checked above"),
            },
            u64::from_be_bytes(
                routing
                    .try_into()
                    .expect("The state length is checked above"),
            ),
        )
        .map_err(|_| StateError::InvalidMode)
    }
}

#[cfg(test)]
mod tests;
