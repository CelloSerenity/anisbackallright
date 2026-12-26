//! Experimental in-memory backend for fresh macOS account provisioning.

use crate::algorithms::provisioning_integrity::Error as IntegrityError;
use crate::algorithms::provisioning_response::Error as ResponseError;
use crate::algorithms::provisioning_session::{
    Error as SessionError, ProvisionedState, ProvisioningSession, StateError,
};
use crate::algorithms::synchronization::{self, SynchronizationRequest};
use crate::algorithms::{gen2fa, routing};
use crate::{ClientUuid, ProvisioningNonce, state_collection};
use adi::{ADI2FA, ADIAccount, ADIError, ADIProvisioningSession, ADIProxy, ADIResult};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

/// Clock and entropy sources; production implementations must supply fresh CSPRNG bytes.
pub trait Runtime: Send + Sync {
    fn unix_seconds(&self) -> ADIResult<u64>;
    fn fill_random(&self, bytes: &mut [u8]) -> ADIResult<()>;
}

/// System Unix time and the operating system's cryptographic random source.
pub struct SystemRuntime;

impl Runtime for SystemRuntime {
    fn unix_seconds(&self) -> ADIResult<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| ADIError::InvalidTime)
    }

    fn fill_random(&self, bytes: &mut [u8]) -> ADIResult<()> {
        // ADI has no status for a local entropy failure. I don't invent a native status or fall
        // back to a weaker RNG.
        getrandom::fill(bytes).map_err(|_| ADIError::UnknownError(-1))
    }
}

struct Pending {
    handle: u32,
    account_id: i64,
    session: ProvisioningSession,
    routing: u64,
}

#[derive(Default)]
struct Inner {
    states: Vec<ProvisionedState>,
    pending: Vec<Pending>,
    finished: HashSet<u32>,
}

/// An opt-in `ADIProxy` implementation with ordered, independent accounts.
pub struct PortableADI<R = SystemRuntime> {
    // Calls are serialized within this instance, but nothing coordinates processes or writes
    // files here. The caller supplies a stable UUID, since no host identity is read, and stores
    // exported state privately after every mutation; pending sessions stay in this process.
    uuid: ClientUuid,
    runtime: R,
    inner: Mutex<Inner>,
}

impl PortableADI<SystemRuntime> {
    pub fn new(uuid: impl Into<ClientUuid>) -> Self {
        PortableADI::with_runtime(uuid, SystemRuntime)
    }

    pub fn from_state(uuid: impl Into<ClientUuid>, bytes: &[u8]) -> Result<Self, StateError> {
        PortableADI::from_state_with_runtime(uuid, bytes, SystemRuntime)
    }
}

impl<R: Runtime> PortableADI<R> {
    pub fn with_runtime(uuid: impl Into<ClientUuid>, runtime: R) -> Self {
        PortableADI {
            uuid: uuid.into(),
            runtime,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn from_state_with_runtime(
        uuid: impl Into<ClientUuid>,
        bytes: &[u8],
        runtime: R,
    ) -> Result<Self, StateError> {
        Ok(PortableADI {
            uuid: uuid.into(),
            runtime,
            inner: Mutex::new(Inner {
                states: state_collection::decode(bytes)?,
                ..Inner::default()
            }),
        })
    }

    /// Export credentials for private storage, or `None` when unprovisioned.
    pub fn export_state(&self) -> ADIResult<Option<Vec<u8>>> {
        // A pending new start has already removed the account's previous state.
        let inner = self.lock()?;
        if inner.states.is_empty() {
            Ok(None)
        } else {
            state_collection::encode(&inner.states)
                .map(Some)
                .map_err(|_| ADIError::UnknownError(-1))
        }
    }

    fn lock(&self) -> ADIResult<MutexGuard<'_, Inner>> {
        self.inner.lock().map_err(|_| ADIError::ThreadingError)
    }

    fn random_nonzero<const N: usize>(&self) -> ADIResult<[u8; N]> {
        let mut result = [0; N];
        self.runtime.fill_random(&mut result)?;
        for byte in &mut result {
            // Rejection sampling keeps the distribution uniform over 1..=255. I bound the retries
            // so that a broken injected source cannot hang the caller.
            for _ in 0..128 {
                if *byte != 0 {
                    break;
                }
                self.runtime.fill_random(std::slice::from_mut(byte))?;
            }
            if *byte == 0 {
                return Err(ADIError::UnknownError(-1));
            }
        }
        Ok(result)
    }
}

// Handles never repeat, even across instances, so a foreign instance's token cannot identify
// one of our pending sessions by accident.
static NEXT_SESSION: AtomicU32 = AtomicU32::new(1);

fn next_session() -> ADIResult<u32> {
    NEXT_SESSION
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| ADIError::UnknownError(-1))
}

fn validated_handle(session: ADIProvisioningSession<'_>) -> ADIResult<u32> {
    match session.into_id() {
        0 => Err(ADIError::EmptySession),
        handle => Ok(handle),
    }
}

fn state(inner: &Inner, ds_id: i64) -> ADIResult<&ProvisionedState> {
    match ds_id {
        // Native lookup treats DSID zero as an absent selector, even if a zero account is
        // enumerated.
        0 => Err(ADIError::NotProvisioned),
        _ => inner
            .states
            .iter()
            .find(|state| state.account_id() == ds_id)
            .ok_or(ADIError::NotProvisioned),
    }
}

fn session_error(error: SessionError) -> ADIError {
    match error {
        SessionError::SpimIntegrity(IntegrityError::TooShort) => {
            ADIError::InvalidEncryptedBlockLength
        }
        SessionError::PtmIntegrity(IntegrityError::TooShort) | SessionError::InvalidTokenLength => {
            ADIError::InvalidParameters
        }
        SessionError::SpimIntegrity(IntegrityError::UnsupportedVersion)
        | SessionError::PtmIntegrity(IntegrityError::UnsupportedVersion) => {
            ADIError::InvalidEncryptedBlockHeader
        }
        SessionError::SpimIntegrity(IntegrityError::TagMismatch)
        | SessionError::PtmIntegrity(IntegrityError::TagMismatch)
        | SessionError::UnsupportedSpimLayout
        | SessionError::UnsupportedPtmLayout => ADIError::InvalidEncryptedBlockContent,
        SessionError::Response(ResponseError::ChallengeMismatch) => ADIError::PTMTKPairMismatch,
        SessionError::Response(ResponseError::TimestampOutsideWindow) => ADIError::InvalidTime,
        SessionError::Response(ResponseError::InvalidChallengeLength) => ADIError::InvalidADICall,
        SessionError::Response(_)
        | SessionError::StartParameters(_)
        | SessionError::ZeroRandomByte
        | SessionError::LegacyParameters(_) => ADIError::InvalidParameters,
    }
}

fn synchronization_error(error: synchronization::Error) -> ADIError {
    match error {
        synchronization::Error::TooShort | synchronization::Error::ZeroPaddingByte => {
            ADIError::InvalidParameters
        }
        synchronization::Error::UnsupportedVersion => ADIError::InvalidEncryptedBlockHeader,
        synchronization::Error::InvalidLength => ADIError::InvalidADICall,
    }
}

impl<R: Runtime> ADIProxy for PortableADI<R> {
    fn is_machine_provisioned(&self, ds_id: i64) -> ADIResult<bool> {
        let inner = self.lock()?;
        Ok(state(&inner, ds_id).is_ok())
    }

    fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>> {
        let inner = self.lock()?;
        // I only read the clock when there is an OTP to compute.
        if inner.states.is_empty() {
            Ok(Vec::new())
        } else {
            let now = self.runtime.unix_seconds()?;
            Ok(inner
                .states
                .iter()
                .map(|state| ADIAccount {
                    ds_id: state.account_id(),
                    mid: state.mid().as_bytes().to_vec(),
                    otp: state.request_otp_at(now),
                })
                .collect())
        }
    }

    fn start_provisioning(
        &self,
        ds_id: i64,
        spim: &[u8],
    ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)> {
        // Version-4 SPIM selects modern or legacy OTP by DSID, with one pending session each.
        let mut inner = self.lock()?;
        if inner
            .pending
            .iter()
            .any(|pending| pending.account_id == ds_id)
        {
            return Err(ADIError::PendingSession);
        }
        let seconds = self.runtime.unix_seconds()? as u32;
        let random = self.random_nonzero()?;
        let nonce = self.random_nonzero()?;
        let (session, cpim) = ProvisioningSession::new_from_spim(
            ds_id,
            spim,
            &self.uuid,
            seconds,
            &random,
            &ProvisioningNonce::new_from_bytes(nonce),
        )
        .map_err(session_error)?;
        let handle = next_session()?;
        // A successful new start removes the DSID's state, like macOS reprovisioning does.
        inner.states.retain(|state| state.account_id() != ds_id);
        inner.pending.push(Pending {
            handle,
            account_id: ds_id,
            session,
            routing: 0,
        });
        Ok((
            cpim.as_bytes().to_vec(),
            ADIProvisioningSession::new(handle),
        ))
    }

    fn end_provisioning(
        &self,
        session: ADIProvisioningSession,
        ptm: &[u8],
        tk: &[u8],
    ) -> ADIResult<()> {
        let handle = validated_handle(session)?;
        let mut inner = self.lock()?;
        if inner.finished.contains(&handle) {
            return Err(ADIError::TerminatedSession);
        }
        let index = inner
            .pending
            .iter()
            .position(|pending| pending.handle == handle)
            .ok_or(ADIError::InvalidSession)?;
        // A failed check keeps the session pending, so the native retry behaviour holds.
        let pending = &inner.pending[index];
        let mut state = pending
            .session
            .check_finish(ptm, tk, self.runtime.unix_seconds()? as u32)
            .map_err(session_error)?;
        state.set_routing(pending.routing);
        inner.states.push(state);
        inner.pending.remove(index);
        inner.finished.insert(handle);
        Ok(())
    }

    fn destroy_provisioning_session(&self, session: ADIProvisioningSession) -> ADIResult<()> {
        let handle = validated_handle(session)?;
        let mut inner = self.lock()?;
        match inner
            .pending
            .iter()
            .position(|pending| pending.handle == handle)
        {
            Some(index) => {
                inner.pending.remove(index);
                Ok(())
            }
            None if inner.finished.remove(&handle) => Ok(()),
            None => Err(ADIError::InvalidSession),
        }
    }

    fn set_idms_routing(&self, ds_id: i64, routing_info: u64) -> ADIResult<()> {
        routing::validate_account_id(ds_id).map_err(|_| ADIError::InvalidParameters)?;
        let mut inner = self.lock()?;
        if let Some(state) = inner
            .states
            .iter_mut()
            .find(|state| state.account_id() == ds_id)
        {
            state.set_routing(routing_info);
            Ok(())
        } else if let Some(pending) = inner
            .pending
            .iter_mut()
            .find(|pending| pending.account_id == ds_id)
        {
            pending.routing = routing_info;
            Ok(())
        } else {
            Err(ADIError::InvalidSession)
        }
    }

    fn get_idms_routing(&self, ds_id: i64) -> ADIResult<u64> {
        routing::validate_account_id(ds_id).map_err(|_| ADIError::InvalidParameters)?;
        let inner = self.lock()?;
        Ok(state(&inner, ds_id)?.routing())
    }

    fn synchronize(&self, ds_id: i64, sim: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        let inner = self.lock()?;
        let state = state(&inner, ds_id)?;
        let sim = SynchronizationRequest::new_from_bytes(sim).map_err(synchronization_error)?;
        let now = self.runtime.unix_seconds()?;
        let padding = self.random_nonzero()?;
        let srm = state
            .synchronize_with_sim(sim, now, &padding)
            .map_err(synchronization_error)?;
        Ok((state.mid().as_bytes().to_vec(), srm))
    }

    fn erase_provisioning(&self, ds_id: i64) -> ADIResult<()> {
        if ds_id == 0 {
            return Err(ADIError::NoProvisioningToErase);
        }
        let mut inner = self.lock()?;
        let index = inner
            .states
            .iter()
            .position(|state| state.account_id() == ds_id)
            .ok_or(ADIError::NoProvisioningToErase)?;
        inner.states.remove(index);
        Ok(())
    }

    fn request_otp(&self, ds_id: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        let inner = self.lock()?;
        let state = state(&inner, ds_id)?;
        Ok((
            state.mid().as_bytes().to_vec(),
            state.request_otp_at(self.runtime.unix_seconds()?),
        ))
    }
}

impl<R: Runtime> ADI2FA for PortableADI<R> {
    fn generate_2fa_code(&self, ds_id: i64) -> ADIResult<u32> {
        gen2fa::validate_account_id(ds_id).map_err(|_| ADIError::InvalidParameters)?;
        let inner = self.lock()?;
        Ok(state(&inner, ds_id)?.generate_2fa_code_at(self.runtime.unix_seconds()?))
    }
}

#[cfg(test)]
mod tests;
