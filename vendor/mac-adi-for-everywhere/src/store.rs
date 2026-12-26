//! Persistent portable ADI with a generated client UUID and exclusive ownership.

use crate::algorithms::provisioning_session::STATE_BYTES;
use crate::portable::{PortableADI, Runtime, SystemRuntime};
use crate::{ClientUuid, state_collection};
use adi::{ADI2FA, ADIAccount, ADIError, ADIProvisioningSession, ADIProxy, ADIResult};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"ADISTOR\0";
const HEADER: usize = 32;
const CHECKSUM: usize = 32;
const MAX_RECORD: usize = HEADER + state_collection::MAX_BYTES + CHECKSUM;
const RECORD: &str = "state.bin";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Portable ADI storage failed: {0}")]
    Io(#[from] io::Error),
    #[error("Portable ADI state is already in use")]
    Busy,
    #[error("Invalid portable ADI state record")]
    InvalidRecord,
    #[error("Portable ADI initialization failed: {0}")]
    Adi(#[from] ADIError),
}

struct Inner<R> {
    proxy: PortableADI<R>,
    failed: bool,
}

/// Portable ADI whose state record is replaced atomically before each mutation returns.
pub struct PersistentADI<R = SystemRuntime> {
    // This is our own format, unrelated to Apple's provisioning files, and the credentials are
    // not encrypted. Unix directories and files must be private (0700/0600); on Windows I rely
    // on a per-user directory with suitable inherited ACLs. The caller must protect the
    // directory and its parents from replacement while the store is open.
    directory: PathBuf,
    uuid: ClientUuid,
    inner: Mutex<Inner<R>>,
    // Held until drop, so another opener gets `StoreError::Busy` instead of overwriting.
    _lock: File,
}

impl PersistentADI<SystemRuntime> {
    /// Open or create this application's own state in a private directory.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, StoreError> {
        PersistentADI::open_with_runtime(directory, SystemRuntime)
    }
}

impl<R: Runtime> PersistentADI<R> {
    /// As [`Self::open`], with explicit time/entropy sources for offline tests.
    pub fn open_with_runtime(directory: impl AsRef<Path>, runtime: R) -> Result<Self, StoreError> {
        let directory = directory.as_ref();
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(directory)?;
        private_metadata(directory, true)?;
        let directory = fs::canonicalize(directory)?;

        let lock_path = directory.join("lock");
        // The lock file may not exist yet, but an existing one must be private.
        if let Err(error) = private_metadata(&lock_path, false)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let lock = options.open(lock_path)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => StoreError::Busy,
            TryLockError::Error(error) => StoreError::Io(error),
        })?;

        let path = directory.join(RECORD);
        let (uuid, proxy, created) = match private_metadata(&path, false) {
            Ok(()) => {
                let mut bytes = Vec::new();
                File::open(&path)?
                    .take(MAX_RECORD as u64 + 1)
                    .read_to_end(&mut bytes)?;
                let (uuid, state) = decode(&bytes)?;
                let proxy = match state {
                    Some(state) => PortableADI::from_state_with_runtime(uuid, state, runtime)
                        .map_err(|_| StoreError::InvalidRecord)?,
                    None => PortableADI::with_runtime(uuid, runtime),
                };
                (uuid, proxy, false)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut uuid = [0; 16];
                runtime.fill_random(&mut uuid)?;
                // Mark it as a random (version 4, RFC 4122 variant) UUID.
                uuid[6] = (uuid[6] & 15) | 0x40;
                uuid[8] = (uuid[8] & 63) | 0x80;
                let uuid = ClientUuid::new_from_bytes(uuid);
                (uuid, PortableADI::with_runtime(uuid, runtime), true)
            }
            Err(error) => return Err(error.into()),
        };
        let store = PersistentADI {
            directory,
            uuid,
            inner: Mutex::new(Inner {
                proxy,
                failed: false,
            }),
            _lock: lock,
        };
        if created {
            store.save(&store.lock()?.proxy)?;
        }
        Ok(store)
    }

    /// Use this UUID for the matching client's HTTP device identifier.
    pub fn client_uuid(&self) -> ClientUuid {
        self.uuid
    }

    fn lock(&self) -> ADIResult<MutexGuard<'_, Inner<R>>> {
        match self.inner.lock() {
            Ok(inner) if inner.failed => Err(ADIError::FilesystemError),
            Ok(inner) => Ok(inner),
            Err(_) => Err(ADIError::ThreadingError),
        }
    }

    fn save(&self, proxy: &PortableADI<R>) -> Result<(), StoreError> {
        let state = proxy.export_state()?;
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        write_record(&mut file, &self.uuid, state.as_deref())?;
        file.as_file().sync_all()?;
        file.persist(self.directory.join(RECORD))
            .map_err(io::Error::from)?;
        // Unix requires synchronizing the directory entry after the rename.
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    fn read<T>(&self, action: impl FnOnce(&PortableADI<R>) -> ADIResult<T>) -> ADIResult<T> {
        action(&self.lock()?.proxy)
    }

    fn mutate<T>(&self, action: impl FnOnce(&PortableADI<R>) -> ADIResult<T>) -> ADIResult<T> {
        let mut inner = self.lock()?;
        let output = action(&inner.proxy)?;
        match self.save(&inner.proxy) {
            Ok(()) => Ok(output),
            Err(_) => {
                // I refuse every later call rather than serve state that was never published.
                // Reopening recovers the last complete record.
                inner.failed = true;
                Err(ADIError::FilesystemError)
            }
        }
    }
}

fn private_metadata(path: &Path, directory: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let expected_type = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !expected_type {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ADI storage path has the wrong file type",
        ));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ADI storage must be accessible only to its owner",
        ));
    }
    Ok(())
}

fn write_record(
    writer: &mut impl Write,
    uuid: &ClientUuid,
    state: Option<&[u8]>,
) -> io::Result<()> {
    let state = state.unwrap_or_default();
    // Version 1 holds no state or the original single-account state.
    let version: u32 = match state.len() {
        0 | STATE_BYTES => 1,
        _ => 2,
    };
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&version.to_be_bytes());
    header[12..28].copy_from_slice(uuid.as_bytes());
    header[28..32].copy_from_slice(&(state.len() as u32).to_be_bytes());
    let checksum = Sha256::new()
        .chain_update(header)
        .chain_update(state)
        .finalize();
    writer.write_all(&header)?;
    writer.write_all(state)?;
    writer.write_all(&checksum)
}

fn decode(bytes: &[u8]) -> Result<(ClientUuid, Option<&[u8]>), StoreError> {
    if !(HEADER + CHECKSUM..=MAX_RECORD).contains(&bytes.len()) {
        return Err(StoreError::InvalidRecord);
    }
    let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM);
    let (header, state) = body.split_at(HEADER);
    let version = u32::from_be_bytes(
        header[8..12]
            .try_into()
            .expect("The record length is checked above"),
    );
    let supported = version == 2 || (version == 1 && matches!(state.len(), 0 | STATE_BYTES));
    if header[..8] != *MAGIC
        || !supported
        || header[28..] != (state.len() as u32).to_be_bytes()
        || Sha256::digest(body).as_slice() != checksum
    {
        return Err(StoreError::InvalidRecord);
    }
    Ok((
        ClientUuid::try_from(&header[12..28]).expect("The record length is checked above"),
        (!state.is_empty()).then_some(state),
    ))
}

impl<R: Runtime> ADIProxy for PersistentADI<R> {
    fn is_machine_provisioned(&self, ds_id: i64) -> ADIResult<bool> {
        self.read(|proxy| proxy.is_machine_provisioned(ds_id))
    }

    fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>> {
        self.read(ADIProxy::get_all_provisioned_accounts)
    }

    fn start_provisioning(
        &self,
        ds_id: i64,
        spim: &[u8],
    ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)> {
        // The record without the old account is published before the session is handed out,
        // so a process loss during reprovisioning cannot bring the old account back.
        let (cpim, handle) = self.mutate(|proxy| {
            let (cpim, session) = proxy.start_provisioning(ds_id, spim)?;
            Ok((cpim, session.into_id()))
        })?;
        Ok((cpim, ADIProvisioningSession::new(handle)))
    }

    fn end_provisioning(
        &self,
        session: ADIProvisioningSession,
        ptm: &[u8],
        tk: &[u8],
    ) -> ADIResult<()> {
        let handle = session.into_id();
        self.mutate(|proxy| proxy.end_provisioning(ADIProvisioningSession::new(handle), ptm, tk))
    }

    fn destroy_provisioning_session(&self, session: ADIProvisioningSession) -> ADIResult<()> {
        let handle = session.into_id();
        self.read(|proxy| proxy.destroy_provisioning_session(ADIProvisioningSession::new(handle)))
    }

    fn set_idms_routing(&self, ds_id: i64, routing: u64) -> ADIResult<()> {
        self.mutate(|proxy| proxy.set_idms_routing(ds_id, routing))
    }

    fn get_idms_routing(&self, ds_id: i64) -> ADIResult<u64> {
        self.read(|proxy| proxy.get_idms_routing(ds_id))
    }

    fn synchronize(&self, ds_id: i64, sim: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        self.read(|proxy| proxy.synchronize(ds_id, sim))
    }

    fn erase_provisioning(&self, ds_id: i64) -> ADIResult<()> {
        self.mutate(|proxy| proxy.erase_provisioning(ds_id))
    }

    fn request_otp(&self, ds_id: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        self.read(|proxy| proxy.request_otp(ds_id))
    }
}

impl<R: Runtime> ADI2FA for PersistentADI<R> {
    fn generate_2fa_code(&self, ds_id: i64) -> ADIResult<u32> {
        self.read(|proxy| proxy.generate_2fa_code(ds_id))
    }
}

#[cfg(test)]
mod tests;
