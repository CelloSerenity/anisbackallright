use super::*;

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn generated_state() -> Vec<u8> {
    // Generated fields for storage/routing tests; never used as an OTP fixture.
    let mut bytes = vec![0; STATE_BYTES];
    bytes[..8].copy_from_slice(b"ADIRUST\0");
    bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
    let checksum = Sha256::digest(&bytes[..512]);
    bytes[512..].copy_from_slice(&checksum);
    bytes
}

fn provisioned_store(directory: &Path) -> PersistentADI {
    let store = PersistentADI::open(directory).unwrap();
    let uuid = store.client_uuid();
    {
        let mut inner = store.lock().unwrap();
        inner.proxy = PortableADI::from_state(uuid, &generated_state()).unwrap();
        store.save(&inner.proxy).unwrap();
    }
    store
}

#[test]
fn streamed_records_preserve_existing_format_bytes() {
    let uuid = ClientUuid::new_from_bytes(std::array::from_fn(|index| index as u8));
    // Fixed hashes of the existing record format with synthetic payloads, covering the empty and
    // single-state v1 records and variable-size v2 records.
    for (length, expected) in [
        (
            0,
            "b8128fcadccb77c817d94564b45473cc93f8b1157f17787c302fd2c72b59be5f",
        ),
        (
            544,
            "aa982b8c3dd3c8f51e5f359984129ed20f7494b6d8958f168888185b2f573cc4",
        ),
        (
            1120,
            "bb00ae554753f8fba989084f14efd8209f048c10766066f700380eaeccc37709",
        ),
    ] {
        let state = vec![0x37; length];
        let mut record = Vec::new();
        write_record(&mut record, &uuid, Some(&state)).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&record)), expected);
        assert_eq!(
            decode(&record).unwrap(),
            (uuid, (length != 0).then_some(state.as_slice()))
        );
    }
}

#[test]
fn uuid_and_empty_state_survive_reopen() {
    let directory = private_tempdir();
    let store = PersistentADI::open(directory.path()).unwrap();
    let uuid = store.client_uuid();
    assert_eq!(uuid.as_bytes()[6] >> 4, 4);
    assert_eq!(uuid.as_bytes()[8] >> 6, 2);
    assert!(!store.is_machine_provisioned(-2).unwrap());
    drop(store);
    let store = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(store.client_uuid(), uuid);
    assert!(!store.is_machine_provisioned(-2).unwrap());
}

#[test]
fn second_opener_is_busy_until_owner_drops() {
    let directory = private_tempdir();
    let first = PersistentADI::open(directory.path()).unwrap();
    assert!(matches!(
        PersistentADI::open(directory.path()),
        Err(StoreError::Busy)
    ));
    drop(first);
    assert!(PersistentADI::open(directory.path()).is_ok());
}

#[test]
fn routing_and_erase_are_persisted_before_returning() {
    let directory = private_tempdir();
    let store = provisioned_store(directory.path());
    let uuid = store.client_uuid();
    store.set_idms_routing(-2, 0xfedcba9876543210).unwrap();
    drop(store);
    let store = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(store.get_idms_routing(-2).unwrap(), 0xfedcba9876543210);
    assert_eq!(
        store.erase_provisioning(-1),
        Err(ADIError::NoProvisioningToErase)
    );
    assert!(store.is_machine_provisioned(-2).unwrap());
    store.erase_provisioning(-2).unwrap();
    drop(store);
    let store = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(store.client_uuid(), uuid);
    assert!(!store.is_machine_provisioned(-2).unwrap());
}

#[test]
fn damaged_record_is_not_replaced_with_new_identity() {
    let directory = private_tempdir();
    drop(PersistentADI::open(directory.path()).unwrap());
    let path = directory.path().join(RECORD);
    let original = fs::read(&path).unwrap();
    for index in 0..original.len() {
        let mut changed = original.clone();
        changed[index] ^= 1;
        fs::write(&path, &changed).unwrap();
        assert!(matches!(
            PersistentADI::open(directory.path()),
            Err(StoreError::InvalidRecord)
        ));
        assert_eq!(fs::read(&path).unwrap(), changed);
    }
    fs::write(&path, vec![0; MAX_RECORD + 1]).unwrap();
    assert!(matches!(
        PersistentADI::open(directory.path()),
        Err(StoreError::InvalidRecord)
    ));
}

#[test]
fn failed_publication_prevents_stale_outputs_and_consumes_tokens() {
    let directory = private_tempdir();
    let store = provisioned_store(directory.path());
    let path = directory.path().join(RECORD);
    let previous = directory.path().join("previous.bin");
    fs::rename(&path, &previous).unwrap();
    fs::create_dir(&path).unwrap(); // Force atomic replacement to fail.
    assert_eq!(
        store.set_idms_routing(-2, 42),
        Err(ADIError::FilesystemError)
    );
    assert_eq!(store.request_otp(-2), Err(ADIError::FilesystemError));
    assert_eq!(
        store.end_provisioning(ADIProvisioningSession::new(7), &[], &[]),
        Err(ADIError::FilesystemError)
    );
    assert_eq!(
        store.destroy_provisioning_session(ADIProvisioningSession::new(7)),
        Err(ADIError::FilesystemError)
    );
    drop(store);
    fs::remove_dir(&path).unwrap();
    fs::rename(previous, path).unwrap();
    let reopened = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(reopened.get_idms_routing(-2).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn private_modes_and_symlink_rejection() {
    use std::os::unix::fs::symlink;
    let parent = private_tempdir();
    let directory = parent.path().join("client");
    drop(PersistentADI::open(&directory).unwrap());
    for (path, mode) in [(&directory, 0o700), (&directory.join(RECORD), 0o600)] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
    let path = directory.join(RECORD);
    let original = directory.join("original.bin");
    fs::rename(&path, &original).unwrap();
    symlink(&original, &path).unwrap();
    assert!(matches!(
        PersistentADI::open(&directory),
        Err(StoreError::Io(_))
    ));
    fs::remove_file(&path).unwrap();
    fs::rename(original, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        PersistentADI::open(&directory),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn multiple_accounts_survive_reopen_and_selective_erase() {
    use crate::test_support::modern_state;
    let directory = private_tempdir();
    let store = PersistentADI::open(directory.path()).unwrap();
    let uuid = store.client_uuid();
    {
        let mut inner = store.lock().unwrap();
        let encoded = state_collection::encode(&[modern_state(-3), modern_state(-2)]).unwrap();
        inner.proxy = PortableADI::from_state(uuid, &encoded).unwrap();
        store.save(&inner.proxy).unwrap();
    }
    store.set_idms_routing(-3, 33).unwrap();
    store.set_idms_routing(-2, 22).unwrap();
    drop(store);
    let store = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(store.client_uuid(), uuid);
    assert_eq!(
        store
            .get_all_provisioned_accounts()
            .unwrap()
            .iter()
            .map(|account| account.ds_id)
            .collect::<Vec<_>>(),
        [-3, -2]
    );
    assert_eq!(store.get_idms_routing(-3), Ok(33));
    assert_eq!(store.get_idms_routing(-2), Ok(22));
    store.erase_provisioning(-3).unwrap();
    drop(store);
    assert_eq!(fs::read(directory.path().join(RECORD)).unwrap().len(), 608);
    let store = PersistentADI::open(directory.path()).unwrap();
    assert_eq!(store.get_idms_routing(-2), Ok(22));
    assert!(!store.is_machine_provisioned(-3).unwrap());
}
