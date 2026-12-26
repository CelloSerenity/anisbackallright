use super::*;
use crate::test_support::{FixedRuntime, account_state, modern_state, spim};
use std::sync::atomic::AtomicUsize;

struct ZeroRuntime(AtomicUsize);

impl Runtime for ZeroRuntime {
    fn unix_seconds(&self) -> ADIResult<u64> {
        Ok(123)
    }

    fn fill_random(&self, bytes: &mut [u8]) -> ADIResult<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        bytes.fill(0);
        Ok(())
    }
}

fn account_ids(proxy: &dyn ADIProxy) -> Vec<i64> {
    proxy
        .get_all_provisioned_accounts()
        .unwrap()
        .iter()
        .map(|account| account.ds_id)
        .collect()
}

#[test]
fn empty_backend_and_unsupported_calls_are_explicit() {
    let proxy = PortableADI::new([1; 16]);
    assert_eq!(proxy.is_machine_provisioned(-2), Ok(false));
    assert_eq!(proxy.is_machine_provisioned(-1), Ok(false));
    assert!(proxy.get_all_provisioned_accounts().unwrap().is_empty());
    assert_eq!(proxy.export_state(), Ok(None));
    assert_eq!(proxy.request_otp(-2), Err(ADIError::NotProvisioned));
    assert_eq!(
        proxy.erase_provisioning(-2),
        Err(ADIError::NoProvisioningToErase)
    );
    assert_eq!(
        proxy.set_idms_routing(-2, 123),
        Err(ADIError::InvalidSession)
    );
    assert_eq!(proxy.get_idms_routing(-2), Err(ADIError::NotProvisioned));
    assert_eq!(proxy.get_idms_routing(-1), Err(ADIError::InvalidParameters));
    assert_eq!(proxy.generate_2fa_code(-2), Err(ADIError::NotProvisioned));
    assert_eq!(proxy.generate_2fa_code(0), Err(ADIError::InvalidParameters));
    assert_eq!(
        proxy.start_provisioning(-1, &[]).err(),
        Some(ADIError::InvalidEncryptedBlockLength)
    );
    assert_eq!(proxy.synchronize(-2, &[]), Err(ADIError::NotProvisioned));
}

#[test]
fn invalid_session_errors_consume_the_shared_drop_token() {
    let proxy = PortableADI::new([1; 16]);
    for (handle, expected) in [(0, ADIError::EmptySession), (1, ADIError::InvalidSession)] {
        assert_eq!(
            proxy.end_provisioning(ADIProvisioningSession::new(handle), &[], &[]),
            Err(expected)
        );
    }
    assert_eq!(
        proxy.destroy_provisioning_session(ADIProvisioningSession::new(0)),
        Err(ADIError::EmptySession)
    );
    assert_eq!(
        proxy.destroy_provisioning_session(ADIProvisioningSession::new(1)),
        Err(ADIError::InvalidSession)
    );
}

#[test]
fn broken_random_source_is_bounded_and_does_not_create_a_session() {
    let proxy = PortableADI::with_runtime([1; 16], ZeroRuntime(AtomicUsize::new(0)));
    assert_eq!(
        proxy.start_provisioning(-2, &[]).err(),
        Some(ADIError::UnknownError(-1))
    );
    assert_eq!(proxy.runtime.0.load(Ordering::Relaxed), 129);
    assert!(proxy.lock().unwrap().pending.is_empty());
    assert_eq!(proxy.export_state(), Ok(None));
}

#[test]
fn legacy_accounts_match_native_otp_vectors_and_sync_mode() {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/legacy-otp.json")).unwrap();
    for vector in report["vectors"].as_array().unwrap() {
        let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
        let seed = bytes("seed");
        let payload = bytes("payload_ciphertext");
        let raw = bytes("raw_otp");
        let counter = vector["counter"].as_u64().unwrap();
        let now = counter * 30 + 29;
        for account in [-17, -1, 42] {
            let state = account_state(account, &seed, &payload, &[3; 60]);
            assert_eq!(state.to_bytes().len(), 432);
            let proxy =
                PortableADI::from_state_with_runtime([1; 16], &state.to_bytes(), FixedRuntime(now))
                    .unwrap();
            let mut expected = 4u32.to_be_bytes().to_vec();
            expected.extend_from_slice(&16u32.to_be_bytes());
            expected.extend_from_slice(&raw);
            assert_eq!(proxy.request_otp(account).unwrap(), (vec![3; 60], expected));
            if account == -1 {
                assert!(proxy.generate_2fa_code(account).unwrap() < 1_000_000);
            } else {
                assert_eq!(
                    proxy.generate_2fa_code(account),
                    Err(ADIError::InvalidParameters)
                );
            }
            let mut sim = 4u32.to_be_bytes().to_vec();
            sim.extend_from_slice(&(counter + (1u64 << 32)).to_be_bytes());
            sim.extend_from_slice(&[0; 20]);
            let before = proxy.export_state().unwrap();
            let (mid, srm) = proxy.synchronize(account, &sim).unwrap();
            assert_eq!(mid, [3; 60]);
            assert_eq!(srm.len(), 117);
            assert_eq!(&srm[..4], &4u32.to_be_bytes());
            assert_eq!(&srm[8..24], raw);
            assert_eq!(&srm[28..44], raw);
            assert_eq!(&srm[48..80], sim);
            assert_eq!(proxy.export_state().unwrap(), before);
        }
    }
}

#[test]
fn synchronization_checks_account_and_sim_before_clock_or_entropy() {
    struct UnavailableClock;

    impl Runtime for UnavailableClock {
        fn unix_seconds(&self) -> ADIResult<u64> {
            Err(ADIError::InvalidTime)
        }

        fn fill_random(&self, _: &mut [u8]) -> ADIResult<()> {
            panic!("synchronization reached entropy after a validation or clock error")
        }
    }

    let state = modern_state(-2);
    let proxy =
        PortableADI::from_state_with_runtime([1; 16], &state.to_bytes(), UnavailableClock).unwrap();
    assert_eq!(proxy.synchronize(-3, &[]), Err(ADIError::NotProvisioned));
    assert_eq!(proxy.synchronize(-2, &[]), Err(ADIError::InvalidParameters));
    assert_eq!(
        proxy.synchronize(-2, &[0; 4]),
        Err(ADIError::InvalidEncryptedBlockHeader)
    );
    let mut sim = [0; synchronization::SIM_BYTES];
    sim[..4].copy_from_slice(&4u32.to_be_bytes());
    assert_eq!(
        proxy.synchronize(-2, &sim[..31]),
        Err(ADIError::InvalidParameters)
    );
    let mut oversized = sim.to_vec();
    oversized.push(0);
    assert_eq!(
        proxy.synchronize(-2, &oversized),
        Err(ADIError::InvalidADICall)
    );
    assert_eq!(proxy.synchronize(-2, &sim), Err(ADIError::InvalidTime));
}

#[test]
fn pending_sessions_routing_retries_and_reprovisioning_are_per_account() {
    let states = [modern_state(-3), modern_state(-2), modern_state(-16)];
    let encoded = state_collection::encode(&states).unwrap();
    let proxy = PortableADI::from_state_with_runtime([1; 16], &encoded, FixedRuntime(123)).unwrap();
    let before = proxy.request_otp(-2).unwrap();
    let (_, first) = proxy.start_provisioning(-3, &spim()).unwrap();
    assert_eq!(account_ids(&proxy), [-2, -16]);
    assert_eq!(proxy.request_otp(-2).unwrap(), before);
    assert_eq!(
        proxy.start_provisioning(-3, &[]).err(),
        Some(ADIError::PendingSession)
    );
    let (_, second) = proxy.start_provisioning(-4, &spim()).unwrap();
    proxy.set_idms_routing(-3, 33).unwrap();
    proxy.set_idms_routing(-4, 44).unwrap();
    proxy.set_idms_routing(-2, 22).unwrap();
    assert_eq!(proxy.get_idms_routing(-2), Ok(22));
    let first_handle = first.id();
    assert_eq!(
        proxy.end_provisioning(first, &[], &[]),
        Err(ADIError::InvalidParameters)
    );
    assert_eq!(
        proxy
            .lock()
            .unwrap()
            .pending
            .iter()
            .map(|pending| (pending.account_id, pending.routing))
            .collect::<Vec<_>>(),
        [(-3, 33), (-4, 44)]
    );
    let other = PortableADI::with_runtime([1; 16], FixedRuntime(123));
    assert_eq!(
        other.destroy_provisioning_session(ADIProvisioningSession::new(first_handle)),
        Err(ADIError::InvalidSession)
    );
    proxy.destroy_provisioning_session(second).unwrap();
    proxy
        .destroy_provisioning_session(ADIProvisioningSession::new(first_handle))
        .unwrap();
    assert!(proxy.lock().unwrap().pending.is_empty());
    assert_eq!(proxy.request_otp(-2).unwrap(), before);
    proxy.erase_provisioning(-16).unwrap();
    assert_eq!(account_ids(&proxy), [-2]);
    assert_eq!(proxy.export_state().unwrap().unwrap().len(), 544);
}

#[test]
fn zero_account_enumerates_but_is_not_a_lookup_or_erase_selector() {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/legacy-otp.json")).unwrap();
    let vector = &report["vectors"][0];
    let bytes = |field: &str| hex::decode(vector[field].as_str().unwrap()).unwrap();
    let state = account_state(0, &bytes("seed"), &bytes("payload_ciphertext"), &[3; 60]);
    let proxy =
        PortableADI::from_state_with_runtime([1; 16], &state.to_bytes(), FixedRuntime(0)).unwrap();
    assert_eq!(proxy.is_machine_provisioned(0), Ok(false));
    assert_eq!(proxy.request_otp(0), Err(ADIError::NotProvisioned));
    assert_eq!(
        proxy.erase_provisioning(0),
        Err(ADIError::NoProvisioningToErase)
    );
    assert_eq!(account_ids(&proxy), [0]);
}
