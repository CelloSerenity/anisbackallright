use super::*;

fn bytes(value: &serde_json::Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn fixture() -> AnonymousState {
    AnonymousState::from_inputs(
        ACCOUNT_ID,
        OtpInputs {
            seed: crate::OtpSeed::new_from_bytes([1; 32]),
            payload: OtpPayload::Modern(crate::ModernOtpPayload::new_from_bytes([2; 400])),
            mid: MachineId::new_from_bytes([3; 60]),
        },
        u64::MAX,
    )
    .unwrap()
}

#[test]
fn restored_generated_states_match_native_otp_and_gen2fa() {
    let report: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/vectors/record-otp-vectors.json"
    ))
    .unwrap();
    for vector in report["vectors"].as_array().unwrap() {
        let input = bytes(&vector["input"]);
        let expected = bytes(&vector["output"]);
        let counter = u32::from_be_bytes(input[..4].try_into().unwrap());
        let mut state = AnonymousState::from_inputs(
            ACCOUNT_ID,
            OtpInputs {
                seed: bytes(&vector["decoded_seed"])
                    .as_slice()
                    .try_into()
                    .unwrap(),
                payload: OtpPayload::Modern(input[36..436].try_into().unwrap()),
                mid: input[436..].try_into().unwrap(),
            },
            0,
        )
        .unwrap();
        state.set_routing(u64::MAX);
        let state = AnonymousState::from_bytes(&state.to_bytes()).unwrap();
        assert_eq!(state.routing(), u64::MAX);
        assert_eq!(state.mid().as_slice(), &input[436..]);
        let now = u64::from(counter) * 30;
        for now in [now, now + 29, now + (1u64 << 32) * 30] {
            assert_eq!(state.raw_otp_at(now).as_slice(), &expected[..16]);
            assert_eq!(
                state.generate_2fa_code_at(now).to_be_bytes(),
                expected[16..]
            );
            assert_eq!(
                state.request_otp_at(now),
                RawOtp::try_from(&expected[..16])
                    .unwrap()
                    .modern_frame(FRESH_FLAGS)
            );
            let mut sim = [0; 32];
            sim[..4].copy_from_slice(&4u32.to_be_bytes());
            sim[4..12].copy_from_slice(&(u64::from(counter) + (1u64 << 32)).to_be_bytes());
            let before = state.to_bytes();
            let srm = state.synchronize_at(&sim, now, &[1; 13]).unwrap();
            assert_eq!(&srm[8..24], &expected[..16]);
            assert_eq!(&srm[28..44], &expected[..16]);
            assert_eq!(&srm[48..80], &sim);
            assert_eq!(&srm[80..84], &(now as u32).to_be_bytes());
            assert_eq!(state.to_bytes(), before);
        }
    }
}

#[test]
fn state_rejects_corruption_truncation_and_unknown_formats() {
    let encoded = fixture().to_bytes();
    for index in 0..encoded.len() {
        let mut changed = encoded.clone();
        changed[index] ^= 1;
        assert!(AnonymousState::from_bytes(&changed).is_err());
    }
    for length in [0, 8, 12, 44, 444, 504, 512, STATE_BYTES - 1] {
        assert_eq!(
            AnonymousState::from_bytes(&encoded[..length]).err(),
            Some(StateError::InvalidLength)
        );
    }
    let mut extended = encoded.to_vec();
    extended.push(0);
    assert_eq!(
        AnonymousState::from_bytes(&extended).err(),
        Some(StateError::InvalidLength)
    );
    let mut changed = encoded.clone();
    changed[0] ^= 1;
    assert_eq!(
        AnonymousState::from_bytes(&changed).err(),
        Some(StateError::InvalidMagic)
    );
    changed = encoded.clone();
    changed[11] = 2;
    assert_eq!(
        AnonymousState::from_bytes(&changed).err(),
        Some(StateError::InvalidLength)
    );
}

#[test]
fn start_rejects_unchecked_or_malformed_spim_before_creating_a_session() {
    let start = |spim: &[u8], random: &[u8; 116], nonce: &[u8; 16]| {
        AnonymousSession::new_from_spim(
            ACCOUNT_ID,
            spim,
            &ClientUuid::new_from_bytes([1; 16]),
            123,
            random,
            &ProvisioningNonce::new_from_bytes(*nonce),
        )
        .err()
    };
    assert_eq!(
        start(&[], &[1; 116], &[1; 16]),
        Some(Error::SpimIntegrity(
            provisioning_integrity::Error::TooShort
        ))
    );
    let mut spim = vec![0; 347];
    spim[..4].copy_from_slice(&4u32.to_be_bytes());
    let digest = provisioning_integrity::tag(&spim[4..324]);
    spim[324..344].copy_from_slice(&digest);
    assert_eq!(
        start(&spim, &[1; 116], &[1; 16]),
        Some(Error::UnsupportedSpimLayout)
    );
    spim[4..8].copy_from_slice(&240u32.to_be_bytes());
    spim[264..268].copy_from_slice(&52u32.to_be_bytes());
    spim[268..272].copy_from_slice(&4u32.to_be_bytes());
    let digest = provisioning_integrity::tag(&spim[4..324]);
    spim[324..344].copy_from_slice(&digest);
    assert_eq!(
        start(&spim, &[0; 116], &[1; 16]),
        Some(Error::ZeroRandomByte)
    );
    assert_eq!(
        start(&spim, &[1; 116], &[0; 16]),
        Some(Error::ZeroRandomByte)
    );
    spim[324] ^= 1;
    assert_eq!(
        start(&spim, &[1; 116], &[1; 16]),
        Some(Error::SpimIntegrity(
            provisioning_integrity::Error::TagMismatch
        ))
    );
}
