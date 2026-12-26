//! Our ordered account collection. No Apple file format is accepted here.

use crate::algorithms::provisioning_session::{ProvisionedState, StateError};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const MAGIC: &[u8; 8] = b"ADIMULT\0";
pub(crate) const MAX_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn encode(states: &[ProvisionedState]) -> Result<Vec<u8>, StateError> {
    match states {
        // A lone account keeps its historical single-record encoding.
        [state] => Ok(state.to_bytes()),
        states => {
            let count = u32::try_from(states.len()).map_err(|_| StateError::InvalidLength)?;
            let length = states.iter().try_fold(16 + 32, |length: usize, state| {
                length
                    .checked_add(4 + state.encoded_len())
                    .filter(|&length| length <= MAX_BYTES)
                    .ok_or(StateError::InvalidLength)
            })?;
            let mut bytes = Vec::with_capacity(length);
            bytes.extend_from_slice(MAGIC);
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&count.to_be_bytes());
            for state in states {
                bytes.extend_from_slice(&(state.encoded_len() as u32).to_be_bytes());
                state.append_to(&mut bytes);
            }
            bytes.extend_from_slice(&Sha256::digest(&bytes));
            Ok(bytes)
        }
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<ProvisionedState>, StateError> {
    if bytes.len() > MAX_BYTES {
        return Err(StateError::InvalidLength);
    }
    if bytes.starts_with(b"ADIRUST\0") {
        return Ok(vec![ProvisionedState::from_bytes(bytes)?]);
    }
    if bytes.len() < 48 {
        return Err(StateError::InvalidLength);
    }
    if bytes[..8] != *MAGIC {
        return Err(StateError::InvalidMagic);
    }
    if bytes[8..12] != 1u32.to_be_bytes() {
        return Err(StateError::UnsupportedVersion);
    }
    let (body, checksum) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != checksum {
        return Err(StateError::ChecksumMismatch);
    }
    let (header, mut input) = body.split_at(16);
    let count = u32::from_be_bytes(
        header[12..]
            .try_into()
            .expect("The collection length is checked above"),
    ) as usize;
    // Each record is at least the 432-byte legacy state behind its length.
    if count > input.len() / 436 {
        return Err(StateError::InvalidLength);
    }
    let mut accounts = HashSet::with_capacity(count);
    let mut states = Vec::with_capacity(count);
    for _ in 0..count {
        let (length, tail) = input.split_first_chunk().ok_or(StateError::InvalidLength)?;
        let (record, tail) = tail
            .split_at_checked(u32::from_be_bytes(*length) as usize)
            .ok_or(StateError::InvalidLength)?;
        let state = ProvisionedState::from_bytes(record)?;
        if !accounts.insert(state.account_id()) {
            return Err(StateError::DuplicateAccount);
        }
        states.push(state);
        input = tail;
    }
    if input.is_empty() {
        Ok(states)
    } else {
        Err(StateError::InvalidLength)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::modern_state;

    fn checksum(bytes: &mut [u8]) {
        let end = bytes.len() - 32;
        let digest = Sha256::digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&digest);
    }

    #[test]
    fn historical_single_account_and_ordered_collection_round_trip() {
        let state = modern_state(-2);
        let original = state.to_bytes();
        assert_eq!(original.len(), 544);
        assert_eq!(encode(&[state]).unwrap(), original);
        let collection = encode(&[modern_state(-3), modern_state(-2), modern_state(-16)]).unwrap();
        let restored = decode(&collection).unwrap();
        assert_eq!(
            restored
                .iter()
                .map(ProvisionedState::account_id)
                .collect::<Vec<_>>(),
            [-3, -2, -16]
        );
        assert_eq!(encode(&restored).unwrap(), collection);
        assert_eq!(decode(&original).unwrap()[0].to_bytes(), original);
    }

    #[test]
    fn collection_rejects_duplicate_accounts_and_unconsumed_data() {
        let duplicate = encode(&[modern_state(-3), modern_state(-3)]).unwrap();
        assert_eq!(decode(&duplicate).err(), Some(StateError::DuplicateAccount));
        let original = encode(&[modern_state(-3), modern_state(-2)]).unwrap();
        let mut wrong_count = original.clone();
        wrong_count[12..16].copy_from_slice(&1u32.to_be_bytes());
        checksum(&mut wrong_count);
        assert_eq!(decode(&wrong_count).err(), Some(StateError::InvalidLength));
        let mut wrong_length = original.clone();
        wrong_length[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        checksum(&mut wrong_length);
        assert_eq!(decode(&wrong_length).err(), Some(StateError::InvalidLength));
        for end in [0, 8, 16, 20, original.len() - 1] {
            assert!(decode(&original[..end]).is_err());
        }
        let mut corrupted = original;
        corrupted[80] ^= 1;
        assert_eq!(decode(&corrupted).err(), Some(StateError::ChecksumMismatch));
    }
}
