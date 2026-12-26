//! The provisioning identity field: two SAP-hash-style folds of the client UUID, SHA-1 and AES-128.

use crate::algorithms::identity_fold::{self, Indexing};
use crate::algorithms::identity_seeds::{FIRST_AUXILIARY, SECOND_AUXILIARY};
use crate::algorithms::{
    block_cipher, provisioning_identity_fold, provisioning_identity_second_fold,
};
use crate::{ClientUuid, IdentityDigest, IdentityField, InvalidIdentityFoldLength};
use sha1::{Digest, Sha1};

// Fixed protocol key for setup bytes 72..88; the native table encodings cancel
// around this ordinary AES block encryption.
const DIGEST_KEY: [u8; 16] = [
    0x74, 0x38, 0x28, 0x0c, 0x19, 0x4f, 0x6b, 0x8f, 0x0b, 0xaa, 0xe3, 0x42, 0xda, 0x01, 0xd9, 0x7d,
];

/// A prepared identity message and the pass selected for its fold.
pub struct IdentityPreparation {
    pub prepared_message: [u8; 384],
    fold_length: usize,
    indexing: Indexing,
}

// Sum a periodic input prefix without visiting the same byte each time.
// The two callers have at most 428 terms, so the weighted sum fits in u32.
fn repeated_prefix_sum(input: &[u8], terms: usize) -> u32 {
    let repetitions = (terms / input.len()) as u32;
    let prefix = terms % input.len();
    input
        .iter()
        .enumerate()
        .map(|(index, &byte)| u32::from(byte) * (repetitions + u32::from(index < prefix)))
        .sum()
}

impl IdentityPreparation {
    /// Prepare the first pass from the client UUID.
    pub fn new_from_uuid(uuid: &ClientUuid) -> Self {
        // Weighted checksum over nine copies of UUID bytes 0..11 and eight of 11..16.
        let uuid = uuid.as_bytes();
        let fold_length = ((153 + 61 * repeated_prefix_sum(uuid, 139)) % 177) as usize + 80;
        let mut prepared_message = std::array::from_fn(|i| uuid[i % 16]);
        identity_fold::prepare(&mut prepared_message, Indexing::Circular);
        Self {
            fold_length,
            prepared_message,
            indexing: Indexing::Circular,
        }
    }

    /// Prepare the second pass from the clear first-pass accumulator.
    pub fn new_from_first_fold(first_fold: &[u8]) -> Result<Self, InvalidIdentityFoldLength> {
        identity_fold::validate_length(first_fold.len(), Indexing::Circular)?;
        let fold_length =
            (14 * repeated_prefix_sum(first_fold, first_fold.len() + 172) % 41) as usize + 20;
        let mut prepared_message = std::array::from_fn(|i| first_fold[i % first_fold.len()]);
        identity_fold::prepare(&mut prepared_message, Indexing::Wrapping32);
        Ok(Self {
            fold_length,
            prepared_message,
            indexing: Indexing::Wrapping32,
        })
    }

    pub fn fold_length(&self) -> usize {
        self.fold_length
    }

    /// Mix the prepared message into a clear accumulator of the selected length.
    /// Reject a mismatch before mutation; success also updates `prepared_message`.
    pub fn fold_into(
        &mut self,
        fold_accumulator: &mut [u8],
    ) -> Result<(), InvalidIdentityFoldLength> {
        if fold_accumulator.len() != self.fold_length {
            return Err(InvalidIdentityFoldLength);
        }
        let mut reset_workspace = [0; 64];
        let mut carry_workspace = [0; 64];
        match self.indexing {
            Indexing::Circular => provisioning_identity_fold::mix::<true>(
                &mut self.prepared_message,
                &FIRST_AUXILIARY,
                &mut reset_workspace,
                &mut carry_workspace,
                fold_accumulator,
            ),
            Indexing::Wrapping32 => provisioning_identity_second_fold::mix::<true>(
                &mut self.prepared_message,
                &SECOND_AUXILIARY,
                &mut reset_workspace,
                &mut carry_workspace,
                fold_accumulator,
            ),
        }
        Ok(())
    }

    /// Allocate the selected accumulator for callers that need the intermediate bytes.
    pub fn into_fold(mut self) -> Vec<u8> {
        let mut fold_accumulator = vec![0; self.fold_length];
        self.fold_into(&mut fold_accumulator)
            .expect("The preparation selected this fold length.");
        fold_accumulator
    }
}

impl IdentityDigest {
    pub fn new_from_uuid(uuid: &ClientUuid) -> Self {
        // The runtime path keeps both bounded accumulators on the stack.
        let mut first_fold = [0; 256];
        let mut first_preparation = IdentityPreparation::new_from_uuid(uuid);
        let first_fold = &mut first_fold[..first_preparation.fold_length()];
        first_preparation
            .fold_into(first_fold)
            .expect("The first pass selected this fold length.");
        let mut second_preparation = IdentityPreparation::new_from_first_fold(first_fold)
            .expect("The first fold length is within its bounds.");
        let mut second_fold = [0; 60];
        let second_fold = &mut second_fold[..second_preparation.fold_length()];
        second_preparation
            .fold_into(second_fold)
            .expect("The second pass selected this fold length.");
        Self::new_from_bytes(Sha1::digest(second_fold).into())
    }
}

/// Encrypt the first 16 digest bytes into the setup message's identity field.
pub fn encrypt_digest_block(block: &[u8; 16]) -> [u8; 16] {
    block_cipher::encrypt(&DIGEST_KEY, block)
}

impl IdentityField {
    pub fn new_from_uuid(uuid: &ClientUuid) -> Self {
        Self::new_from_digest(&IdentityDigest::new_from_uuid(uuid))
    }

    pub fn new_from_digest(digest: &IdentityDigest) -> Self {
        // The last four SHA-1 bytes pass through.
        let mut output = *digest.as_bytes();
        let [block @ .., _, _, _, _] = &mut output;
        *block = encrypt_digest_block(block);
        Self::new_from_bytes(output)
    }
}
