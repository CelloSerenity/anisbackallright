//! Second identity fold: the garbler, then SAP-hash's finish with its 32-bit index wrap.

use crate::InvalidIdentityFoldLength;
use crate::algorithms::identity_fold::{self, Indexing};
use crate::algorithms::recovered::identity_second::initialize;

/// Mix arbitrary prepared buffers into a clear accumulator.
/// Length validation precedes mutation. Incoming reset bytes are ignored;
/// incoming carry bytes participate in the recovered mixer.
pub fn mix_second_identity(
    prepared_message: &mut [u8; 384],
    seed_table: &[u8; 64],
    reset_workspace: &mut [u8; 64],
    carry_workspace: &mut [u8; 64],
    fold_accumulator: &mut [u8],
) -> Result<(), InvalidIdentityFoldLength> {
    identity_fold::validate_length(fold_accumulator.len(), Indexing::Wrapping32)?;
    mix::<false>(
        prepared_message,
        seed_table,
        reset_workspace,
        carry_workspace,
        fold_accumulator,
    );
    Ok(())
}

pub(super) fn mix<const FIXED_SEEDS: bool>(
    prepared_message: &mut [u8; 384],
    seed_table: &[u8; 64],
    reset_workspace: &mut [u8; 64],
    carry_workspace: &mut [u8; 64],
    fold_accumulator: &mut [u8],
) {
    initialize::<FIXED_SEEDS>(
        prepared_message,
        seed_table,
        reset_workspace,
        carry_workspace,
        fold_accumulator,
    );
    identity_fold::mix(
        fold_accumulator,
        [reset_workspace, carry_workspace, prepared_message],
        Indexing::Wrapping32,
    );
}
