//! Recovered ADI algorithms, public for the offline research harness; applications use the ADIProxy backend.

mod aes_core;
pub(crate) mod block_cipher;
mod byte_arithmetic;
pub mod byte_matrix;
mod expanded_cbc;
pub mod gen2fa;
mod identity_fold;
mod identity_seeds;
pub mod legacy_otp;
pub mod legacy_otp_cipher;
pub mod legacy_otp_finish;
pub mod legacy_otp_hash;
pub mod legacy_otp_parameters;
pub mod legacy_otp_rounds;
pub mod otp;
pub mod otp_cipher;
pub mod otp_finish;
pub mod otp_fold;
pub mod otp_frame;
pub mod otp_hash;
mod otp_hash_common;
pub mod otp_message;
pub mod otp_parameters;
pub mod otp_payload;
pub mod otp_rounds;
pub mod otp_word_encoding;
pub mod otp_word_layout;
mod payload_encoding;
pub mod provisioning_binding;
pub mod provisioning_cipher;
pub mod provisioning_context;
pub mod provisioning_cpim;
pub mod provisioning_finish;
pub mod provisioning_identity;
pub mod provisioning_identity_fold;
pub mod provisioning_identity_second_fold;
pub mod provisioning_integrity;
pub mod provisioning_matrix;
pub mod provisioning_parameters;
pub mod provisioning_response;
pub mod provisioning_seed;
pub mod provisioning_session;
pub mod provisioning_setup;
pub mod record_seed;
mod recovered;
pub mod routing;
pub mod synchronization;
pub mod word_tables;

// The offline research harness still uses these older paths.
pub use legacy_otp_rounds as provisioning_rounds;
pub mod otp_compression {
    pub use super::otp_hash::compress;
}
pub mod otp_schedule {
    pub use super::otp_hash::expand;
}
pub mod provisioning_identity_cipher {
    pub use super::provisioning_identity::encrypt_digest_block as encrypt;
}
