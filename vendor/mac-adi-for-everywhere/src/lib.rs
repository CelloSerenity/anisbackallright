//! Experimental pure Rust ADI backend implementing [`adi::proxy::ADIProxy`].

// Only account -2 has completed live provisioning; the other modes have offline reference
// coverage, and live OTP, Gen2FA and synchronization acceptance remain unverified.

#[doc(hidden)]
pub mod algorithms;
mod buffers;
mod portable;
mod state_collection;
#[cfg(feature = "store")]
mod store;

pub use algorithms::provisioning_identity::IdentityPreparation;
pub use algorithms::provisioning_session::StateError;
pub use algorithms::synchronization::SynchronizationRequest;
pub use buffers::{
    ClientUuid, Cpim, EncryptedOtpSeed, IdentityDigest, IdentityField, InvalidIdentityFoldLength,
    LegacyOtpPayload, MachineId, ModernOtpPayload, OtpSeed, ProvisioningBinding,
    ProvisioningContext, ProvisioningMessage, ProvisioningNonce, ProvisioningPayload,
    ProvisioningSeedInput, ProvisioningSetup, ProvisioningToken, RawOtp, ServerEnvelope,
    TransformedToken,
};
pub use portable::{PortableADI, Runtime, SystemRuntime};
#[cfg(feature = "store")]
pub use store::{PersistentADI, StoreError};

#[cfg(test)]
mod test_support;
