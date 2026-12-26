//! CPIM framing around the recovered provisioning-start message transform.

use crate::{
    Cpim, ProvisioningBinding, ProvisioningContext, ProvisioningMessage, ProvisioningNonce,
    ServerEnvelope,
};

impl Cpim {
    pub fn new_from_message(
        message: &ProvisioningMessage,
        binding: &ProvisioningBinding,
        server_envelope: &ServerEnvelope,
        nonce: &ProvisioningNonce,
    ) -> Self {
        Cpim::new_from_context(
            message,
            &ProvisioningContext::new_from_message(message, binding),
            server_envelope,
            nonce,
        )
    }

    /// Frame the message, its context and the paired SPIM's envelope behind a fresh nonce.
    pub fn new_from_context(
        message: &ProvisioningMessage,
        context: &ProvisioningContext,
        server_envelope: &ServerEnvelope,
        nonce: &ProvisioningNonce,
    ) -> Self {
        let mut cpim = [0; 276];
        cpim[..4].copy_from_slice(&8u32.to_be_bytes());
        cpim[4..20].copy_from_slice(nonce.as_bytes());
        cpim[20..24].copy_from_slice(&160u32.to_be_bytes());
        cpim[24..184].copy_from_slice(message.as_bytes());
        cpim[184..216].copy_from_slice(context.as_bytes());
        cpim[216..].copy_from_slice(server_envelope.as_bytes());
        Cpim::new_from_bytes(cpim)
    }
}
