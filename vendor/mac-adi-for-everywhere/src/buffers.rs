//! Fixed-size protocol values, distinguished by their meaning.

use thiserror::Error;

// Byte conversion only checks the length; enclosing messages are validated by their own APIs.
// Debug output never shows the bytes, since many of these hold credentials.
macro_rules! byte_buffers {
    ($($(#[$attribute:meta])* $visibility:vis struct $name:ident($length:expr);)*) => {$(
        $(#[$attribute])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq)]
        $visibility struct $name([u8; $length]);

        impl $name {
            pub const fn new_from_bytes(bytes: [u8; $length]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; $length] {
                &self.0
            }

            pub fn as_slice(&self) -> &[u8] {
                &self.0
            }

            pub const fn into_bytes(self) -> [u8; $length] {
                self.0
            }
        }

        impl From<[u8; $length]> for $name {
            fn from(bytes: [u8; $length]) -> Self {
                $name::new_from_bytes(bytes)
            }
        }

        impl From<$name> for [u8; $length] {
            fn from(value: $name) -> Self {
                value.into_bytes()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = std::array::TryFromSliceError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Ok($name(bytes.try_into()?))
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.as_slice()
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )*};
}

byte_buffers! {
    /// Raw OTP before its version/length/flags framing.
    ///
    /// ```
    /// use mac_adi_for_everywhere::{MachineId, ModernOtpPayload, OtpSeed, RawOtp};
    /// let seed = OtpSeed::new_from_bytes([0; 32]);
    /// let payload = ModernOtpPayload::new_from_bytes([0; 400]);
    /// let otp = RawOtp::new_from_modern(&seed, &payload, 0);
    /// let frame = otp.modern_frame(0x8000_0001);
    /// assert_eq!(frame.len(), 28);
    /// let code = otp.gen2fa(&MachineId::new_from_bytes([0; 60]));
    /// assert!(code < 1_000_000);
    /// ```
    ///
    /// A nonce cannot be framed as an OTP, even though both contain 16 bytes.
    ///
    /// ```compile_fail
    /// use mac_adi_for_everywhere::{RawOtp, ProvisioningNonce};
    /// let nonce = ProvisioningNonce::new_from_bytes([0; 16]);
    /// RawOtp::modern_frame(&nonce, 0x8000_0001);
    /// ```
    ///
    /// Encrypted seeds must be decoded before they enter the OTP calculation.
    ///
    /// ```compile_fail
    /// use mac_adi_for_everywhere::{EncryptedOtpSeed, ModernOtpPayload, RawOtp};
    /// let seed = EncryptedOtpSeed::new_from_bytes([0; 32]);
    /// let payload = ModernOtpPayload::new_from_bytes([0; 400]);
    /// RawOtp::new_from_modern(&seed, &payload, 0);
    /// ```
    pub struct RawOtp(16);
    /// Fresh 32-byte provisioning entropy before the two seed ciphers.
    pub struct ProvisioningSeedInput(32);
    /// Decoded account seed consumed by OTP hash calculations.
    pub struct OtpSeed(32);
    /// AES-CBC encrypted account seed field.
    pub struct EncryptedOtpSeed(32);
    /// Account machine identifier returned alongside OTP frames.
    pub struct MachineId(60);
    /// Modern encrypted OTP payload, before cipher and byte decoding.
    pub struct ModernOtpPayload(400);
    /// Legacy encrypted OTP payload.
    pub struct LegacyOtpPayload(272);
    /// Client identity shared by provisioning and HTTP device headers.
    pub struct ClientUuid(16);
    /// Complete clear version-four setup message.
    pub struct ProvisioningSetup(160);
    /// Clear payload obtained from the checked SPIM cipher field.
    pub struct ProvisioningPayload(240);
    /// Server TK supplied to provisioning finish.
    pub struct ProvisioningToken(16);
    /// Session-transformed TK used to derive the PTM decryption key.
    pub struct TransformedToken(16);
    /// Provisioning prefix or response CBC nonce.
    pub struct ProvisioningNonce(16);
    /// Complete CPIM wire body.
    pub struct Cpim(276);
    /// SHA-1 result after both UUID preparation and fold stages.
    pub struct IdentityDigest(20);
    /// UUID identity field after encryption of the digest's first block.
    pub struct IdentityField(20);
    /// Clear transformed setup message consumed by context hashing and CPIM.
    pub struct ProvisioningMessage(160);
    /// Clear AES-derived server binding for provisioning context hashing.
    pub struct ProvisioningBinding(16);
    /// Clear SHA-256 provisioning context digest.
    pub struct ProvisioningContext(32);
    /// Paired SPIM envelope copied verbatim into CPIM.
    pub struct ServerEnvelope(60);
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("Identity fold length is outside the pass's bounds")]
pub struct InvalidIdentityFoldLength;

// The recovered native code keeps these three values XORed with 0xe8 at its boundary.
impl ProvisioningMessage {
    /// Decode the native XOR-0xe8 boundary representation.
    pub fn new_from_native_bytes(bytes: [u8; 160]) -> Self {
        ProvisioningMessage::new_from_bytes(bytes.map(|byte| byte ^ 0xe8))
    }

    /// Encode a value for comparison with the native XOR-0xe8 boundary.
    pub fn into_native_bytes(self) -> [u8; 160] {
        self.into_bytes().map(|byte| byte ^ 0xe8)
    }
}

impl ProvisioningBinding {
    /// Decode the native XOR-0xe8 boundary representation.
    pub fn new_from_native_bytes(bytes: [u8; 16]) -> Self {
        ProvisioningBinding::new_from_bytes(bytes.map(|byte| byte ^ 0xe8))
    }

    /// Encode a value for comparison with the native XOR-0xe8 boundary.
    pub fn into_native_bytes(self) -> [u8; 16] {
        self.into_bytes().map(|byte| byte ^ 0xe8)
    }
}

impl ProvisioningContext {
    /// Decode the native XOR-0xe8 boundary representation.
    pub fn new_from_native_bytes(bytes: [u8; 32]) -> Self {
        ProvisioningContext::new_from_bytes(bytes.map(|byte| byte ^ 0xe8))
    }

    /// Encode a value for comparison with the native XOR-0xe8 boundary.
    pub fn into_native_bytes(self) -> [u8; 32] {
        self.into_bytes().map(|byte| byte ^ 0xe8)
    }
}
