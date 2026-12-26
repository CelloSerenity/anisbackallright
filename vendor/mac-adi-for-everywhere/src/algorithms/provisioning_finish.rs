//! Provisioning finish: the transformed TK and AES-128-CBC decryption of the PTM.

use crate::algorithms::block_cipher::{self, validate_block_length};
use crate::algorithms::provisioning_cipher::InvalidBlockLength;
use crate::algorithms::provisioning_parameters::{Error, Parameters};
use crate::{ProvisioningNonce, ProvisioningPayload, ProvisioningToken, TransformedToken};
use aes::cipher::{
    BlockCipherDecrypt, BlockModeDecrypt, InnerIvInit, KeyInit, block_padding::NoPadding,
};

const TOKEN_KEY: [u8; 16] = [
    0x87, 0xfd, 0x49, 0x51, 0x71, 0xc6, 0x5b, 0x9a, 0x87, 0x1e, 0xe1, 0x65, 0x61, 0xd6, 0x8b, 0xb8,
];

// The native byte encodings and input-dependent permutations cancel across
// the complete PTM transform, leaving this standard AES key derivation.
// Expand it once, then transfer the cipher directly into CBC for a response.
fn ptm_cipher(transformed_token: &TransformedToken) -> aes::Aes128 {
    let key = block_cipher::encrypt(&TOKEN_KEY, transformed_token.as_bytes());
    aes::Aes128::new(&key.into())
}

impl TransformedToken {
    pub fn new_from_token(
        payload: &ProvisioningPayload,
        token: &ProvisioningToken,
    ) -> Result<Self, Error> {
        Ok(Self::new_from_bytes(
            Parameters::from_payload(payload.as_bytes(), &[0; 16])?
                .transform_clear_blocks(token.as_bytes()),
        ))
    }

    /// Decrypt complete response blocks; enclosing response validation remains separate.
    pub fn decrypt_ptm_blocks(
        &self,
        nonce: &ProvisioningNonce,
        ciphertext: &mut [u8],
    ) -> Result<(), InvalidBlockLength> {
        validate_block_length(ciphertext)?;
        cbc::Decryptor::inner_iv_init(ptm_cipher(self), &(*nonce.as_bytes()).into())
            .decrypt_padded::<NoPadding>(ciphertext)
            .map_err(|_| InvalidBlockLength)?;
        Ok(())
    }

    /// Calculate one PTM plaintext block with an explicit chaining value.
    ///
    /// The token is produced by [`Self::new_from_token`]. The chaining value
    /// is the PTM nonce for the first block and the preceding ciphertext block for
    /// later blocks. This is AES-128-CBC, with a key derived by AES-encrypting the
    /// transformed token under a fixed key. This does not validate the enclosing
    /// response or contents.
    pub fn decrypt_ptm_block(&self, chaining_value: &[u8; 16], ciphertext: &[u8; 16]) -> [u8; 16] {
        let mut decrypted = (*ciphertext).into();
        ptm_cipher(self).decrypt_block(&mut decrypted);
        std::array::from_fn(|i| decrypted[i] ^ chaining_value[i])
    }

    /// Allocate and decrypt whole PTM blocks without validating their enclosing message.
    pub fn decrypt_ptm_response(
        &self,
        nonce: &ProvisioningNonce,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, InvalidBlockLength> {
        validate_block_length(ciphertext)?;
        let mut output = ciphertext.to_vec();
        self.decrypt_ptm_blocks(nonce, &mut output)?;
        Ok(output)
    }
}
