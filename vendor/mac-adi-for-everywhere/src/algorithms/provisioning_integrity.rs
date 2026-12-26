//! Version-4 provisioning message integrity: an AES-encrypted SHA-1 tag over the message body.

use crate::algorithms::block_cipher;
use sha1::{Digest, Sha1};
use thiserror::Error;

// Recovered from the standard AES round/key schedule at 1001af578..1001c14a0.
const KEY: [u8; 16] = [
    0x32, 0xfd, 0x8f, 0xd5, 0x46, 0x81, 0xb8, 0xb0, 0xaf, 0x03, 0x43, 0x61, 0x81, 0xda, 0xfc, 0x13,
];

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("Provisioning message is too short")]
    TooShort,
    #[error("Unsupported provisioning message version")]
    UnsupportedVersion,
    #[error("Provisioning message integrity tag mismatch")]
    TagMismatch,
}

/// Compute the reference protocol's 20-byte integrity tag for a message body.
pub fn tag(body: &[u8]) -> [u8; 20] {
    transform_digest(&Sha1::digest(body).into())
}

fn transform_digest(digest: &[u8; 20]) -> [u8; 20] {
    // Only the first 16 digest bytes are encrypted; the last four stay clear.
    let mut tag = *digest;
    let block = tag
        .first_chunk_mut()
        .expect("A SHA-1 digest holds an AES block");
    *block = block_cipher::encrypt(&KEY, block);
    tag
}

/// Verify a version-4 SPIM and return its body, which still needs field validation.
pub fn verify_spim(message: &[u8]) -> Result<&[u8], Error> {
    verify(message, 3)
}

/// Verify a version-4 PTM and return its body, which still needs decryption and validation.
pub fn verify_ptm(message: &[u8]) -> Result<&[u8], Error> {
    verify(message, 7)
}

fn verify(message: &[u8], trailing: usize) -> Result<&[u8], Error> {
    // This checks protocol integrity, not the server's identity. The reference implementation
    // ignores the few bytes after the tag.
    if message.len() < 4 + 20 + trailing {
        return Err(Error::TooShort);
    }
    if message[..4] != 4u32.to_be_bytes() {
        return Err(Error::UnsupportedVersion);
    }
    let end = message.len() - 20 - trailing;
    let body = &message[4..end];
    // I consume every tag byte, matching the reference's complete comparison.
    let difference = tag(body)
        .iter()
        .zip(&message[end..end + 20])
        .fold(0, |difference, (expected, actual)| {
            difference | (expected ^ actual)
        });
    if difference == 0 {
        Ok(body)
    } else {
        Err(Error::TagMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_native_digest_transforms_match() {
        let report: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/provisioning-integrity-cipher-result.json"
        ))
        .unwrap();
        let bytes = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
        for vector in report["vectors"].as_array().unwrap() {
            let mut digest = [0; 20];
            digest[..16].copy_from_slice(&bytes(&vector["input"]));
            digest[16..].copy_from_slice(&[1, 2, 3, 4]);
            let actual = transform_digest(&digest);
            assert_eq!(actual[..16], bytes(&vector["output"]));
            assert_eq!(actual[16..], digest[16..]);
        }
    }
}
