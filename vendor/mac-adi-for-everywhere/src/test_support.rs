//! Generated calculation fixtures; no Apple state file or account credentials.
use crate::algorithms::provisioning_session::ProvisionedState;
use crate::portable::Runtime;
use adi::proxy::ADIResult;
use sha2::{Digest, Sha256};

pub(crate) struct FixedRuntime(pub u64);
impl Runtime for FixedRuntime {
    fn unix_seconds(&self) -> ADIResult<u64> {
        Ok(self.0)
    }
    fn fill_random(&self, bytes: &mut [u8]) -> ADIResult<()> {
        bytes.fill(1);
        Ok(())
    }
}

pub(crate) fn modern_state(account: i64) -> ProvisionedState {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../tests/vectors/record-otp-vectors.json")).unwrap();
    let vector = &report["vectors"][0];
    let input = hex::decode(vector["input"].as_str().unwrap()).unwrap();
    let seed = hex::decode(vector["decoded_seed"].as_str().unwrap()).unwrap();
    account_state(account, &seed, &input[36..436], &input[436..])
}

pub(crate) fn account_state(
    account: i64,
    seed: &[u8],
    payload: &[u8],
    mid: &[u8],
) -> ProvisionedState {
    let mut bytes = b"ADIRUST\0".to_vec();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&account.to_be_bytes());
    bytes.extend_from_slice(&crate::algorithms::provisioning_setup::flags(account).to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(seed);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(mid);
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest(&bytes));
    ProvisionedState::from_bytes(&bytes).unwrap()
}

pub(crate) fn spim() -> Vec<u8> {
    // Generated invertible parameters from native start-message vector zero.
    let mut payload =
        hex::decode(include_str!("../tests/vectors/generated-start-payload.hex").trim()).unwrap();
    crate::algorithms::block_cipher::encrypt_cbc_blocks(
        &hex::decode("5b9c0d2343a4f2a1a128e10d95faa90a")
            .unwrap()
            .try_into()
            .unwrap(),
        &hex::decode("dc8eb099f5e55f7c317d1dbf37c7016a")
            .unwrap()
            .try_into()
            .unwrap(),
        &mut payload,
    )
    .unwrap();
    let mut bytes = 4u32.to_be_bytes().to_vec();
    bytes.extend_from_slice(&240u32.to_be_bytes());
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&52u32.to_be_bytes());
    bytes.extend_from_slice(&4u32.to_be_bytes());
    bytes.extend_from_slice(&[1; 52]);
    let tag = crate::algorithms::provisioning_integrity::tag(&bytes[4..]);
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(&[1; 3]);
    assert_eq!(bytes.len(), 347);
    bytes
}

/// Deterministic xorshift32 inputs for differential tests.
pub(crate) struct XorShift(pub u32);

impl XorShift {
    pub(crate) fn next_u32(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next_u32() as u8)
    }
}

/// Multiply in AES's GF(2^8), straight from FIPS 197 section 4.2.
pub(crate) fn gf_multiply(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0;
    for _ in 0..8 {
        result ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    result
}

/// FIPS 197 section 5.2 key expansion, built from the field definitions alone
/// so it stays independent of the RustCrypto rounds that the crate reuses.
pub(crate) fn expand_aes128_key(key: [u8; 16]) -> [[u8; 16]; 11] {
    let substitute = |value: u8| {
        let inverse = (1..=u8::MAX)
            .find(|&candidate| gf_multiply(value, candidate) == 1)
            .unwrap_or(0);
        inverse
            ^ inverse.rotate_left(1)
            ^ inverse.rotate_left(2)
            ^ inverse.rotate_left(3)
            ^ inverse.rotate_left(4)
            ^ 0x63
    };
    let mut words = [[0; 4]; 44];
    for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
        word.copy_from_slice(bytes);
    }
    let mut round_constant = 1;
    for i in 4..44 {
        let mut previous = words[i - 1];
        if i % 4 == 0 {
            previous = [
                substitute(previous[1]) ^ round_constant,
                substitute(previous[2]),
                substitute(previous[3]),
                substitute(previous[0]),
            ];
            round_constant = gf_multiply(round_constant, 2);
        }
        words[i] = std::array::from_fn(|j| words[i - 4][j] ^ previous[j]);
    }
    std::array::from_fn(|round| std::array::from_fn(|i| words[4 * round + i / 4][i % 4]))
}
