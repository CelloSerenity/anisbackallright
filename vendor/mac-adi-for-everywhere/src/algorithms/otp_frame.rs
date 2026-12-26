//! OTP wire framing; the MID is returned separately.

use crate::RawOtp;

impl RawOtp {
    pub fn modern_frame(&self, flags: u32) -> [u8; 28] {
        let mut frame = [0; 28];
        frame[..4].copy_from_slice(&5u32.to_be_bytes());
        frame[4..8].copy_from_slice(&16u32.to_be_bytes());
        frame[8..24].copy_from_slice(self.as_bytes());
        frame[24..].copy_from_slice(&flags.to_be_bytes());
        frame
    }

    pub fn legacy_frame(&self) -> [u8; 24] {
        let mut frame = [0; 24];
        frame[..4].copy_from_slice(&4u32.to_be_bytes());
        frame[4..8].copy_from_slice(&16u32.to_be_bytes());
        frame[8..].copy_from_slice(self.as_bytes());
        frame
    }
}
