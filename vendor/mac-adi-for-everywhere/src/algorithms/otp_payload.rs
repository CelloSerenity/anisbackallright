//! Bespoke byte transform of the decrypted OTP payload, and the payload's field layout.

const ORDER: [usize; 384] = [
    386, 274, 100, 116, 385, 277, 187, 114, 0, 339, 89, 301, 229, 174, 231, 165, 71, 142, 180, 364,
    61, 185, 241, 326, 263, 2, 379, 228, 370, 104, 305, 16, 345, 35, 144, 59, 66, 244, 131, 368,
    258, 352, 349, 79, 135, 317, 37, 127, 251, 283, 355, 72, 218, 178, 269, 179, 11, 95, 334, 299,
    117, 24, 146, 34, 377, 318, 315, 112, 203, 388, 197, 220, 215, 351, 4, 140, 192, 130, 154, 73,
    22, 5, 69, 341, 262, 139, 40, 311, 84, 75, 382, 219, 63, 115, 289, 320, 60, 194, 107, 213, 252,
    88, 307, 44, 313, 158, 10, 173, 208, 47, 170, 367, 133, 119, 211, 278, 312, 398, 163, 126, 17,
    265, 293, 204, 314, 286, 206, 62, 256, 105, 255, 282, 181, 287, 201, 300, 329, 288, 94, 264,
    156, 259, 361, 51, 190, 298, 49, 90, 193, 268, 362, 30, 372, 64, 186, 397, 9, 316, 147, 308,
    200, 337, 99, 246, 110, 97, 310, 222, 366, 240, 162, 275, 53, 188, 235, 358, 91, 276, 309, 122,
    393, 166, 106, 101, 68, 113, 42, 357, 164, 76, 102, 171, 381, 124, 227, 247, 383, 134, 297,
    177, 212, 207, 350, 306, 129, 195, 148, 250, 172, 392, 202, 245, 121, 199, 48, 233, 19, 331,
    28, 25, 184, 325, 57, 333, 395, 3, 205, 279, 123, 38, 1, 249, 198, 216, 338, 141, 281, 359,
    273, 224, 236, 387, 182, 125, 380, 369, 15, 143, 169, 346, 149, 26, 81, 226, 360, 223, 132,
    254, 332, 294, 209, 356, 176, 74, 21, 344, 291, 55, 371, 353, 217, 36, 138, 322, 304, 82, 214,
    167, 399, 237, 103, 270, 327, 155, 271, 284, 260, 8, 41, 56, 183, 39, 239, 145, 161, 234, 210,
    118, 335, 280, 221, 31, 266, 196, 373, 175, 374, 302, 43, 93, 160, 33, 18, 248, 136, 27, 159,
    109, 257, 365, 394, 390, 120, 295, 324, 80, 348, 92, 150, 168, 20, 391, 32, 191, 328, 243, 6,
    77, 321, 347, 225, 128, 46, 272, 261, 58, 137, 376, 96, 230, 157, 29, 343, 303, 7, 342, 153,
    98, 86, 285, 384, 12, 323, 70, 87, 152, 378, 242, 396, 232, 363, 296, 151, 52, 375, 83, 267,
    238, 13, 85, 111, 67, 50, 54,
];

// Fields in transform order: output mask 0..16, initial mask 16..32,
// and two XOR key banks 48..208 and 224..384. Native words swap some halves.
// The intervening bytes still participate in the sequential transform.
pub(super) const INITIAL_MASK: usize = 16;
pub(super) const FIRST_KEYS: usize = 48;
pub(super) const SECOND_KEYS: usize = 224;

pub(super) fn field_byte(payload: &[u8; 400], index: usize) -> u8 {
    payload[ORDER[index]]
}

/// Physical source for one byte of the 36 native eight-byte key words.
/// The bitmap preserves which XOR bank occupied each original word half.
pub(super) const fn key_source(word: usize, lane: usize) -> usize {
    let column = (word % 4 + word / 4) % 4;
    let swap = ((0x000c_6c17_6f34_u64 >> word) & 1) as usize;
    let half = (lane / 4) ^ swap;
    let offset = FIRST_KEYS + 16 + 16 * (word / 4) + 4 * column + 3 - lane % 4;
    ORDER[offset + (SECOND_KEYS - FIRST_KEYS) * half]
}

/// The original mapped/direct/direct sources for a native initial-mask byte.
/// Preserve the direct-source order even though their XOR is commutative.
pub(super) const fn mask_sources(index: usize) -> [usize; 3] {
    let byte = 4 * (index / 4) + 3 - index % 4;
    let swap = ((0x01e6_u16 >> index) & 1) as usize;
    [
        ORDER[INITIAL_MASK + byte],
        ORDER[FIRST_KEYS + byte + (SECOND_KEYS - FIRST_KEYS) * swap],
        ORDER[FIRST_KEYS + byte + (SECOND_KEYS - FIRST_KEYS) * (swap ^ 1)],
    ]
}

/// Transform all 400 payload bytes in place, preserving the 15 untouched bytes.
pub fn transform(payload: &mut [u8; 400]) {
    let mut state = [290, 319, 14, 292]
        .into_iter()
        .fold(0u8, |sum, index| sum.wrapping_add(payload[index]));
    payload[108] = payload[108].wrapping_sub(state);
    for index in ORDER {
        let byte = &mut payload[index];
        *byte = match state & 7 {
            0 => byte.wrapping_sub(state),
            1 => byte.wrapping_add(state),
            2 | 3 => *byte ^ state,
            _ => *byte,
        };
        state = (state ^ *byte).wrapping_add(18);
    }
}
