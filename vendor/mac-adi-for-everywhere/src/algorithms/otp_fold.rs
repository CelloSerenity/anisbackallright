//! Bespoke folds of the record seed and payload; their words only feed masks that cancel.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFold {
    pub feedback: u32,
    pub accumulators: [u32; 5],
    /// Input to the second fold in the last iteration, before adding its index.
    pub last_input: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadFold {
    pub feedback: u32,
    pub accumulators: [u32; 3],
}

// Nothing published matches these: the offsets are multiples of one constant
// (0x394d798d or 0x2e371024), the bias repeats the last offset, and `fold`
// isn't even injective (0xffff and 0x10000 collide).
fn fold(value: u32) -> u32 {
    let reduced = value.wrapping_sub(value >> 16);
    reduced.wrapping_add(reduced >> 8)
}

fn accumulate<const N: usize>(
    input: &[u8],
    multiplier: u32,
    mut feedback: u32,
    bias: u32,
    offsets: [u32; N],
) -> (u32, [u32; N], u32) {
    let mut accumulators = [0; N];
    let mut last_input = 0;
    for (index, byte) in input.iter().enumerate() {
        let product = u32::from(*byte).wrapping_mul(multiplier);
        let first = fold((product ^ feedback).wrapping_add(index as u32));
        last_input = product ^ first.wrapping_add(bias);
        let second = fold(last_input.wrapping_add(index as u32));
        feedback = second.wrapping_add(bias);
        for (accumulator, offset) in accumulators.iter_mut().zip(offsets) {
            *accumulator ^= first.wrapping_add(offset) ^ second.wrapping_add(offset);
        }
    }
    (feedback, accumulators, last_input)
}

/// Fold the decoded record field at native 100231010..1002314fc.
pub fn record(input: &[u8; 32]) -> RecordFold {
    let (feedback, accumulators, last_input) = accumulate(
        input,
        0x5567_59cb,
        0x4c3e_5d92,
        0xe535_e634,
        [0, 0x394d_798d, 0xabe8_6ca7, 0x729a_f31a, 0xe535_e634],
    );
    RecordFold {
        feedback,
        accumulators,
        last_input,
    }
}

/// Fold the transformed payload at native 10023f86c..10023f9c0.
pub fn payload(input: &[u8; 400]) -> PayloadFold {
    let (feedback, accumulators, _) = accumulate(
        input,
        0x2537_b59b,
        0x9c23_0ba4,
        0x5c6e_2048,
        [0, 0x2e37_1024, 0x5c6e_2048],
    );
    PayloadFold {
        feedback,
        accumulators,
    }
}

fn add_shift(value: u32, shift: u32) -> u32 {
    value.wrapping_add(value >> shift)
}

fn sub_shift(value: u32, shift: u32) -> u32 {
    value.wrapping_sub(value >> shift)
}

/// Finish and combine the two folds into five intermediate words.
///
/// Word order is the first sum, second sum, OR combination, XOR combination,
/// and remaining record word. The first three have their native XOR storage
/// masks removed. These words still require subsequent OTP processing.
pub fn combine(record: RecordFold, payload: PayloadFold) -> [u32; 5] {
    let last = fold(record.last_input.wrapping_add(31));
    let mut r = [0u32; 15];
    r[0] = sub_shift(add_shift(last.wrapping_add(0x2dc2_7800), 9), 1);
    r[1] = sub_shift(add_shift(r[0].wrapping_add(0x65b6_9bd5), 15), 2);
    r[2] = sub_shift(sub_shift(r[1] ^ 0x4232_a873, 9), 7);
    r[3] = add_shift(add_shift(r[2].wrapping_add(0xc22c_66f1), 12), 6);
    r[4] = add_shift(sub_shift(r[3] ^ 0xb7ab_1021, 9), 1);
    r[5] = sub_shift(sub_shift(r[4].wrapping_add(0xfb7c_dbcb), 9), 3);
    r[6] = add_shift(add_shift(r[5].wrapping_add(0xbf54_fb83), 8), 1);
    r[7] = add_shift(sub_shift(r[6].wrapping_add(0xbd01_7f0c), 10), 1);
    r[8] = add_shift(sub_shift(r[7] ^ 0xb762_6262, 14), 5);
    r[9] = add_shift(add_shift(r[8].wrapping_add(0xba90_d715), 8), 3);
    r[10] = add_shift(sub_shift(r[9] ^ 0xf391_2bd0, 15), 2);
    r[11] = sub_shift(sub_shift(r[10].wrapping_add(0x3ad4_6d53), 13), 5);
    r[12] = sub_shift(sub_shift(r[11].wrapping_add(0xd903_8a90), 14), 8);
    r[13] = sub_shift(sub_shift(r[12] ^ 0x7963_e5c2, 10), 6);
    r[14] = sub_shift(sub_shift(r[13].wrapping_add(0x87f1_f65e), 13), 7);
    let finished_record = [
        record.accumulators[0] ^ r[0] ^ r[5] ^ r[10] ^ 0xcf29_97a0,
        record.accumulators[1] ^ r[1] ^ r[6] ^ r[11] ^ 0x51be_bb1d,
        record.accumulators[2] ^ r[3] ^ r[8] ^ r[13] ^ 0xb915_be3e,
        record.accumulators[3] ^ r[2] ^ r[7] ^ r[12] ^ 0xccee_c69f,
        record.accumulators[4] ^ r[4] ^ r[9] ^ (r[14] ^ 0x73).wrapping_add(0x80) ^ 0x4b21_2311,
    ];
    let last = payload.feedback.wrapping_sub(0x5c6e_2048);
    let mut p = [0u32; 9];
    p[0] = add_shift(add_shift(last.wrapping_add(0x6938_2b89), 12), 3);
    p[1] = sub_shift(sub_shift(p[0] ^ 0x3174_3175, 9), 5);
    p[2] = sub_shift(sub_shift(p[1] ^ 0xed31_cf4f, 8), 2);
    p[3] = add_shift(sub_shift(p[2] ^ 0x3276_b8d1, 11), 7);
    p[4] = add_shift(sub_shift(p[3].wrapping_add(0x08e9_c412), 12), 7);
    p[5] = add_shift(add_shift(p[4].wrapping_add(0x848f_25ec), 8), 7);
    p[6] = sub_shift(add_shift(p[5].wrapping_add(0xe526_f686), 12), 5);
    p[7] = sub_shift(add_shift(p[6] ^ 0x589c_83a1, 13), 4);
    p[8] = add_shift(add_shift(p[7] ^ 0xf1d3_8196, 8), 4);
    let finished_payload = [
        payload.accumulators[0] ^ p[0] ^ p[3] ^ p[6] ^ 0xcf29_97a0,
        payload.accumulators[1] ^ p[1] ^ p[4] ^ p[7] ^ 0x51be_bb1d,
        payload.accumulators[2] ^ p[2] ^ p[5] ^ p[8] ^ 0xccee_c69f,
    ];
    [
        finished_record[0].wrapping_add(finished_payload[0]),
        finished_record[1].wrapping_add(finished_payload[1]),
        finished_record[3] | finished_payload[2],
        finished_record[2] ^ finished_payload[0],
        finished_record[4],
    ]
}
