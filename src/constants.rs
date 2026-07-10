use ark_ff::MontFp;

use crate::types::{Fr, G1, G2};

// Representation asymmetry, chosen for where the work happens:
// - Fr is ark_bn254::Fr, which (like all ark prime fields) stores values in
//   Montgomery form: the limbs hold a*R mod r with R = 2^256, not a itself.
//   Scalars are what we compute with constantly, so they stay in that form.
// - G1/G2 stay raw canonical big-endian bytes: we do no curve arithmetic
//   in-program, points only get shuttled into the alt_bn128 syscalls (which
//   expect canonical bytes). Ark curve types would just add Montgomery
//   conversions on both sides of every syscall.

pub const G1_GENERATOR: G1 = G1([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
]);

pub const VERIFIER_N: u64 = 16_384;
pub const VERIFIER_BLINDING_FACTORS: usize = 5;
// Note: Now Fr is ark_bn254::Fr, which stores every value in Montgomery form: the limbs hold a·R mod r (with R = 2²⁵⁶), not a
// Montgomery form is used by ark by default and ark_bn254 uses it for Fr
// MontFp!("99") - produces a Fr value in Montgomery form:
//   computes 99*R mod r at compile time and bakes those limbs in;
pub const VERIFIER_TRANSCRIPT_REPR: Fr = MontFp!("99");
// Only read by tests since the verifier switched to the baked-in powers
// below, but it stays as the source of truth the table is proven against.
#[cfg_attr(not(test), allow(dead_code))]
pub const VERIFIER_SCALAR_DELTA: Fr = MontFp!("7");
// delta^0 .. delta^7 for the permutation argument: base and exponent range are
// both fixed by the circuit, so the powers are baked in instead of recomputed
// per verify. Guarded by tests::delta_powers_table_matches_scalar_pow below,
// which prints the correct MontFp! literals on mismatch — after changing
// VERIFIER_SCALAR_DELTA, regenerate this table from that test's output.
pub const VERIFIER_SCALAR_DELTA_POWERS: [Fr; 8] = [
    MontFp!("1"),
    MontFp!("7"),
    MontFp!("49"),
    MontFp!("343"),
    MontFp!("2401"),
    MontFp!("16807"),
    MontFp!("117649"),
    MontFp!("823543"),
];
pub const VERIFIER_GATE_CONSTANT: Fr = MontFp!("11");
pub const VERIFIER_OMEGA: Fr = MontFp!("5");
pub const VERIFIER_OMEGA_INV: Fr = MontFp!("9");
pub const VERIFIER_BARYCENTRIC_WEIGHT: Fr = MontFp!("13");

pub const VERIFIER_G2: G2 = G2([
    25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51, 53,
    169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194, 24, 0, 222, 239, 18, 31, 30, 118, 66, 106,
    0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146, 246,
    237, 9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49, 51,
    112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91, 18, 200, 94, 165, 219, 140, 109, 235,
    74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204, 1,
    102, 250, 125, 170,
]);

pub const VERIFIER_S_G2: G2 = VERIFIER_G2;

pub const FIXED_MSM_G1_POINTS: [G1; 15] = [
    G1([
        38, 19, 205, 129, 111, 70, 209, 65, 217, 235, 130, 98, 113, 126, 75, 190, 252, 180, 23,
        129, 185, 94, 82, 185, 88, 32, 166, 103, 168, 26, 100, 209, 32, 8, 153, 202, 28, 3, 209,
        42, 244, 133, 39, 60, 23, 164, 44, 221, 58, 29, 198, 103, 79, 88, 120, 84, 168, 34, 184,
        27, 171, 211, 187, 59,
    ]),
    G1([
        39, 104, 105, 216, 51, 148, 109, 75, 141, 145, 85, 204, 66, 100, 164, 245, 33, 107, 140,
        135, 175, 173, 250, 175, 30, 141, 41, 14, 203, 216, 199, 163, 6, 217, 21, 228, 126, 89, 8,
        205, 173, 28, 205, 95, 9, 43, 148, 207, 63, 1, 82, 112, 94, 15, 115, 121, 136, 7, 91, 17,
        11, 230, 54, 88,
    ]),
    G1([
        19, 26, 157, 252, 164, 244, 153, 236, 216, 223, 133, 85, 36, 9, 77, 88, 132, 221, 70, 120,
        9, 87, 162, 218, 33, 61, 167, 28, 92, 113, 39, 242, 16, 87, 220, 46, 99, 195, 155, 178, 83,
        83, 140, 178, 229, 48, 60, 214, 209, 223, 171, 137, 94, 92, 86, 173, 25, 165, 65, 16, 119,
        27, 57, 167,
    ]),
    G1([
        37, 183, 112, 102, 150, 25, 4, 202, 37, 89, 202, 44, 171, 176, 237, 139, 164, 95, 65, 52,
        7, 191, 237, 248, 120, 128, 66, 123, 192, 139, 204, 171, 3, 160, 217, 191, 179, 85, 173,
        251, 210, 80, 82, 72, 74, 122, 208, 88, 181, 203, 60, 141, 126, 190, 172, 28, 65, 7, 91, 3,
        61, 35, 74, 38,
    ]),
    G1([
        39, 122, 29, 33, 142, 204, 122, 62, 162, 108, 236, 114, 180, 108, 79, 19, 184, 182, 89, 79,
        204, 8, 15, 166, 216, 174, 97, 212, 60, 52, 224, 132, 28, 159, 205, 65, 248, 224, 5, 245,
        162, 36, 105, 180, 253, 119, 110, 208, 239, 106, 230, 207, 51, 27, 153, 73, 58, 124, 223,
        105, 179, 203, 67, 139,
    ]),
    G1([
        14, 187, 70, 207, 238, 218, 153, 108, 106, 29, 249, 39, 213, 140, 236, 82, 24, 171, 94, 50,
        75, 186, 141, 26, 166, 235, 82, 107, 79, 4, 107, 6, 44, 78, 45, 203, 254, 103, 39, 118, 82,
        69, 94, 120, 216, 115, 124, 128, 59, 71, 171, 90, 200, 105, 219, 75, 147, 71, 149, 108,
        113, 94, 252, 184,
    ]),
    G1([
        26, 89, 252, 182, 61, 124, 137, 16, 164, 149, 172, 74, 31, 117, 186, 71, 230, 206, 36, 29,
        222, 166, 104, 216, 54, 156, 238, 255, 141, 254, 167, 219, 29, 19, 65, 22, 45, 128, 166,
        208, 218, 162, 219, 225, 244, 53, 232, 55, 144, 112, 122, 216, 45, 89, 166, 6, 61, 10, 242,
        14, 96, 170, 56, 225,
    ]),
    G1([
        15, 11, 111, 179, 212, 10, 42, 135, 226, 169, 196, 65, 167, 189, 78, 70, 35, 254, 131, 152,
        211, 97, 145, 235, 52, 149, 44, 64, 153, 252, 24, 240, 29, 19, 30, 220, 76, 57, 144, 160,
        167, 195, 46, 162, 95, 234, 166, 130, 212, 55, 178, 98, 47, 115, 20, 160, 171, 4, 39, 235,
        253, 242, 251, 147,
    ]),
    G1([
        9, 224, 45, 72, 192, 92, 180, 190, 241, 11, 187, 94, 126, 29, 60, 20, 50, 112, 248, 115,
        109, 32, 155, 68, 251, 217, 156, 64, 174, 118, 29, 78, 38, 203, 137, 111, 196, 166, 182,
        48, 5, 173, 136, 146, 232, 214, 236, 149, 242, 189, 45, 25, 173, 64, 59, 74, 179, 52, 73,
        221, 69, 120, 4, 214,
    ]),
    G1([
        25, 197, 209, 183, 223, 17, 37, 242, 70, 70, 200, 231, 172, 144, 104, 156, 108, 213, 147,
        112, 62, 124, 212, 215, 145, 142, 61, 124, 156, 47, 34, 10, 13, 175, 73, 247, 223, 163,
        248, 215, 65, 223, 14, 252, 239, 31, 23, 28, 150, 27, 71, 248, 178, 141, 70, 162, 175, 0,
        190, 133, 200, 182, 231, 19,
    ]),
    G1([
        13, 123, 229, 118, 201, 119, 188, 73, 122, 167, 218, 183, 227, 161, 81, 46, 174, 156, 117,
        177, 179, 173, 23, 51, 81, 159, 116, 14, 168, 24, 21, 202, 9, 129, 186, 134, 18, 148, 85,
        115, 54, 28, 84, 253, 214, 182, 226, 247, 149, 113, 20, 197, 56, 27, 152, 72, 237, 136,
        223, 19, 10, 3, 40, 67,
    ]),
    G1([
        44, 241, 159, 241, 255, 69, 98, 200, 6, 131, 79, 114, 213, 170, 32, 234, 239, 105, 16, 147,
        50, 118, 36, 45, 31, 42, 1, 90, 195, 4, 214, 33, 38, 120, 85, 217, 191, 157, 179, 65, 243,
        84, 14, 237, 20, 103, 49, 100, 180, 163, 132, 215, 252, 187, 126, 24, 193, 242, 166, 148,
        182, 125, 94, 47,
    ]),
    G1([
        18, 59, 66, 156, 182, 245, 179, 35, 162, 227, 96, 237, 94, 71, 74, 100, 33, 47, 50, 192,
        225, 80, 54, 125, 23, 103, 136, 115, 106, 232, 253, 143, 27, 96, 90, 169, 53, 28, 244, 148,
        27, 149, 182, 55, 123, 59, 170, 1, 149, 230, 60, 204, 162, 14, 252, 53, 142, 202, 112, 255,
        136, 220, 195, 196,
    ]),
    G1([
        13, 68, 195, 109, 15, 152, 91, 78, 241, 191, 211, 184, 16, 114, 140, 66, 185, 48, 188, 55,
        24, 70, 105, 6, 228, 10, 233, 73, 88, 30, 129, 211, 37, 56, 249, 62, 64, 200, 49, 75, 68,
        174, 98, 227, 235, 33, 66, 217, 211, 238, 58, 254, 177, 118, 92, 223, 68, 119, 34, 59, 39,
        251, 25, 45,
    ]),
    G1([
        38, 192, 163, 168, 208, 45, 205, 136, 222, 60, 78, 201, 144, 29, 47, 175, 90, 200, 39, 253,
        16, 153, 59, 65, 27, 22, 245, 166, 203, 136, 130, 103, 29, 17, 77, 46, 176, 116, 13, 220,
        146, 13, 209, 94, 9, 68, 189, 52, 193, 98, 128, 170, 220, 194, 246, 184, 131, 115, 202,
        117, 108, 255, 255, 74,
    ]),
];

pub fn verifier_fixed_commitment(index: usize) -> G1 {
    if index < FIXED_MSM_G1_POINTS.len() {
        FIXED_MSM_G1_POINTS[index]
    } else {
        G1_GENERATOR
    }
}

pub fn verifier_permutation_commitment(index: usize) -> G1 {
    FIXED_MSM_G1_POINTS[(index + 7) % FIXED_MSM_G1_POINTS.len()]
}

#[cfg(test)]
mod tests {
    use ark_ff::PrimeField;

    use super::*;
    use crate::scalar::scalar_pow;

    #[test]
    fn delta_powers_table_matches_scalar_pow() {
        for (exponent, table_entry) in VERIFIER_SCALAR_DELTA_POWERS.iter().enumerate() {
            let computed_power = scalar_pow(&VERIFIER_SCALAR_DELTA, exponent);
            assert_eq!(
                *table_entry,
                computed_power,
                "VERIFIER_SCALAR_DELTA_POWERS[{exponent}] is stale; \
                 replace it with MontFp!(\"{}\")",
                computed_power.into_bigint()
            );
        }
    }
}
