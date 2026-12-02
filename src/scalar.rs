use ark_bn254::FrConfig;
use ark_ff::{AdditiveGroup, BigInt, Field, MontConfig};

use crate::{
    errors,
    types::{Fr, FR_LEN},
};

// count of 64 bits limbs in a field element of 254 bits (stored in 256 bits)
const U64_LIMB_COUNT: usize = 4;
// count of 32 bits limbs in a field element of 254 bits (stored in 256 bits)
const U32_LIMB_COUNT: usize = U64_LIMB_COUNT * 2;
// mask to get the low 32 bits of a 64 bits limb
const LOW_32_BITS_MASK: u64 = 0xffff_ffff;

// We are in scalar field Fr, prime r of field Fr is called the field MODULUS.
const MODULUS_64: [u64; U64_LIMB_COUNT] = <FrConfig as MontConfig<U64_LIMB_COUNT>>::MODULUS.0;
// R2_64 is the Montgomery constant: R^2 mod MODULUS => R^2 mod r
const R2_64: [u64; U64_LIMB_COUNT] = <FrConfig as MontConfig<U64_LIMB_COUNT>>::R2.0;
const ONE_64: [u64; U64_LIMB_COUNT] = [1, 0, 0, 0];
// GENERAL EXPLANATION of ::INV :
// In general, the negative modular inverse of x modulo 2^64 is a value a where:
//     a * x = -1 mod 2^64.
// Here x is the field MODULUS, so Ark's INV is chosen for MODULUS.
// So for a = MODULUS::INV, we get: a * MODULUS = -1 mod 2^64.
//
// If MODULUS is written as 4 little-endian u64 limbs, the full value is:
// limb0 + limb1 * 2^64 + limb2 * 2^128 + limb3 * 2^192.
//
// Taking MODULUS modulo 2^64 effectively gives us the least significant 64 bits,
// which is limb0. So INV is chosen so that:
// INV * limb0 = -1 mod 2^64.
//
//
// DEFINITION: This is precomputed constant r' = -r^-1 mod 2^64, where r is the Fr modulus.
// Full Montgomery form uses R = 2^256 (and we have r' = -r^-1 mod R) but reduction works one u64 limb at a time so we use mod 2^64.
//
// NOTE: even though the mask gives us the low 32 bits of the 64-bit INV value,
// we still keep it in u64 so that later 32x32 products fit in u64.
const MONT_INV_LOW_32_BITS: u64 = <FrConfig as MontConfig<U64_LIMB_COUNT>>::INV & LOW_32_BITS_MASK;

const fn split_into_half_limbs(limbs: &[u64; U64_LIMB_COUNT]) -> [u64; U32_LIMB_COUNT] {
    let mut out = [0u64; U32_LIMB_COUNT];
    let mut i = 0;
    while i < U64_LIMB_COUNT {
        out[2 * i] = limbs[i] & LOW_32_BITS_MASK;
        out[2 * i + 1] = limbs[i] >> 32;
        i += 1;
    }
    out
}

const MODULUS_32: [u64; U32_LIMB_COUNT] = split_into_half_limbs(&MODULUS_64);

fn ge(left: &[u64; U64_LIMB_COUNT], right: &[u64; U64_LIMB_COUNT]) -> bool {
    let mut i = U64_LIMB_COUNT;
    while i > 0 {
        i -= 1;
        if left[i] > right[i] {
            return true;
        }
        if left[i] < right[i] {
            return false;
        }
    }
    true
}

fn sub_assign(left: &mut [u64; U64_LIMB_COUNT], right: &[u64; U64_LIMB_COUNT]) {
    let mut borrow = 0u64;
    let mut i = 0;
    while i < U64_LIMB_COUNT {
        let (tmp, b1) = left[i].overflowing_sub(right[i]);
        let (tmp, b2) = tmp.overflowing_sub(borrow);
        left[i] = tmp;
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
}

// Montgomery multiplication (CIOS) on 32-bit half-limbs: every product is a
// native 32x32->64 SBF multiply, avoiding the u128 emulation (__multi3) that
// makes ark's own mul cost as much as the sol_big_mod_exp syscall (~2.1K CU).
// Measured ~1.4K CU per call inside the SVM; manual unrolling and LTO were
// tried and changed nothing, so this is kept in its readable form.
// Inputs are Montgomery-form limbs < r; output is Montgomery-form, < r.
fn mont_mul(left: &[u64; U64_LIMB_COUNT], right: &[u64; U64_LIMB_COUNT]) -> [u64; U64_LIMB_COUNT] {
    let a = split_into_half_limbs(left);
    let b = split_into_half_limbs(right);
    let n = MODULUS_32;

    // t holds 32-bit values in u64 slots; products + carries never overflow u64.
    let mut t = [0u64; U32_LIMB_COUNT];
    let mut t_hi = 0u64;
    let mut t_top;
    for i in 0..U32_LIMB_COUNT {
        let ai = a[i];
        let mut carry = 0u64;
        for j in 0..U32_LIMB_COUNT {
            let tmp = t[j] + ai * b[j] + carry;
            t[j] = tmp & LOW_32_BITS_MASK;
            carry = tmp >> 32;
        }
        let tmp = t_hi + carry;
        t_hi = tmp & LOW_32_BITS_MASK;
        t_top = tmp >> 32;

        let m = t[0].wrapping_mul(MONT_INV_LOW_32_BITS) & LOW_32_BITS_MASK;
        let tmp = t[0] + m * n[0];
        let mut carry = tmp >> 32;
        for j in 1..U32_LIMB_COUNT {
            let tmp = t[j] + m * n[j] + carry;
            t[j - 1] = tmp & LOW_32_BITS_MASK;
            carry = tmp >> 32;
        }
        let tmp = t_hi + carry;
        t[U32_LIMB_COUNT - 1] = tmp & LOW_32_BITS_MASK;
        t_hi = t_top + (tmp >> 32);
    }

    let mut out = [
        t[0] | (t[1] << 32),
        t[2] | (t[3] << 32),
        t[4] | (t[5] << 32),
        t[6] | (t[7] << 32),
    ];
    if t_hi != 0 || ge(&out, &MODULUS_64) {
        sub_assign(&mut out, &MODULUS_64);
    }
    out
}

fn limbs_from_be(bytes: &[u8; FR_LEN]) -> [u64; U64_LIMB_COUNT] {
    let mut out = [0u64; U64_LIMB_COUNT];
    let mut i = 0;
    while i < U64_LIMB_COUNT {
        let offset = (U64_LIMB_COUNT - 1 - i) * 8;
        let mut limb_bytes = [0u8; 8];
        limb_bytes.copy_from_slice(&bytes[offset..offset + 8]);
        out[i] = u64::from_be_bytes(limb_bytes);
        i += 1;
    }
    out
}

// BN254 scalar field modulus:
// 21888242871839275222246405745257275088548364400416034343698204186575808495617
#[cfg(target_os = "solana")]
const MODULUS_BE: [u8; FR_LEN] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

#[cfg(target_os = "solana")]
const MODULUS_MINUS_TWO_BE: [u8; FR_LEN] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xef, 0xff, 0xff, 0xff,
];

#[cfg(target_os = "solana")]
#[repr(C)]
struct BigModExpParams {
    base: *const u8,
    base_len: u64,
    exponent: *const u8,
    exponent_len: u64,
    modulus: *const u8,
    modulus_len: u64,
}

#[cfg(target_os = "solana")]
fn big_mod_exp(base: &[u8], exponent: &[u8], modulus: &[u8]) -> [u8; FR_LEN] {
    let mut out = [0u8; FR_LEN];
    let params = BigModExpParams {
        base: base.as_ptr(),
        base_len: base.len() as u64,
        exponent: exponent.as_ptr(),
        exponent_len: exponent.len() as u64,
        modulus: modulus.as_ptr(),
        modulus_len: modulus.len() as u64,
    };
    unsafe {
        pinocchio::syscalls::sol_big_mod_exp(&params as *const _ as *const u8, out.as_mut_ptr());
    }
    out
}

pub fn scalar_from_be_mod_order(bytes: [u8; FR_LEN]) -> Fr {
    let mut limbs = limbs_from_be(&bytes);
    // A 256-bit value is < 6r, so a few subtractions reduce it.
    while ge(&limbs, &MODULUS_64) {
        sub_assign(&mut limbs, &MODULUS_64);
    }
    // Multiplying by R^2 converts the canonical value into Montgomery form.
    Fr::new_unchecked(BigInt::new(mont_mul(&limbs, &R2_64)))
}

// Convert from Montgomery form (Fr is in Montgomery form) to canonical form to get bytes
pub fn scalar_to_be_bytes(value: &Fr) -> [u8; FR_LEN] {
    // Multiplying by 1 performs the Montgomery reduction back to canonical form.
    let limbs = mont_mul(&value.0 .0, &ONE_64);
    let mut out = [0u8; FR_LEN];
    let mut i = 0;
    while i < U64_LIMB_COUNT {
        let offset = (U64_LIMB_COUNT - 1 - i) * 8;
        out[offset..offset + 8].copy_from_slice(&limbs[i].to_be_bytes());
        i += 1;
    }
    out
}

pub fn scalar_zero() -> Fr {
    Fr::ZERO
}

pub fn scalar_one() -> Fr {
    Fr::ONE
}

pub fn scalar_is_zero(value: &Fr) -> bool {
    *value == Fr::ZERO
}

pub fn scalar_add(left: &Fr, right: &Fr) -> Fr {
    *left + *right
}

pub fn scalar_sub(left: &Fr, right: &Fr) -> Fr {
    *left - *right
}

pub fn scalar_mul(left: &Fr, right: &Fr) -> Fr {
    Fr::new_unchecked(BigInt::new(mont_mul(&left.0 .0, &right.0 .0)))
}

pub fn scalar_neg(value: &Fr) -> Fr {
    -*value
}

pub fn scalar_inverse(value: &Fr) -> Result<Fr, u32> {
    if scalar_is_zero(value) {
        return Err(errors::SCALAR_INVERSION_FAILED);
    }

    // Fermat inversion via the syscall: all inputs are 32 bytes, so it costs
    // ~612 CU, far below the ~380 field multiplications it would take in-program.
    #[cfg(target_os = "solana")]
    {
        Ok(scalar_from_be_mod_order(big_mod_exp(
            &scalar_to_be_bytes(value),
            &MODULUS_MINUS_TWO_BE,
            &MODULUS_BE,
        )))
    }

    #[cfg(not(target_os = "solana"))]
    {
        value.inverse().ok_or(errors::SCALAR_INVERSION_FAILED)
    }
}

// Kept as the reference implementation for tests: production code uses the
// baked-in VERIFIER_SCALAR_DELTA_POWERS table and incremental accumulation in
// rotate_omegas, both proven against this function.
#[cfg_attr(not(test), allow(dead_code))]
pub fn scalar_pow(base: &Fr, exponent: usize) -> Fr {
    let mut acc = scalar_one();
    for _ in 0..exponent {
        acc = scalar_mul(&acc, base);
    }
    acc
}

pub fn scalar_pow_u64(base: &Fr, mut exponent: u64) -> Fr {
    let mut acc = scalar_one();
    let mut power = *base;
    while exponent > 0 {
        if exponent & 1 == 1 {
            acc = scalar_mul(&acc, &power);
        }
        exponent >>= 1;
        // Only square when another bit remains; the old order paid one wasted
        // squaring after the last bit was consumed.
        if exponent > 0 {
            power = scalar_mul(&power, &power);
        }
    }
    acc
}

pub fn scalar_sub_u64(left: &Fr, right: u64) -> Fr {
    scalar_sub(left, &Fr::from(right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{Field, PrimeField};

    type ArkFr = ark_bn254::Fr;

    // Local copies so the tests do not depend on cfg-gated constants.
    const TEST_MODULUS_BE: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00,
        0x00, 0x01,
    ];
    const TEST_MODULUS_MINUS_TWO_BE: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xef, 0xff,
        0xff, 0xff,
    ];

    fn ark_to_be(value: &ArkFr) -> [u8; FR_LEN] {
        let bytes = ark_ff::BigInteger::to_bytes_be(&value.into_bigint());
        let mut out = [0u8; FR_LEN];
        out[FR_LEN - bytes.len()..].copy_from_slice(&bytes);
        out
    }

    fn next_u64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn sample_bytes() -> alloc::vec::Vec<[u8; FR_LEN]> {
        let mut one = [0u8; FR_LEN];
        one[FR_LEN - 1] = 1;
        let mut modulus_plus_one = TEST_MODULUS_BE;
        modulus_plus_one[FR_LEN - 1] += 1;
        let mut samples = alloc::vec![
            [0u8; FR_LEN],
            one,
            TEST_MODULUS_BE,
            modulus_plus_one,
            TEST_MODULUS_MINUS_TWO_BE,
            [0xffu8; FR_LEN],
        ];
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..8 {
            let mut bytes = [0u8; FR_LEN];
            for chunk in bytes.chunks_exact_mut(8) {
                chunk.copy_from_slice(&next_u64(&mut state).to_be_bytes());
            }
            samples.push(bytes);
        }
        samples
    }

    #[test]
    fn scalar_ops_match_arkworks() {
        let samples = sample_bytes();
        assert_eq!(
            scalar_to_be_bytes(&scalar_zero()),
            ark_to_be(&ArkFr::from(0u64))
        );
        assert_eq!(
            scalar_to_be_bytes(&scalar_one()),
            ark_to_be(&ArkFr::from(1u64))
        );

        for a_bytes in &samples {
            let a = scalar_from_be_mod_order(*a_bytes);
            let ark_a = ArkFr::from_be_bytes_mod_order(a_bytes);
            assert_eq!(scalar_to_be_bytes(&a), ark_to_be(&ark_a), "from_be");
            assert_eq!(scalar_to_be_bytes(&scalar_neg(&a)), ark_to_be(&-ark_a), "neg");
            assert_eq!(scalar_is_zero(&a), ark_a == ArkFr::from(0u64), "is_zero");
            match scalar_inverse(&a) {
                Ok(inverse) => assert_eq!(
                    scalar_to_be_bytes(&inverse),
                    ark_to_be(&ark_a.inverse().expect("ark inverse")),
                    "inverse"
                ),
                Err(_) => assert!(ark_a.inverse().is_none(), "inverse of zero"),
            }
            for exponent in [0usize, 1, 2, 3, 7] {
                assert_eq!(
                    scalar_to_be_bytes(&scalar_pow(&a, exponent)),
                    ark_to_be(&ark_a.pow([exponent as u64])),
                    "pow"
                );
            }
            for exponent in [0u64, 1, 5, 64, 1 << 63, u64::MAX] {
                assert_eq!(
                    scalar_to_be_bytes(&scalar_pow_u64(&a, exponent)),
                    ark_to_be(&ark_a.pow([exponent])),
                    "pow_u64"
                );
            }
            assert_eq!(
                scalar_to_be_bytes(&scalar_sub_u64(&a, 7)),
                ark_to_be(&(ark_a - ArkFr::from(7u64))),
                "sub_u64"
            );

            for b_bytes in &samples {
                let b = scalar_from_be_mod_order(*b_bytes);
                let ark_b = ArkFr::from_be_bytes_mod_order(b_bytes);
                assert_eq!(
                    scalar_to_be_bytes(&scalar_add(&a, &b)),
                    ark_to_be(&(ark_a + ark_b)),
                    "add"
                );
                assert_eq!(
                    scalar_to_be_bytes(&scalar_sub(&a, &b)),
                    ark_to_be(&(ark_a - ark_b)),
                    "sub"
                );
                assert_eq!(
                    scalar_to_be_bytes(&scalar_mul(&a, &b)),
                    ark_to_be(&(ark_a * ark_b)),
                    "mul"
                );
            }
        }
    }
}
