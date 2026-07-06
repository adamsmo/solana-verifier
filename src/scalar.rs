use crate::{
    errors,
    types::{fr_const, Fr, FR_LEN, FR_LIMBS},
};

const LIMBS: usize = FR_LIMBS;

// BN254 scalar field modulus:
// 21888242871839275222246405745257275088548364400416034343698204186575808495617
const MODULUS: [u64; LIMBS] = [
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
const MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

const MODULUS_MINUS_TWO_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xef, 0xff, 0xff, 0xff,
];

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
const ONE_EXPONENT: [u8; 1] = [1];

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[repr(C)]
struct BigModExpParams {
    base: *const u8,
    base_len: u64,
    exponent: *const u8,
    exponent_len: u64,
    modulus: *const u8,
    modulus_len: u64,
}

fn limbs_from_be(bytes: &[u8; FR_LEN]) -> [u64; LIMBS] {
    let mut out = [0u64; LIMBS];
    let mut i = 0;
    while i < LIMBS {
        let offset = (LIMBS - 1 - i) * 8;
        out[i] = u64::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        i += 1;
    }
    out
}

fn fr_from_limbs(limbs: [u64; LIMBS]) -> Fr {
    Fr(limbs)
}

fn is_zero_limbs(value: &[u64; LIMBS]) -> bool {
    value.iter().all(|limb| *limb == 0)
}

fn ge(left: &[u64; LIMBS], right: &[u64; LIMBS]) -> bool {
    let mut i = LIMBS;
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

fn sub_assign(left: &mut [u64; LIMBS], right: &[u64; LIMBS]) {
    let mut borrow = 0u64;
    let mut i = 0;
    while i < LIMBS {
        let (tmp, b1) = left[i].overflowing_sub(right[i]);
        let (tmp, b2) = tmp.overflowing_sub(borrow);
        left[i] = tmp;
        borrow = (b1 as u64) | (b2 as u64);
        i += 1;
    }
}

fn add_limbs(left: &[u64; LIMBS], right: &[u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut out = [0u64; LIMBS];
    let mut carry = 0u128;
    let mut i = 0;
    while i < LIMBS {
        let sum = left[i] as u128 + right[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn add_one_assign(value: &mut [u64; LIMBS]) -> u64 {
    let mut i = 0;
    while i < LIMBS {
        let (out, carry) = value[i].overflowing_add(1);
        value[i] = out;
        if !carry {
            return 0;
        }
        i += 1;
    }
    1
}

fn reduce_limbs(mut value: [u64; LIMBS]) -> [u64; LIMBS] {
    while ge(&value, &MODULUS) {
        sub_assign(&mut value, &MODULUS);
    }
    value
}

pub fn scalar_from_be_mod_order(bytes: [u8; FR_LEN]) -> Fr {
    fr_from_limbs(reduce_limbs(limbs_from_be(&bytes)))
}

fn normalized_limbs(value: &Fr) -> [u64; LIMBS] {
    reduce_limbs(value.0)
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn double_mod(value: &mut [u64; LIMBS]) {
    let mut carry = 0u64;
    let mut i = 0;
    while i < LIMBS {
        let next_carry = value[i] >> 63;
        value[i] = (value[i] << 1) | carry;
        carry = next_carry;
        i += 1;
    }
    if carry != 0 || ge(value, &MODULUS) {
        sub_assign(value, &MODULUS);
    }
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn add_bit_mod(value: &mut [u64; LIMBS], bit: u64) {
    if bit == 0 {
        return;
    }

    if add_one_assign(value) != 0 || ge(value, &MODULUS) {
        sub_assign(value, &MODULUS);
    }
}

fn mul_limbs(left: &[u64; LIMBS], right: &[u64; LIMBS]) -> [u64; LIMBS * 2] {
    let mut product = [0u64; LIMBS * 2];
    let mut i = 0;
    while i < LIMBS {
        let mut carry = 0u128;
        let mut j = 0;
        while j < LIMBS {
            let idx = i + j;
            let value = product[idx] as u128 + (left[i] as u128) * (right[j] as u128) + carry;
            product[idx] = value as u64;
            carry = value >> 64;
            j += 1;
        }

        let mut idx = i + LIMBS;
        let mut carry_u64 = carry as u64;
        while carry_u64 != 0 {
            let (value, overflow) = product[idx].overflowing_add(carry_u64);
            product[idx] = value;
            carry_u64 = overflow as u64;
            idx += 1;
        }

        i += 1;
    }
    product
}

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn product_to_be(product: &[u64; LIMBS * 2]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < LIMBS * 2 {
        let offset = (LIMBS * 2 - 1 - i) * 8;
        out[offset..offset + 8].copy_from_slice(&product[i].to_be_bytes());
        i += 1;
    }
    out
}

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn big_mod_exp(base: &[u8], exponent: &[u8], modulus: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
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

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn reduce_product(product: &[u64; LIMBS * 2]) -> [u64; LIMBS] {
    limbs_from_be(&big_mod_exp(
        &product_to_be(product),
        &ONE_EXPONENT,
        &MODULUS_BE,
    ))
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn reduce_product(product: &[u64; LIMBS * 2]) -> [u64; LIMBS] {
    let mut acc = [0u64; LIMBS];
    let mut limb_idx = LIMBS * 2;
    while limb_idx > 0 {
        limb_idx -= 1;
        let limb = product[limb_idx];
        let mut bit_idx = 64;
        while bit_idx > 0 {
            bit_idx -= 1;
            double_mod(&mut acc);
            add_bit_mod(&mut acc, (limb >> bit_idx) & 1);
        }
    }
    acc
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn scalar_pow_be(base: &Fr, exponent: &[u8; 32]) -> Fr {
    let mut acc = scalar_one();
    let base = fr_from_limbs(normalized_limbs(base));
    for byte in exponent {
        let mut bit = 8;
        while bit > 0 {
            bit -= 1;
            acc = scalar_mul(&acc, &acc);
            if ((byte >> bit) & 1) == 1 {
                acc = scalar_mul(&acc, &base);
            }
        }
    }
    acc
}

pub fn scalar_zero() -> Fr {
    fr_const(0)
}

pub fn scalar_one() -> Fr {
    fr_const(1)
}

pub fn scalar_is_zero(value: &Fr) -> bool {
    is_zero_limbs(&normalized_limbs(value))
}

pub fn scalar_add(left: &Fr, right: &Fr) -> Fr {
    let left = normalized_limbs(left);
    let right = normalized_limbs(right);
    let (mut out, carry) = add_limbs(&left, &right);
    if carry != 0 || ge(&out, &MODULUS) {
        sub_assign(&mut out, &MODULUS);
    }
    fr_from_limbs(out)
}

pub fn scalar_sub(left: &Fr, right: &Fr) -> Fr {
    let mut left = normalized_limbs(left);
    let right = normalized_limbs(right);
    if ge(&left, &right) {
        sub_assign(&mut left, &right);
        fr_from_limbs(left)
    } else {
        let (mut out, _) = add_limbs(&left, &MODULUS);
        sub_assign(&mut out, &right);
        fr_from_limbs(out)
    }
}

pub fn scalar_mul(left: &Fr, right: &Fr) -> Fr {
    let left = normalized_limbs(left);
    let right = normalized_limbs(right);
    fr_from_limbs(reduce_product(&mul_limbs(&left, &right)))
}

pub fn scalar_neg(value: &Fr) -> Fr {
    let value = normalized_limbs(value);
    if is_zero_limbs(&value) {
        scalar_zero()
    } else {
        let mut out = MODULUS;
        sub_assign(&mut out, &value);
        fr_from_limbs(out)
    }
}

pub fn scalar_inverse(value: &Fr) -> Result<Fr, u32> {
    let value = fr_from_limbs(normalized_limbs(value));
    if is_zero_limbs(&value.0) {
        return Err(errors::SCALAR_INVERSION_FAILED);
    }

    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        let value_bytes = value.to_be_bytes();
        Ok(scalar_from_be_mod_order(big_mod_exp(
            &value_bytes,
            &MODULUS_MINUS_TWO_BE,
            &MODULUS_BE,
        )))
    }

    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        Ok(scalar_pow_be(&value, &MODULUS_MINUS_TWO_BE))
    }
}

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
        power = scalar_mul(&power, &power);
        exponent >>= 1;
    }
    acc
}

pub fn scalar_sub_u64(left: &Fr, right: u64) -> Fr {
    scalar_sub(left, &fr_const(right))
}
