use crate::{
    errors,
    scalar::scalar_to_be_bytes,
    types::{Fr, FR_LEN, G1, G1_LEN},
};

pub fn g1_mul(point: &G1, scalar: &Fr) -> Result<G1, u32> {
    let mut input = [0u8; G1_LEN + FR_LEN];
    input[..G1_LEN].copy_from_slice(&point.0);
    input[G1_LEN..].copy_from_slice(&scalar_to_be_bytes(scalar));
    let out = solana_bn254::prelude::alt_bn128_g1_multiplication_be(&input)
        .map_err(|_| errors::G1_MUL_SYSCALL_FAILED)?;

    let mut result = [0u8; G1_LEN];
    result.copy_from_slice(&out);
    Ok(G1(result))
}

pub fn g1_add(left: &G1, right: &G1) -> Result<G1, u32> {
    let mut input = [0u8; G1_LEN * 2];
    input[..G1_LEN].copy_from_slice(&left.0);
    input[G1_LEN..].copy_from_slice(&right.0);
    let out = solana_bn254::prelude::alt_bn128_g1_addition_be(&input)
        .map_err(|_| errors::G1_ADD_SYSCALL_FAILED)?;

    let mut result = [0u8; G1_LEN];
    result.copy_from_slice(&out);
    Ok(G1(result))
}
