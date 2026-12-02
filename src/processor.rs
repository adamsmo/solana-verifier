use crate::{
    errors, parse::parse_transcripted_verifier_instruction,
    verifier::verify_transcripted_kzg_msm_pairing, CHECK_KZG_MSM_PAIRING_TAG,
};

#[inline(never)]
fn check_kzg_msm_pairing(instruction_data: &[u8]) -> Result<(), u32> {
    let input = parse_transcripted_verifier_instruction(instruction_data)?;
    verify_transcripted_kzg_msm_pairing(&input)
}

// Measurement-only path: chains `n` data-dependent scalar_muls so the CU delta
// between two `n` values gives the exact per-multiplication cost.
#[cfg(feature = "cu-bench")]
#[inline(never)]
fn bench_scalar_mul(instruction_data: &[u8]) -> Result<(), u32> {
    use crate::scalar::{
        scalar_add, scalar_from_be_mod_order, scalar_is_zero, scalar_mul, scalar_one,
    };

    if instruction_data.len() < 1 + 4 + 32 {
        return Err(errors::MALFORMED_INPUT);
    }
    let mut n_bytes = [0u8; 4];
    n_bytes.copy_from_slice(&instruction_data[1..5]);
    let n = u32::from_le_bytes(n_bytes);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&instruction_data[5..37]);

    let mut acc = scalar_from_be_mod_order(seed);
    let base = scalar_add(&acc, &scalar_one());
    for _ in 0..n {
        acc = scalar_mul(&acc, &base);
    }
    if scalar_is_zero(&acc) {
        Err(errors::MALFORMED_INPUT)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn run(instruction_data: &[u8]) -> Result<(), u32> {
    match instruction_data.first().copied() {
        Some(CHECK_KZG_MSM_PAIRING_TAG) => check_kzg_msm_pairing(instruction_data),
        #[cfg(feature = "cu-bench")]
        Some(crate::BENCH_SCALAR_MUL_TAG) => bench_scalar_mul(instruction_data),
        _ => Err(errors::MALFORMED_INPUT),
    }
}
