use crate::{
    errors, parse::parse_transcripted_verifier_instruction,
    verifier::verify_transcripted_kzg_msm_pairing, CHECK_KZG_MSM_PAIRING_TAG,
};

#[inline(never)]
fn check_kzg_msm_pairing(instruction_data: &[u8]) -> Result<(), u32> {
    let input = parse_transcripted_verifier_instruction(instruction_data)?;
    verify_transcripted_kzg_msm_pairing(&input)
}

#[inline(never)]
pub fn run(instruction_data: &[u8]) -> Result<(), u32> {
    match instruction_data.first().copied() {
        Some(CHECK_KZG_MSM_PAIRING_TAG) => check_kzg_msm_pairing(instruction_data),
        _ => Err(errors::MALFORMED_INPUT),
    }
}
