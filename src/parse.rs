use alloc::vec::Vec;

use crate::{
    errors,
    scalar::scalar_from_be_mod_order,
    types::{Fr, FR_LEN, G1, G2},
    CHECK_KZG_MSM_PAIRING_TAG,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairingInput {
    pub g1_0: G1,
    pub g2_0: G2,
    pub g1_1: G1,
    pub g2_1: G2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommitmentEvals {
    pub commitment: G1,
    pub evals: Vec<Fr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KzgMsmPairingInput {
    pub x1_powers: Vec<Fr>,
    pub x2: Fr,
    pub x3: Fr,
    pub x4_powers: Vec<Fr>,
    pub f_commitment: G1,
    pub pi_commitment: G1,
    pub proof_x3_q_evals: Vec<Fr>,
    pub commitment_map: Vec<Vec<CommitmentEvals>>,
    pub point_sets: Vec<Vec<Fr>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TranscriptedVerifierInput {
    pub public_inputs: [Fr; 3],
    pub proof: Vec<u8>,
}

fn read_fr_checked(data: &[u8], cur: &mut usize) -> Result<Fr, u32> {
    let end = (*cur).checked_add(FR_LEN).ok_or(errors::MALFORMED_INPUT)?;
    if end > data.len() {
        return Err(errors::MALFORMED_INPUT);
    }
    let mut out = [0u8; FR_LEN];
    out.copy_from_slice(&data[*cur..end]);
    *cur = end;
    Ok(scalar_from_be_mod_order(out))
}

pub(crate) fn parse_transcripted_verifier_instruction(
    data: &[u8],
) -> Result<TranscriptedVerifierInput, u32> {
    if data.len() < 1 + FR_LEN * 3 || data[0] != CHECK_KZG_MSM_PAIRING_TAG {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut cur = 1usize;
    let public_inputs = [
        read_fr_checked(data, &mut cur)?,
        read_fr_checked(data, &mut cur)?,
        read_fr_checked(data, &mut cur)?,
    ];
    if cur == data.len() {
        return Err(errors::MALFORMED_INPUT);
    }
    let proof = data[cur..].to_vec();

    Ok(TranscriptedVerifierInput {
        public_inputs,
        proof,
    })
}
