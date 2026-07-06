use alloc::vec::Vec;

use crate::{
    constants::G1_GENERATOR,
    curve::{g1_add, g1_mul},
    errors,
    parse::{CommitmentEvals, KzgMsmPairingInput},
    poly::{batch_inverses, lagrange_evaluation},
    scalar::{
        scalar_add, scalar_is_zero, scalar_mul, scalar_neg, scalar_one, scalar_sub, scalar_zero,
    },
    types::{Fr, G1},
};

fn add_scaled(acc: Option<G1>, point: &G1, scalar: &Fr) -> Result<Option<G1>, u32> {
    if scalar_is_zero(scalar) {
        return Ok(acc);
    }

    let term = g1_mul(point, scalar)?;
    match acc {
        Some(current) => Ok(Some(g1_add(&current, &term)?)),
        None => Ok(Some(term)),
    }
}

fn compute_q_comms_and_eval_set(
    x1_powers: &[Fr],
    commitments_for_set: &[CommitmentEvals],
    point_count: usize,
) -> Result<(Option<G1>, Vec<Fr>), u32> {
    if commitments_for_set.len() > x1_powers.len() {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut q_comms = None;
    let mut eval_set = alloc::vec![scalar_zero(); point_count];
    for i in 0..commitments_for_set.len() {
        let x1_power = x1_powers[i];
        let entry = &commitments_for_set[i];
        if entry.evals.len() != point_count {
            return Err(errors::MALFORMED_INPUT);
        }

        q_comms = add_scaled(q_comms, &entry.commitment, &x1_power)?;
        for (acc, eval) in eval_set.iter_mut().zip(entry.evals.iter()) {
            *acc = scalar_add(acc, &scalar_mul(eval, &x1_power));
        }
    }

    Ok((q_comms, eval_set))
}

fn compute_q_evals_and_final_comm(input: &KzgMsmPairingInput) -> Result<(G1, Vec<Vec<Fr>>), u32> {
    if input.x4_powers.len() != input.commitment_map.len() + 1
        || input.point_sets.len() != input.commitment_map.len()
    {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut final_comm = None;
    let mut q_eval_sets = Vec::with_capacity(input.commitment_map.len());
    for set_idx in 0..input.commitment_map.len() {
        let point_count = input.point_sets[set_idx].len();
        let (q_comms, eval_set) = compute_q_comms_and_eval_set(
            &input.x1_powers,
            &input.commitment_map[set_idx],
            point_count,
        )?;

        if let Some(q_comms) = q_comms {
            final_comm = add_scaled(final_comm, &q_comms, &input.x4_powers[set_idx])?;
        }
        q_eval_sets.push(eval_set);
    }

    let last_x4_power = input
        .x4_powers
        .last()
        .copied()
        .ok_or(errors::MALFORMED_INPUT)?;
    final_comm = add_scaled(final_comm, &input.f_commitment, &last_x4_power)?;
    final_comm
        .ok_or(errors::MALFORMED_INPUT)
        .map(|comm| (comm, q_eval_sets))
}

fn compute_f_eval(
    point_sets: &[Vec<Fr>],
    q_eval_sets: &[Vec<Fr>],
    x2: Fr,
    x3: Fr,
    proof_x3_q_evals: &[Fr],
) -> Result<Fr, u32> {
    if point_sets.len() != q_eval_sets.len() || point_sets.len() != proof_x3_q_evals.len() {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut data = Vec::with_capacity(point_sets.len());
    for i in 0..point_sets.len() {
        if point_sets[i].len() != q_eval_sets[i].len() {
            return Err(errors::MALFORMED_INPUT);
        }

        let r_eval = lagrange_evaluation(&point_sets[i], &q_eval_sets[i], x3)?;
        let mut denom = scalar_one();
        for point in &point_sets[i] {
            denom = scalar_mul(&denom, &scalar_sub(&x3, point));
        }
        data.push((r_eval, denom, proof_x3_q_evals[i]));
    }

    let denominators: Vec<Fr> = data.iter().map(|(_, denom, _)| *denom).collect();
    let inverted_denominators = batch_inverses(&denominators)?;

    let mut acc = scalar_zero();
    for i in (0..data.len()).rev() {
        let (r_eval, _, proof_q_eval) = data[i];
        let evaluation = scalar_mul(
            &scalar_sub(&proof_q_eval, &r_eval),
            &inverted_denominators[i],
        );
        acc = scalar_add(&scalar_mul(&acc, &x2), &evaluation);
    }
    Ok(acc)
}

fn compute_v(f_eval: Fr, x4_powers: &[Fr], proof_x3_q_evals: &[Fr]) -> Result<Fr, u32> {
    if x4_powers.len() != proof_x3_q_evals.len() + 1 {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut acc = scalar_zero();
    for i in 0..proof_x3_q_evals.len() {
        acc = scalar_add(&acc, &scalar_mul(&x4_powers[i], &proof_x3_q_evals[i]));
    }
    Ok(scalar_add(
        &acc,
        &scalar_mul(x4_powers.last().ok_or(errors::MALFORMED_INPUT)?, &f_eval),
    ))
}

pub fn compute_kzg_msm(input: &KzgMsmPairingInput) -> Result<G1, u32> {
    let (final_comm, q_eval_sets) = compute_q_evals_and_final_comm(input)?;
    let f_eval = compute_f_eval(
        &input.point_sets,
        &q_eval_sets,
        input.x2,
        input.x3,
        &input.proof_x3_q_evals,
    )?;
    let v = compute_v(f_eval, &input.x4_powers, &input.proof_x3_q_evals)?;

    let mut right = Some(final_comm);
    right = add_scaled(right, &G1_GENERATOR, &scalar_neg(&v))?;
    right = add_scaled(right, &input.pi_commitment, &input.x3)?;
    right.ok_or(errors::MALFORMED_INPUT)
}
