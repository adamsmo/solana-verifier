use alloc::{boxed::Box, vec::Vec};

use crate::{
    constants::{
        verifier_fixed_commitment, verifier_permutation_commitment, VERIFIER_BARYCENTRIC_WEIGHT,
        VERIFIER_BLINDING_FACTORS, VERIFIER_G2, VERIFIER_GATE_CONSTANT, VERIFIER_N, VERIFIER_OMEGA,
        VERIFIER_OMEGA_INV, VERIFIER_SCALAR_DELTA_POWERS, VERIFIER_S_G2, VERIFIER_TRANSCRIPT_REPR,
    },
    curve::{g1_add, g1_mul},
    errors,
    kzg::compute_kzg_msm,
    pairing::pairing_check,
    parse::{CommitmentEvals, KzgMsmPairingInput, PairingInput, TranscriptedVerifierInput},
    poly::{inner_product, lagrange_polynomial_basis, powers, rotate_omega, rotate_omegas},
    scalar::{
        scalar_add, scalar_inverse, scalar_mul, scalar_neg, scalar_one, scalar_pow_u64,
        scalar_sub, scalar_zero,
    },
    transcript::ProofTranscript,
    types::{Fr, G1},
};

/*
  Verifier CU checkpoints:

  Point    Title                                               Cumulative CU    Used CU
  ━━━━━━━  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  ━━━━━━━━━━━━━━━  ━━━━━━━━━━
   1        Proof & Transcript Reconstruction Complete                104,656     104,656
  ───────  ──────────────────────────────────────────────────  ───────────────  ──────────
   2        Scalar Constraints & Vanishing Quotient Complete          395,454     290,798
  ───────  ──────────────────────────────────────────────────  ───────────────  ──────────
   3        Vanishing Commitment Folding Complete                     424,966      29,512
  ───────  ──────────────────────────────────────────────────  ───────────────  ──────────
   4        KZG MSM & Final G1 Negation Complete                      917,401     492,435
  ───────  ──────────────────────────────────────────────────  ───────────────  ──────────
   5        BN254 Pairing & Full Verification Complete                966,748      49,347
*/

struct ParsedVerifierProof {
    advice_commitments: Vec<G1>,
    permutations_committed_a: G1,
    permutations_committed_b: G1,
    vanishing_rand: G1,
    vanishing_splits: Vec<G1>,
    beta: Fr,
    gamma: Fr,
    y: Fr,
    x: Fr,
    x1: Fr,
    x2: Fr,
    x3: Fr,
    x4: Fr,
    advice_evals: Vec<Fr>,
    fixed_evals: Vec<Fr>,
    random_eval: Fr,
    permutation_common: Vec<Fr>,
    permutations_evaluated_a: Vec<Fr>,
    permutations_evaluated_b: Vec<Fr>,
    f_commitment: G1,
    q_eval_on_x3: Vec<Fr>,
    pi_term: G1,
}

fn read_points(transcript: &mut ProofTranscript<'_>, len: usize) -> Result<Vec<G1>, u32> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(transcript.read_point()?);
    }
    Ok(out)
}

fn read_scalars(transcript: &mut ProofTranscript<'_>, len: usize) -> Result<Vec<Fr>, u32> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(transcript.read_scalar()?);
    }
    Ok(out)
}

//TODO preprocessing of proof data
fn parse_verifier_proof(input: &TranscriptedVerifierInput) -> Result<ParsedVerifierProof, u32> {
    let mut transcript = ProofTranscript::construct(&input.proof, VERIFIER_TRANSCRIPT_REPR);
    transcript.common_scalar(Fr::from(3));
    for public_input in input.public_inputs {
        transcript.common_scalar(public_input);
    }

    let advice_commitments = read_points(&mut transcript, 7)?;
    let _theta = transcript.squeeze_challenge();
    let beta = transcript.squeeze_challenge();
    let gamma = transcript.squeeze_challenge();
    let permutations_committed_a = transcript.read_point()?;
    let permutations_committed_b = transcript.read_point()?;
    let vanishing_rand = transcript.read_point()?;
    let y = transcript.squeeze_challenge();
    let vanishing_splits = read_points(&mut transcript, 6)?;
    let x = transcript.squeeze_challenge();
    let advice_evals = read_scalars(&mut transcript, 10)?;
    let fixed_evals = read_scalars(&mut transcript, 16)?;
    let random_eval = transcript.read_scalar()?;
    let permutation_common = read_scalars(&mut transcript, 8)?;
    let permutations_evaluated_a = read_scalars(&mut transcript, 3)?;
    let permutations_evaluated_b = read_scalars(&mut transcript, 2)?;
    let x1 = transcript.squeeze_challenge();
    let x2 = transcript.squeeze_challenge();
    let f_commitment = transcript.read_point()?;
    let x3 = transcript.squeeze_challenge();
    let q_eval_on_x3 = read_scalars(&mut transcript, 3)?;
    let x4 = transcript.squeeze_challenge();
    let pi_term = transcript.read_point()?;
    transcript.finish()?;

    Ok(ParsedVerifierProof {
        advice_commitments,
        permutations_committed_a,
        permutations_committed_b,
        vanishing_rand,
        vanishing_splits,
        beta,
        gamma,
        y,
        x,
        x1,
        x2,
        x3,
        x4,
        advice_evals,
        fixed_evals,
        random_eval,
        permutation_common,
        permutations_evaluated_a,
        permutations_evaluated_b,
        f_commitment,
        q_eval_on_x3,
        pi_term,
    })
}

fn add_all(values: &[Fr]) -> Fr {
    let mut acc = scalar_zero();
    for value in values {
        acc = scalar_add(&acc, value);
    }
    acc
}

fn mul_all(values: &[Fr]) -> Fr {
    let mut acc = scalar_one();
    for value in values {
        acc = scalar_mul(&acc, value);
    }
    acc
}

fn pow5(value: Fr) -> Fr {
    scalar_mul(
        &scalar_mul(&scalar_mul(&scalar_mul(&value, &value), &value), &value),
        &value,
    )
}

fn compute_xn(x: Fr, n: u64) -> Fr {
    scalar_pow_u64(&x, n)
}

fn compute_active_rows(proof: &ParsedVerifierProof, xn: Fr) -> Result<(Fr, Fr, Fr), u32> {
    let rotations = rotate_omegas(
        VERIFIER_OMEGA,
        VERIFIER_OMEGA_INV,
        -((VERIFIER_BLINDING_FACTORS as i32) + 1),
        0,
    );
    let evaluations =
        lagrange_polynomial_basis(proof.x, xn, VERIFIER_BARYCENTRIC_WEIGHT, &rotations)?;
    if evaluations.len() < VERIFIER_BLINDING_FACTORS + 2 {
        return Err(errors::MALFORMED_INPUT);
    }

    let last_evaluation = evaluations[0];
    let rest = &evaluations[1..];
    let evaluation_for_blinding_factors = &rest[..VERIFIER_BLINDING_FACTORS];
    let evaluation_at_0 = *rest.last().ok_or(errors::MALFORMED_INPUT)?;
    let sum = add_all(evaluation_for_blinding_factors);
    let active_rows = scalar_sub(&scalar_one(), &scalar_add(&last_evaluation, &sum));
    Ok((active_rows, last_evaluation, evaluation_at_0))
}

fn compute_instance_eval(
    input: &TranscriptedVerifierInput,
    proof: &ParsedVerifierProof,
    xn: Fr,
) -> Result<Fr, u32> {
    let rotations = rotate_omegas(VERIFIER_OMEGA, VERIFIER_OMEGA_INV, 0, 3);
    let lagrange = lagrange_polynomial_basis(proof.x, xn, VERIFIER_BARYCENTRIC_WEIGHT, &rotations)?;
    if lagrange.len() < input.public_inputs.len() {
        return Err(errors::MALFORMED_INPUT);
    }
    inner_product(&lagrange[..input.public_inputs.len()], &input.public_inputs)
}

//TODO computations on value for vanishing polynomial
fn compute_h_eval(
    input: &TranscriptedVerifierInput,
    proof: &ParsedVerifierProof,
    xn: Fr,
) -> Result<Fr, u32> {
    let a = &proof.advice_evals;
    let f = &proof.fixed_evals;
    let pc = &proof.permutation_common;
    let pa = &proof.permutations_evaluated_a;
    let pb = &proof.permutations_evaluated_b;
    if a.len() != 10 || f.len() != 16 || pc.len() != 8 || pa.len() != 3 || pb.len() != 2 {
        return Err(errors::MALFORMED_INPUT);
    }

    let (active_rows, last_evaluation, evaluation_at_0) = compute_active_rows(proof, xn)?;
    let instance_eval = compute_instance_eval(input, proof, xn)?;
    let one = scalar_one();
    let c = VERIFIER_GATE_CONSTANT;

    let gate_eq1 = add_all(&[
        scalar_mul(&a[0], &f[0]),
        scalar_mul(&a[1], &f[1]),
        scalar_mul(&a[2], &f[2]),
        scalar_mul(&a[3], &f[3]),
        scalar_mul(&a[4], &f[4]),
        scalar_mul(&scalar_mul(&a[0], &a[1]), &f[6]),
        scalar_mul(&scalar_mul(&a[2], &a[3]), &f[7]),
        scalar_mul(&f[5], &a[5]),
        f[8],
        scalar_mul(&pow5(a[0]), &f[9]),
        scalar_mul(&pow5(a[1]), &f[10]),
        scalar_mul(&pow5(a[2]), &f[11]),
        scalar_mul(&pow5(a[3]), &f[12]),
    ]);

    let gate_eq_2_and_3_shared_value = scalar_mul(
        &scalar_mul(&a[7], &c),
        &scalar_mul(&scalar_mul(&a[0], &a[2]), &scalar_mul(&a[1], &a[3])),
    );

    let gate_eq2 = scalar_mul(
        &f[14],
        &scalar_sub(
            &scalar_mul(&a[8], &scalar_add(&one, &gate_eq_2_and_3_shared_value)),
            &scalar_add(
                &a[0],
                &scalar_mul(
                    &a[7],
                    &scalar_sub(
                        &scalar_add(&scalar_mul(&a[0], &a[3]), &scalar_mul(&a[2], &a[1])),
                        &a[0],
                    ),
                ),
            ),
        ),
    );
    let gate_eq3 = scalar_mul(
        &f[14],
        &scalar_sub(
            &scalar_mul(&a[9], &scalar_sub(&one, &gate_eq_2_and_3_shared_value)),
            &scalar_add(
                &a[1],
                &scalar_mul(
                    &a[7],
                    &scalar_sub(
                        &scalar_add(&scalar_mul(&a[1], &a[3]), &scalar_mul(&a[0], &a[2])),
                        &a[1],
                    ),
                ),
            ),
        ),
    );
    let a0_squared = scalar_mul(&a[0], &a[0]);
    let a1_squared = scalar_mul(&a[1], &a[1]);
    let gate_eq_4_and_5_shared_value = scalar_sub(
        &scalar_sub(&a1_squared, &a0_squared),
        &scalar_add(&one, &scalar_mul(&scalar_mul(&c, &a0_squared), &a1_squared)),
    );
    let gate_eq4 = scalar_mul(&scalar_mul(&f[15], &a[0]), &gate_eq_4_and_5_shared_value);
    let gate_eq5 = scalar_mul(&scalar_mul(&f[15], &a[1]), &gate_eq_4_and_5_shared_value);

    let term_1 = scalar_mul(&evaluation_at_0, &scalar_sub(&one, &pa[0]));
    let term_2 = scalar_mul(
        &last_evaluation,
        &scalar_sub(&scalar_mul(&pb[0], &pb[0]), &pb[0]),
    );
    let term_3 = scalar_mul(&scalar_sub(&pb[0], &pa[2]), &evaluation_at_0);

    let left_values = [
        scalar_add(
            &scalar_add(&a[0], &scalar_mul(&proof.beta, &pc[0])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[1], &scalar_mul(&proof.beta, &pc[1])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[2], &scalar_mul(&proof.beta, &pc[2])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[3], &scalar_mul(&proof.beta, &pc[3])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[4], &scalar_mul(&proof.beta, &pc[4])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&instance_eval, &scalar_mul(&proof.beta, &pc[5])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[6], &scalar_mul(&proof.beta, &pc[6])),
            &proof.gamma,
        ),
        scalar_add(
            &scalar_add(&a[7], &scalar_mul(&proof.beta, &pc[7])),
            &proof.gamma,
        ),
    ];
    let left_set1 = scalar_mul(&pa[1], &mul_all(&left_values[..5]));
    let left_set2 = scalar_mul(&pb[1], &mul_all(&left_values[5..]));

    let beta_times_x = scalar_mul(&proof.beta, &proof.x);
    let mut right_values = Vec::with_capacity(VERIFIER_SCALAR_DELTA_POWERS.len());
    for (i, delta_power) in VERIFIER_SCALAR_DELTA_POWERS.iter().enumerate() {
        let value = if i == 5 {
            instance_eval
        } else if i == 6 {
            a[6]
        } else if i == 7 {
            a[7]
        } else {
            a[i]
        };
        let beta_x_delta = scalar_mul(&beta_times_x, delta_power);
        right_values.push(scalar_add(&scalar_add(&value, &beta_x_delta), &proof.gamma));
    }
    let right_set1 = scalar_mul(&pa[0], &mul_all(&right_values[..5]));
    let right_set2 = scalar_mul(&pb[0], &mul_all(&right_values[5..]));

    let permutations1 = scalar_mul(&scalar_sub(&left_set1, &right_set1), &active_rows);
    let permutations2 = scalar_mul(&scalar_sub(&left_set2, &right_set2), &active_rows);

    let expressions = [
        gate_eq1,
        gate_eq2,
        gate_eq3,
        gate_eq4,
        gate_eq5,
        term_1,
        term_2,
        term_3,
        permutations1,
        permutations2,
    ];
    let mut h_eval = scalar_zero();
    for expression in expressions {
        h_eval = scalar_add(&scalar_mul(&h_eval, &proof.y), &expression);
    }
    Ok(h_eval)
}

fn compute_vanishing_g(proof: &ParsedVerifierProof, xn: Fr) -> Result<G1, u32> {
    if proof.vanishing_splits.len() != 6 {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut acc = proof.vanishing_splits[5];
    for i in (0..5).rev() {
        let scaled = g1_mul(&acc, &xn)?;
        acc = g1_add(&scaled, &proof.vanishing_splits[i])?;
    }
    Ok(acc)
}

fn build_commitment_map(
    proof: &ParsedVerifierProof,
    vanishing_g: G1,
    vanishing_s: Fr,
    x1_powers_len: usize,
) -> Result<Vec<Vec<CommitmentEvals>>, u32> {
    let a = &proof.advice_evals;
    let f = &proof.fixed_evals;
    let pc = &proof.permutation_common;
    let pa = &proof.permutations_evaluated_a;
    let pb = &proof.permutations_evaluated_b;
    if proof.advice_commitments.len() != 7 {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut set1 = Vec::with_capacity(4);
    set1.push(CommitmentEvals {
        commitment: proof.advice_commitments[0],
        evals: alloc::vec![a[0], a[8]],
    });
    set1.push(CommitmentEvals {
        commitment: proof.advice_commitments[1],
        evals: alloc::vec![a[1], a[9]],
    });
    set1.push(CommitmentEvals {
        commitment: proof.advice_commitments[4],
        evals: alloc::vec![a[4], a[5]],
    });
    set1.push(CommitmentEvals {
        commitment: proof.permutations_committed_b,
        evals: alloc::vec![pb[0], pb[1]],
    });

    let mut set2 = Vec::with_capacity(30);
    for (commitment, eval) in [
        (proof.advice_commitments[2], a[2]),
        (proof.advice_commitments[3], a[3]),
        (proof.advice_commitments[6], a[6]),
        (proof.advice_commitments[5], a[7]),
    ] {
        set2.push(CommitmentEvals {
            commitment,
            evals: alloc::vec![eval],
        });
    }
    for (i, eval) in f.iter().enumerate() {
        set2.push(CommitmentEvals {
            commitment: verifier_fixed_commitment(i),
            evals: alloc::vec![*eval],
        });
    }
    for (i, eval) in pc.iter().enumerate() {
        set2.push(CommitmentEvals {
            commitment: verifier_permutation_commitment(i),
            evals: alloc::vec![*eval],
        });
    }
    set2.push(CommitmentEvals {
        commitment: vanishing_g,
        evals: alloc::vec![vanishing_s],
    });
    set2.push(CommitmentEvals {
        commitment: proof.vanishing_rand,
        evals: alloc::vec![proof.random_eval],
    });

    let set3 = alloc::vec![CommitmentEvals {
        commitment: proof.permutations_committed_a,
        evals: alloc::vec![pa[0], pa[1], pa[2]],
    }];

    if set2.len() != x1_powers_len {
        return Err(errors::MALFORMED_INPUT);
    }

    Ok(alloc::vec![set1, set2, set3])
}

// actual computations
fn compute_transcripted_kzg_msm_from_proof(
    input: &TranscriptedVerifierInput,
    proof: &ParsedVerifierProof,
) -> Result<G1, u32> {
    let xn = compute_xn(proof.x, VERIFIER_N);
    let h_eval = compute_h_eval(input, proof, xn)?;
    let vanishing_s = scalar_mul(&h_eval, &scalar_inverse(&scalar_sub(&xn, &scalar_one()))?);
    // Checkpoint 2: Scalar Constraints & Vanishing Quotient Complete
    #[cfg(target_os = "solana")]
    unsafe {
        pinocchio::syscalls::sol_log_compute_units_();
    }
    let vanishing_g = compute_vanishing_g(proof, xn)?;
    // Checkpoint 3: Vanishing Commitment Folding Complete
    #[cfg(target_os = "solana")]
    unsafe {
        pinocchio::syscalls::sol_log_compute_units_();
    }
    let x1_powers = powers(30, proof.x1);
    let commitment_map = build_commitment_map(proof, vanishing_g, vanishing_s, x1_powers.len())?;
    let x_current = rotate_omega(VERIFIER_OMEGA, VERIFIER_OMEGA_INV, proof.x, 0);
    let x_next = rotate_omega(VERIFIER_OMEGA, VERIFIER_OMEGA_INV, proof.x, 1);
    let x_last = rotate_omega(
        VERIFIER_OMEGA,
        VERIFIER_OMEGA_INV,
        proof.x,
        -((VERIFIER_BLINDING_FACTORS as i32) + 1),
    );

    let kzg_input = Box::new(KzgMsmPairingInput {
        x1_powers,
        x2: proof.x2,
        x3: proof.x3,
        x4_powers: powers(4, proof.x4),
        f_commitment: proof.f_commitment,
        pi_commitment: proof.pi_term,
        proof_x3_q_evals: proof.q_eval_on_x3.clone(),
        commitment_map,
        point_sets: alloc::vec![
            alloc::vec![x_current, x_next],
            alloc::vec![x_current],
            alloc::vec![x_current, x_next, x_last],
        ],
    });

    compute_kzg_msm(&kzg_input)
}

// TODO ENTRYPOINT start here
#[inline(never)]
pub(crate) fn verify_transcripted_kzg_msm_pairing(
    input: &TranscriptedVerifierInput,
) -> Result<(), u32> {
    let proof = Box::new(parse_verifier_proof(input)?);
    // Checkpoint 1: Proof & Transcript Reconstruction Complete
    #[cfg(target_os = "solana")]
    unsafe {
        // let title = b"Checkpoint 1: Proof & Transcript Reconstruction Complete";
        // pinocchio::syscalls::sol_log_(title.as_ptr(), title.len() as u64);
        pinocchio::syscalls::sol_log_compute_units_();
    }
    let right = compute_transcripted_kzg_msm_from_proof(input, &proof)?;
    let neg_right = g1_mul(&right, &scalar_neg(&scalar_one()))?;
    // Checkpoint 4: KZG MSM & Final G1 Negation Complete
    #[cfg(target_os = "solana")]
    unsafe {
        pinocchio::syscalls::sol_log_compute_units_();
    }

    pairing_check(&PairingInput {
        g1_0: proof.pi_term,
        g2_0: VERIFIER_S_G2,
        g1_1: neg_right,
        g2_1: VERIFIER_G2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_transcripted_verifier_instruction;
    use ark_bn254::G1Affine;
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, PrimeField};

    // Snapshot of the MSM result for the deterministic input below, captured
    // before the scalar-field implementation switched to Montgomery form.
    // Guards that arithmetic changes keep producing bit-identical results.
    const SNAPSHOT_MSM_HEX: &str = "1835dfbe5f8ef738bfb130907df58081ec734a0e319f9fcb67c7fda637845f0f145970873b47651f40db1ea2264c2b6d76504a7526962de7e6635c6d83ea0bf0";

    fn fq_be<F: PrimeField>(value: F) -> [u8; 32] {
        let bytes = value.into_bigint().to_bytes_be();
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(&bytes);
        out
    }

    fn proof_point(n: u64) -> [u8; 64] {
        let point = (G1Affine::generator().into_group() * ark_bn254::Fr::from(n)).into_affine();
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&fq_be(point.x));
        out[32..].copy_from_slice(&fq_be(point.y));
        out
    }

    fn scalar_be(n: u64) -> [u8; 32] {
        let mut scalar = [0u8; 32];
        scalar[24..].copy_from_slice(&n.to_be_bytes());
        scalar
    }

    // Mirrors tests/svm_mollusk.rs so host (raw rust test not in SVM) snapshot value and SVM runs cover the same input.
    fn instruction_data() -> alloc::vec::Vec<u8> {
        let mut data = alloc::vec![crate::CHECK_KZG_MSM_PAIRING_TAG];
        data.extend_from_slice(&scalar_be(2));
        data.extend_from_slice(&scalar_be(3));
        data.extend_from_slice(&scalar_be(4));
        for point in 1..=16u64 {
            data.extend_from_slice(&proof_point(point));
        }
        for scalar in 1..=40u64 {
            data.extend_from_slice(&scalar_be(scalar));
        }
        data.extend_from_slice(&proof_point(17));
        for scalar in 41..=43u64 {
            data.extend_from_slice(&scalar_be(scalar));
        }
        data.extend_from_slice(&proof_point(18));
        data
    }

    #[test]
    fn kzg_msm_matches_snapshot() {
        let data = instruction_data();
        let input = parse_transcripted_verifier_instruction(&data).expect("parse instruction");
        let proof = parse_verifier_proof(&input).expect("parse proof");
        let msm = compute_transcripted_kzg_msm_from_proof(&input, &proof).expect("msm");

        let mut hex = alloc::string::String::new();
        for byte in msm.0 {
            hex.push_str(&alloc::format!("{byte:02x}"));
        }
        assert_eq!(hex, SNAPSHOT_MSM_HEX);
    }
}
