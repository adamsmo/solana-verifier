use mollusk_svm::Mollusk;
use solana_program::{instruction::Instruction, instruction::InstructionError, pubkey::Pubkey};

use ark_bn254::G1Affine;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField};

const PROGRAM_NAME: &str = "solana_pairing_check";
const CHECK_KZG_MSM_PAIRING_TAG: u8 = 0x03;
const PAIRING_REJECTED: u32 = 0x201;
const FR_LEN: usize = 32;
const G1_LEN: usize = 64;

fn fq_be<F: PrimeField>(value: F) -> [u8; 32] {
    let bytes = value.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn g1_be(point: G1Affine) -> [u8; G1_LEN] {
    let mut out = [0u8; G1_LEN];
    out[..32].copy_from_slice(&fq_be(point.x));
    out[32..].copy_from_slice(&fq_be(point.y));
    out
}

fn scalar_be(n: u64) -> [u8; FR_LEN] {
    let mut scalar = [0u8; FR_LEN];
    scalar[24..].copy_from_slice(&n.to_be_bytes());
    scalar
}

fn proof_point(n: u64) -> [u8; G1_LEN] {
    let point = (G1Affine::generator().into_group() * ark_bn254::Fr::from(n)).into_affine();
    g1_be(point)
}

fn run_in_mollusk(instruction_data: Vec<u8>) -> mollusk_svm::result::InstructionResult {
    let program_id = Pubkey::new_unique();
    let mut mollusk = Mollusk::new(&program_id, PROGRAM_NAME);
    mollusk.compute_budget.compute_unit_limit = 1_000_000_000;
    mollusk.compute_budget.heap_size = 256 * 1024;

    let instruction = Instruction::new_with_bytes(program_id, &instruction_data, vec![]);
    mollusk.process_instruction(&instruction, &[])
}

fn assert_pairing_rejected(result: &mollusk_svm::result::InstructionResult) {
    assert_eq!(
        result.raw_result,
        Err(InstructionError::Custom(PAIRING_REJECTED))
    );
}

const BENCH_SCALAR_MUL_TAG: u8 = 0x42;
const MALFORMED_INPUT: u32 = 0x100;

fn run_scalar_mul_bench(n: u32) -> Option<u64> {
    let mut data = vec![BENCH_SCALAR_MUL_TAG];
    data.extend_from_slice(&n.to_le_bytes());
    data.extend_from_slice(&[0xabu8; 32]);
    let result = run_in_mollusk(data);
    if result.raw_result == Err(InstructionError::Custom(MALFORMED_INPUT)) {
        // Program was built without the cu-bench feature.
        return None;
    }
    assert_eq!(result.raw_result, Ok(()));
    Some(result.compute_units_consumed)
}

#[test]
// Skip this test in a plain cargo test run. That's deliberate — this test can't run on its own. 
// It needs tests/fixtures/solana_pairing_check.so, the SBF binary, which only exists after a cargo build-sbf step.
#[ignore = "run via `./scripts/verify.sh bench` (needs a binary *.so built with the cu-bench feature)"]
fn bench_scalar_mul_cu_cost() {
    let (low_n, high_n) = (1_000, 11_000);
    let (Some(low), Some(high)) = (run_scalar_mul_bench(low_n), run_scalar_mul_bench(high_n))
    else {
        panic!("fixture built without the cu-bench feature; run `./scripts/verify.sh bench`");
    };
    println!(
        "scalar_mul cost: {} CU/mul  ({low} CU @ n={low_n}, {high} CU @ n={high_n})",
        (high - low) as f64 / (high_n - low_n) as f64
    );
}

#[test]
// Skip this test in a plain cargo test run. That's deliberate — this test can't run on its own. 
// It needs tests/fixtures/solana_pairing_check.so, the SBF binary, which only exists after a cargo build-sbf step.
#[ignore = "requires `cargo build-sbf --features sbf-entrypoint` and tests/fixtures/solana_pairing_check.so"]
fn kzg_msm_pairing_rejects_random_proof_inside_svm() {
    let mut proof = Vec::new();
    let mut point = 1u64;
    let mut scalar = 1u64;

    for _ in 0..7 {
        proof.extend_from_slice(&proof_point(point));
        point += 1;
    }
    for _ in 0..3 {
        proof.extend_from_slice(&proof_point(point));
        point += 1;
    }
    for _ in 0..6 {
        proof.extend_from_slice(&proof_point(point));
        point += 1;
    }
    for _ in 0..10 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    for _ in 0..16 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    proof.extend_from_slice(&scalar_be(scalar));
    scalar += 1;
    for _ in 0..8 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    for _ in 0..3 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    for _ in 0..2 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    proof.extend_from_slice(&proof_point(point));
    point += 1;
    for _ in 0..3 {
        proof.extend_from_slice(&scalar_be(scalar));
        scalar += 1;
    }
    proof.extend_from_slice(&proof_point(point));

    let mut data = Vec::new();
    data.push(CHECK_KZG_MSM_PAIRING_TAG);
    data.extend_from_slice(&scalar_be(2));
    data.extend_from_slice(&scalar_be(3));
    data.extend_from_slice(&scalar_be(4));
    data.extend_from_slice(&proof);

    let result = run_in_mollusk(data);
    println!(
        "compute_units_consumed: {}",
        result.compute_units_consumed
    );
    assert_pairing_rejected(&result);
}
