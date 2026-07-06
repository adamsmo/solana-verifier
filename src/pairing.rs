use crate::{
    parse::PairingInput,
    types::{G1_LEN, PAIRING_SYSCALL_INPUT_LEN, PAIR_LEN},
};

pub(crate) fn pairing_syscall_input(input: &PairingInput) -> [u8; PAIRING_SYSCALL_INPUT_LEN] {
    let mut out = [0u8; PAIRING_SYSCALL_INPUT_LEN];
    out[..G1_LEN].copy_from_slice(&input.g1_0.0);
    out[G1_LEN..PAIR_LEN].copy_from_slice(&input.g2_0.0);
    out[PAIR_LEN..PAIR_LEN + G1_LEN].copy_from_slice(&input.g1_1.0);
    out[PAIR_LEN + G1_LEN..PAIRING_SYSCALL_INPUT_LEN].copy_from_slice(&input.g2_1.0);
    out
}

pub fn pairing_check(input: &PairingInput) -> Result<(), u32> {
    let syscall_input = pairing_syscall_input(input);
    pairing_check_bytes(&syscall_input)
}

pub(crate) fn pairing_check_bytes(syscall_input: &[u8]) -> Result<(), u32> {
    let out = solana_bn254::prelude::alt_bn128_pairing_be(syscall_input)
        .map_err(|_| crate::errors::PAIRING_SYSCALL_FAILED)?;

    if out.iter().any(|&b| b != 0) {
        Ok(())
    } else {
        Err(crate::errors::PAIRING_REJECTED)
    }
}
