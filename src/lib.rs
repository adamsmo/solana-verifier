#![no_std]

extern crate alloc;

mod constants;
mod curve;
mod errors;
mod kzg;
mod pairing;
mod parse;
mod poly;
mod processor;
mod scalar;
mod transcript;
mod types;
mod verifier;

const CHECK_KZG_MSM_PAIRING_TAG: u8 = 0x03;

#[cfg(feature = "bpf-entrypoint")]
mod entrypoint;
