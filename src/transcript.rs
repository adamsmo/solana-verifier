use alloc::vec::Vec;

use crate::{
    errors,
    scalar::{scalar_from_be_mod_order, scalar_to_be_bytes},
    types::{Fr, FR_LEN, G1, G1_LEN},
};

fn hash_to_fr(hash: &[u8; 32]) -> Fr {
    scalar_from_be_mod_order(*hash)
}

const PREFIX_CHALLENGE: u8 = 0x00;
const PREFIX_COMMON: u8 = 0x01;

pub struct ProofTranscript<'a> {
    proof: &'a [u8],
    cursor: usize,
    accumulated_for_hash: Vec<u8>,
}

impl<'a> ProofTranscript<'a> {
    pub fn construct(proof: &'a [u8], transcript_repr: Fr) -> Self {
        let mut transcript = Self {
            proof,
            cursor: 0,
            accumulated_for_hash: Vec::new(),
        };
        transcript.common_scalar(transcript_repr);
        transcript
    }

    pub fn common_scalar(&mut self, scalar: Fr) {
        self.accumulated_for_hash.push(PREFIX_COMMON);
        // need to use scalar_to_be_bytes as Fr in from arkworks lib where Montgomery form is used and we need to convert it to canonical form
        self.accumulated_for_hash
            .extend_from_slice(&scalar_to_be_bytes(&scalar));
    }

    pub fn read_scalar(&mut self) -> Result<Fr, u32> {
        let end = self
            .cursor
            .checked_add(FR_LEN)
            .ok_or(errors::MALFORMED_INPUT)?;
        if end > self.proof.len() {
            return Err(errors::MALFORMED_INPUT);
        }

        let mut scalar = [0u8; FR_LEN];
        scalar.copy_from_slice(&self.proof[self.cursor..end]);
        self.cursor = end;
        self.accumulated_for_hash.push(PREFIX_COMMON);
        self.accumulated_for_hash.extend_from_slice(&scalar);
        Ok(scalar_from_be_mod_order(scalar))
    }

    pub fn read_point(&mut self) -> Result<G1, u32> {
        let end = self
            .cursor
            .checked_add(G1_LEN)
            .ok_or(errors::MALFORMED_INPUT)?;
        if end > self.proof.len() {
            return Err(errors::MALFORMED_INPUT);
        }

        let mut point = [0u8; G1_LEN];
        point.copy_from_slice(&self.proof[self.cursor..end]);
        self.cursor = end;
        self.accumulated_for_hash.push(PREFIX_COMMON);
        self.accumulated_for_hash.extend_from_slice(&point);
        Ok(G1(point))
    }

    pub fn squeeze_challenge(&mut self) -> Fr {
        let challenge_prefix = [PREFIX_CHALLENGE];
        let hash = solana_keccak_hasher::hashv(&[&self.accumulated_for_hash, &challenge_prefix])
            .to_bytes();
        self.accumulated_for_hash.push(PREFIX_CHALLENGE);
        hash_to_fr(&hash)
    }

    pub fn finish(&self) -> Result<(), u32> {
        if self.cursor == self.proof.len() {
            Ok(())
        } else {
            Err(errors::MALFORMED_INPUT)
        }
    }
}
