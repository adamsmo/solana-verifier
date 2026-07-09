pub const G1_LEN: usize = 64;
pub const G2_LEN: usize = 128;
pub const FR_LEN: usize = 32;
pub const PAIR_LEN: usize = G1_LEN + G2_LEN;
pub const PAIRING_PAIR_COUNT: usize = 2;
pub const PAIRING_SYSCALL_INPUT_LEN: usize = PAIRING_PAIR_COUNT * PAIR_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct G1(pub [u8; G1_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct G2(pub [u8; G2_LEN]);

// Montgomery-form BN254 scalar field element; canonical big-endian bytes only
// at the boundaries (scalar_from_be_mod_order / scalar_to_be_bytes).
pub type Fr = ark_bn254::Fr;

// impl Fr {
//     pub fn to_be_bytes(self) -> [u8; FR_LEN] {
//         let mut out = [0u8; FR_LEN];
//         let mut i = 0;
//         while i < FR_LIMBS {
//             let offset = (FR_LIMBS - 1 - i) * 8;
//             out[offset..offset + 8].copy_from_slice(&self.0[i].to_be_bytes());
//             i += 1;
//         }
//         out
//     }
// }

// pub const fn fr_const(value: u64) -> Fr {
//     Fr([value, 0, 0, 0])
// }