use alloc::{vec, vec::Vec};

use crate::{
    errors,
    scalar::{
        scalar_add, scalar_inverse, scalar_mul, scalar_one, scalar_pow, scalar_sub, scalar_sub_u64,
        scalar_zero,
    },
    types::Fr,
};

pub fn inner_product(left: &[Fr], right: &[Fr]) -> Result<Fr, u32> {
    if left.len() != right.len() {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut acc = scalar_zero();
    for i in 0..left.len() {
        acc = scalar_add(&acc, &scalar_mul(&left[i], &right[i]));
    }
    Ok(acc)
}

pub fn powers(num: usize, base: Fr) -> Vec<Fr> {
    let mut out = Vec::with_capacity(num);
    let mut current = scalar_one();
    for _ in 0..num {
        out.push(current);
        current = scalar_mul(&current, &base);
    }
    out
}

pub fn rotate_omega(omega: Fr, omega_inv: Fr, value: Fr, rotation: i32) -> Fr {
    if rotation < 0 {
        let rotated = scalar_pow(&omega_inv, (-rotation) as usize);
        scalar_mul(&rotated, &value)
    } else {
        let rotated = scalar_pow(&omega, rotation as usize);
        scalar_mul(&rotated, &value)
    }
}

pub fn rotate_omegas(omega: Fr, omega_inv: Fr, from: i32, to: i32) -> Vec<Fr> {
    if from > to {
        return Vec::new();
    }

    let len = (to - from + 1) as usize;
    let mut out = Vec::with_capacity(len);
    let mut rotation = from;
    while rotation <= to {
        out.push(rotate_omega(omega, omega_inv, scalar_one(), rotation));
        rotation += 1;
    }
    out
}

pub fn batch_inverses(elements: &[Fr]) -> Result<Vec<Fr>, u32> {
    if elements.is_empty() {
        return Ok(Vec::new());
    }

    let mut prefixes = Vec::with_capacity(elements.len());
    let mut product = scalar_one();
    for element in elements {
        prefixes.push(product);
        product = scalar_mul(&product, element);
    }

    let mut product_inv = scalar_inverse(&product)?;
    let mut out = vec![scalar_zero(); elements.len()];
    for i in (0..elements.len()).rev() {
        out[i] = scalar_mul(&product_inv, &prefixes[i]);
        product_inv = scalar_mul(&product_inv, &elements[i]);
    }
    Ok(out)
}

pub fn lagrange_evaluation(points: &[Fr], evals: &[Fr], x: Fr) -> Result<Fr, u32> {
    if points.len() != evals.len() {
        return Err(errors::MALFORMED_INPUT);
    }

    let mut basis_data = Vec::with_capacity(points.len());
    for i in 0..points.len() {
        let mut numerator = scalar_one();
        let mut denominator = scalar_one();
        for j in 0..points.len() {
            if i == j {
                continue;
            }
            numerator = scalar_mul(&numerator, &scalar_sub(&x, &points[j]));
            denominator = scalar_mul(&denominator, &scalar_sub(&points[i], &points[j]));
        }
        basis_data.push((numerator, denominator, evals[i]));
    }

    let denominators: Vec<Fr> = basis_data.iter().map(|(_, denom, _)| *denom).collect();
    let inverted_denominators = batch_inverses(&denominators)?;

    let mut acc = scalar_zero();
    for i in 0..basis_data.len() {
        let (num, _, y) = basis_data[i];
        let term = scalar_mul(&y, &scalar_mul(&num, &inverted_denominators[i]));
        acc = scalar_add(&acc, &term);
    }
    Ok(acc)
}

pub fn lagrange_polynomial_basis(
    x: Fr,
    xn: Fr,
    barycentric_weight: Fr,
    rotations: &[Fr],
) -> Result<Vec<Fr>, u32> {
    let common = scalar_mul(&scalar_sub_u64(&xn, 1), &barycentric_weight);
    let denominators: Vec<Fr> = rotations
        .iter()
        .map(|rotated_omega| scalar_sub(&x, rotated_omega))
        .collect();
    let inverses = batch_inverses(&denominators)?;

    let mut out = Vec::with_capacity(rotations.len());
    for i in 0..rotations.len() {
        out.push(scalar_mul(
            &scalar_mul(&inverses[i], &common),
            &rotations[i],
        ));
    }
    Ok(out)
}
