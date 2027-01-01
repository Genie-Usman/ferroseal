//! Shamir's Secret Sharing polynomial construction and Lagrange interpolation over $\text{GF}(256)$.

use super::gf256::{gf256_div, gf256_mul, gf256_sub};
use ferroseal_core::error::{CoreError, Result};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A polynomial over $\text{GF}(256)$ with secure memory zeroization.
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Polynomial {
    /// Coefficients in ascending order: $`c_0` + `c_1` x + `c_2` x^2 + \dots + `c_k` x^k$.
    pub coefficients: Vec<u8>,
}

impl Polynomial {
    /// Create a random polynomial with a specified constant term $`c_0` = \text{secret}$ and degree $M-1$.
    pub fn random<R: RngCore>(degree: usize, secret_constant: u8, rng: &mut R) -> Self {
        let mut coefficients = Vec::with_capacity(degree + 1);
        coefficients.push(secret_constant);
        for _ in 0..degree {
            let mut byte = [0u8; 1];
            rng.fill_bytes(&mut byte);
            coefficients.push(byte[0]);
        }
        Self { coefficients }
    }

    /// Evaluate the polynomial at point $x \in \text{GF}(256)$ using Horner's method.
    #[must_use]
    pub fn eval(&self, x: u8) -> u8 {
        if x == 0 {
            return self.coefficients.first().copied().unwrap_or(0);
        }

        let mut result = 0u8;
        for &coeff in self.coefficients.iter().rev() {
            result = gf256_mul(result, x) ^ coeff;
        }
        result
    }
}

/// Perform Lagrange interpolation at $x = 0$ to reconstruct the polynomial's constant term.
///
/// # Errors
/// Returns `CoreError::CryptoError` on duplicate evaluation points or division by zero.
pub fn interpolate_at_zero(points: &[(u8, u8)]) -> Result<u8> {
    if points.is_empty() {
        return Err(CoreError::CryptoError(
            "Cannot interpolate empty point set".into(),
        ));
    }

    let mut secret = 0u8;

    for (i, &(xi, yi)) in points.iter().enumerate() {
        if xi == 0 {
            return Err(CoreError::CryptoError(
                "Evaluation point x cannot be 0 in shares".into(),
            ));
        }

        // Compute Lagrange basis polynomial evaluated at 0:
        // l_i(0) = \prod_{j \neq i} (0 - x_j) / (x_i - x_j) = \prod_{j \neq i} x_j / (x_i \oplus x_j)
        let mut li = 1u8;
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi == xj {
                return Err(CoreError::CryptoError(format!(
                    "Duplicate evaluation point x = {xi} detected in shares"
                )));
            }

            let num = xj;
            let denom = gf256_sub(xi, xj);
            let factor = gf256_div(num, denom)?;
            li = gf256_mul(li, factor);
        }

        let term = gf256_mul(yi, li);
        secret ^= term;
    }

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_polynomial_eval_and_interpolation_roundtrip() {
        let secret = 0xAA;
        let threshold = 3;
        let degree = threshold - 1;

        let poly = Polynomial::random(degree, secret, &mut OsRng);

        // Sample 5 points
        let mut shares = Vec::new();
        for x in 1..=5 {
            let y = poly.eval(x);
            shares.push((x, y));
        }

        // Any 3 shares reconstruct secret
        let subset1 = vec![shares[0], shares[1], shares[2]];
        assert_eq!(interpolate_at_zero(&subset1).unwrap(), secret);

        let subset2 = vec![shares[1], shares[3], shares[4]];
        assert_eq!(interpolate_at_zero(&subset2).unwrap(), secret);

        let subset3 = vec![shares[0], shares[2], shares[4]];
        assert_eq!(interpolate_at_zero(&subset3).unwrap(), secret);
    }
}
