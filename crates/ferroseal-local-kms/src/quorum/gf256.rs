//! Constant-time Galois Field $\text{GF}(2^8)$ arithmetic using the AES irreducible polynomial $x^8 + x^4 + x^3 + x + 1$ (`0x11B`).

use ferroseal_core::error::{CoreError, Result};

/// Add two field elements in $\text{GF}(256)$ (equivalent to bitwise XOR).
#[inline]
#[must_use]
pub fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Subtract two field elements in $\text{GF}(256)$ (identical to addition).
#[inline]
#[must_use]
pub fn gf256_sub(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiply two field elements in $\text{GF}(256)$ in constant time using Russian Peasant multiplication.
#[inline]
#[must_use]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        // If the low bit of b is 1, XOR a into accumulator p (constant-time mask)
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;

        // If the high bit of a is 1, reduce modulo 0x11B (0x1B within 8-bit overflow)
        let hi = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
    }
    p
}

/// Invert a non-zero element in $\text{GF}(256)$ using Fermat's Little Theorem: $a^{-1} = a^{254}$.
///
/// # Errors
/// Returns `CoreError::CryptoError` if $a == 0$ (division by zero).
#[inline]
pub fn gf256_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(CoreError::CryptoError("Division by zero in GF(256)".into()));
    }

    // Compute a^254 via addition chain for 254 = 11111110_2
    // a^2
    let a2 = gf256_mul(a, a);
    // a^3 = a^2 * a
    let a3 = gf256_mul(a2, a);
    // a^6 = (a^3)^2
    let a6 = gf256_mul(a3, a3);
    // a^7 = a^6 * a
    let a7 = gf256_mul(a6, a);
    // a^14 = (a^7)^2
    let a14 = gf256_mul(a7, a7);
    // a^15 = a^14 * a
    let a15 = gf256_mul(a14, a);
    // a^30 = (a^15)^2
    let a30 = gf256_mul(a15, a15);
    // a^31 = a^30 * a
    let a31 = gf256_mul(a30, a);
    // a^62 = (a^31)^2
    let a62 = gf256_mul(a31, a31);
    // a^63 = a^62 * a
    let a63 = gf256_mul(a62, a);
    // a^126 = (a^63)^2
    let a126 = gf256_mul(a63, a63);
    // a^127 = a^126 * a
    let a127 = gf256_mul(a126, a);
    // a^254 = (a^127)^2
    let a254 = gf256_mul(a127, a127);

    Ok(a254)
}

/// Divide two field elements in $\text{GF}(256)$: $a / b = a \cdot b^{-1}$.
///
/// # Errors
/// Returns `CoreError::CryptoError` if $b == 0$.
#[inline]
pub fn gf256_div(a: u8, b: u8) -> Result<u8> {
    let inv_b = gf256_inv(b)?;
    Ok(gf256_mul(a, inv_b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf256_basic_identities() {
        // a + 0 = a
        assert_eq!(gf256_add(42, 0), 42);
        // a + a = 0
        assert_eq!(gf256_add(42, 42), 0);
        // a * 1 = a
        assert_eq!(gf256_mul(42, 1), 42);
        // a * 0 = 0
        assert_eq!(gf256_mul(42, 0), 0);
    }

    #[test]
    fn test_gf256_multiplication_and_inversion() {
        for a in 1..=255 {
            let inv = gf256_inv(a).unwrap();
            let prod = gf256_mul(a, inv);
            assert_eq!(
                prod, 1,
                "Failed inversion for a = {a}: inv = {inv}, prod = {prod}"
            );
        }
    }

    #[test]
    fn test_gf256_division() {
        for a in 0..=255 {
            for b in 1..=255 {
                let q = gf256_div(a, b).unwrap();
                let back = gf256_mul(q, b);
                assert_eq!(back, a, "Failed division for {a} / {b} = {q}");
            }
        }
        assert!(gf256_div(42, 0).is_err());
    }
}
