use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::error::SecurityError;

pub const SALT_LEN: usize = 32;
pub const DERIVED_KEY_LEN: usize = 32;

// Parámetros iniciales.
// Más adelante mediremos el rendimiento real del equipo
// y los ajustaremos sin debilitar la seguridad.
pub const ARGON_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON_ITERATIONS: u32 = 3;
pub const ARGON_PARALLELISM: u32 = 1;

pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; DERIVED_KEY_LEN]>, SecurityError> {
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_ITERATIONS,
        ARGON_PARALLELISM,
        Some(DERIVED_KEY_LEN),
    )
    .map_err(|_| SecurityError::KeyDerivation)?;

    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    );

    let mut key = Zeroizing::new([0u8; DERIVED_KEY_LEN]);

    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| SecurityError::KeyDerivation)?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_password_and_salt_produce_same_key() {
        let password = b"SecureVault-Test-Password";
        let salt = [8u8; SALT_LEN];

        let first = derive_master_key(password, &salt)
            .expect("Primera derivacion");

        let second = derive_master_key(password, &salt)
            .expect("Segunda derivacion");

        assert_eq!(&*first, &*second);
    }

    #[test]
    fn different_password_produces_different_key() {
        let salt = [3u8; SALT_LEN];

        let first = derive_master_key(
            b"Password-A",
            &salt,
        )
        .expect("Primera derivacion");

        let second = derive_master_key(
            b"Password-B",
            &salt,
        )
        .expect("Segunda derivacion");

        assert_ne!(&*first, &*second);
    }

    #[test]
    fn different_salt_produces_different_key() {
        let password = b"SamePassword";

        let salt_a = [1u8; SALT_LEN];
        let salt_b = [2u8; SALT_LEN];

        let first = derive_master_key(
            password,
            &salt_a,
        )
        .expect("Primera derivacion");

        let second = derive_master_key(
            password,
            &salt_b,
        )
        .expect("Segunda derivacion");

        assert_ne!(&*first, &*second);
    }
}