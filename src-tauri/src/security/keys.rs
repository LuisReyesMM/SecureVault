use zeroize::Zeroizing;

use super::{
    error::SecurityError,
    kdf::SALT_LEN,
};

pub const VAULT_KEY_LEN: usize = 32;

pub fn generate_vault_key(
) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>, SecurityError> {
    let mut key = Zeroizing::new([0u8; VAULT_KEY_LEN]);

    getrandom::fill(key.as_mut())
        .map_err(|_| SecurityError::InvalidData)?;

    Ok(key)
}

pub fn generate_salt(
) -> Result<[u8; SALT_LEN], SecurityError> {
    let mut salt = [0u8; SALT_LEN];

    getrandom::fill(&mut salt)
        .map_err(|_| SecurityError::InvalidData)?;

    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_keys_should_be_random() {
        let first = generate_vault_key()
            .expect("Primera clave");

        let second = generate_vault_key()
            .expect("Segunda clave");

        assert_ne!(&*first, &*second);
    }

    #[test]
    fn salts_should_be_random() {
        let first = generate_salt()
            .expect("Primer salt");

        let second = generate_salt()
            .expect("Segundo salt");

        assert_ne!(first, second);
    }
}