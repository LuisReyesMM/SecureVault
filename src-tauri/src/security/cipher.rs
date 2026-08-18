use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305,
    XNonce,
};

use super::error::SecurityError;

pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

#[derive(Debug)]
pub struct EncryptedData {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn encrypt(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedData, SecurityError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| SecurityError::InvalidKeyLength)?;

    let mut nonce = [0u8; NONCE_LEN];

    getrandom::fill(&mut nonce)
        .map_err(|_| SecurityError::Encryption)?;

    let nonce_ref = XNonce::try_from(&nonce[..])
        .map_err(|_| SecurityError::InvalidData)?;

    let ciphertext = cipher
        .encrypt(
            &nonce_ref,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SecurityError::Encryption)?;

    Ok(EncryptedData {
        nonce,
        ciphertext,
    })
}

pub fn decrypt(
    key: &[u8; KEY_LEN],
    encrypted: &EncryptedData,
    aad: &[u8],
) -> Result<Vec<u8>, SecurityError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| SecurityError::InvalidKeyLength)?;

    let nonce_ref = XNonce::try_from(&encrypted.nonce[..])
        .map_err(|_| SecurityError::InvalidData)?;

    cipher
        .decrypt(
            &nonce_ref,
            Payload {
                msg: encrypted.ciphertext.as_ref(),
                aad,
            },
        )
        .map_err(|_| SecurityError::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_and_decrypt_roundtrip() {
        let key = [7u8; KEY_LEN];
        let plaintext = b"SecureVault test secret";
        let aad = b"SecureVault-Test-AAD";

        let encrypted =
            encrypt(&key, plaintext, aad)
                .expect("El cifrado deberia funcionar");

        assert_ne!(encrypted.ciphertext, plaintext);

        let decrypted =
            decrypt(&key, &encrypted, aad)
                .expect("El descifrado deberia funcionar");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_must_fail() {
        let key = [9u8; KEY_LEN];
        let aad = b"SecureVault-Test-AAD";

        let mut encrypted =
            encrypt(&key, b"Password123!", aad)
                .expect("El cifrado deberia funcionar");

        encrypted.ciphertext[0] ^= 0x01;

        assert!(decrypt(&key, &encrypted, aad).is_err());
    }

    #[test]
    fn wrong_key_must_fail() {
        let key = [1u8; KEY_LEN];
        let wrong_key = [2u8; KEY_LEN];
        let aad = b"SecureVault-Test-AAD";

        let encrypted =
            encrypt(&key, b"Secret data", aad)
                .expect("El cifrado deberia funcionar");

        assert!(
            decrypt(
                &wrong_key,
                &encrypted,
                aad,
            )
            .is_err()
        );
    }

    #[test]
    fn nonce_should_be_different_each_time() {
        let key = [4u8; KEY_LEN];
        let plaintext = b"Same secret";
        let aad = b"SecureVault-Test-AAD";

        let first =
            encrypt(&key, plaintext, aad)
                .expect("Primer cifrado");

        let second =
            encrypt(&key, plaintext, aad)
                .expect("Segundo cifrado");

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(
            first.ciphertext,
            second.ciphertext
        );
    }

    #[test]
    fn wrong_aad_must_fail() {
        let key = [5u8; KEY_LEN];

        let encrypted =
            encrypt(
                &key,
                b"Sensitive data",
                b"header-v1",
            )
            .expect("Cifrado");

        let result =
            decrypt(
                &key,
                &encrypted,
                b"header-v2",
            );

        assert!(result.is_err());
    }
}