use zeroize::Zeroizing;

use crate::security::{
    cipher::{
        decrypt,
        EncryptedData,
    },
    error::SecurityError,
    kdf::derive_master_key,
    keys::VAULT_KEY_LEN,
};

use super::header::VaultHeader;

pub fn unlock_vault(
    master_password: &[u8],
    header: &VaultHeader,
) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>, SecurityError> {
    let kek = derive_master_key(
        master_password,
        &header.salt,
    )?;

    let encrypted = EncryptedData {
        nonce: header.vault_key_nonce,
        ciphertext: header.encrypted_vault_key.clone(),
    };

    let aad = header.aad();

    let plaintext = decrypt(
        &*kek,
        &encrypted,
        &aad,
    )?;

    let vault_key_array: [u8; VAULT_KEY_LEN] = plaintext
        .try_into()
        .map_err(|_| SecurityError::InvalidKeyLength)?;

    Ok(Zeroizing::new(vault_key_array))
}