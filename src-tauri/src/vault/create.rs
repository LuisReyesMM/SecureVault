use zeroize::Zeroizing;

use crate::security::{
    cipher::encrypt,
    error::SecurityError,
    kdf::{
        derive_master_key,
        ARGON_ITERATIONS,
        ARGON_MEMORY_KIB,
        ARGON_PARALLELISM,
    },
    keys::{
        generate_salt,
        generate_vault_key,
        VAULT_KEY_LEN,
    },
};

use super::header::{
    VaultHeader,
    VAULT_FORMAT_VERSION,
};

pub struct CreatedVault {
    pub header: VaultHeader,
    pub vault_key: Zeroizing<[u8; VAULT_KEY_LEN]>,
}

pub fn create_vault(
    master_password: &[u8],
) -> Result<CreatedVault, SecurityError> {
    let salt = generate_salt()?;

    let kek = derive_master_key(
        master_password,
        &salt,
    )?;

    let vault_key = generate_vault_key()?;

    let mut header = VaultHeader {
        version: VAULT_FORMAT_VERSION,

        argon_memory_kib: ARGON_MEMORY_KIB,
        argon_iterations: ARGON_ITERATIONS,
        argon_parallelism: ARGON_PARALLELISM,

        salt,

        vault_key_nonce: [0u8; 24],
        encrypted_vault_key: Vec::new(),
    };

    let aad = header.aad();

    let encrypted = encrypt(
        &*kek,
        &*vault_key,
        &aad,
    )?;

    header.vault_key_nonce = encrypted.nonce;
    header.encrypted_vault_key = encrypted.ciphertext;

    Ok(CreatedVault {
        header,
        vault_key,
    })
}