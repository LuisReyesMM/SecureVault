use serde::{Deserialize, Serialize};

pub const VAULT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,

    pub argon_memory_kib: u32,
    pub argon_iterations: u32,
    pub argon_parallelism: u32,

    pub salt: [u8; 32],

    pub vault_key_nonce: [u8; 24],
    pub encrypted_vault_key: Vec<u8>,
}

impl VaultHeader {
    pub fn aad(&self) -> Vec<u8> {
        format!(
            "SecureVault|version={}|m={}|t={}|p={}",
            self.version,
            self.argon_memory_kib,
            self.argon_iterations,
            self.argon_parallelism
        )
        .into_bytes()
    }
}