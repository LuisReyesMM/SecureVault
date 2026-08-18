use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Error al derivar la clave")]
    KeyDerivation,

    #[error("Error al cifrar los datos")]
    Encryption,

    #[error("Error al descifrar los datos")]
    Decryption,

    #[error("Longitud de clave inválida")]
    InvalidKeyLength,

    #[error("Datos criptográficos inválidos")]
    InvalidData,
}