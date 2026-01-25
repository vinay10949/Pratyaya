use thiserror::Error;

/// Defines the possible errors for the range proof library.
#[derive(Error, Debug)]
pub enum Error {
    /// An error originating from the underlying Bulletproofs library.
    #[error("Proof generation or verification error: {0}")]
    ProofError(#[from] bulletproofs::ProofError),

    /// The range is invalid (e.g., min >= max).
    #[error("Invalid range: min ({min}) must be less than or equal to max ({max})")]
    InvalidRange { min: usize, max: usize },

    /// An error during serialization or deserialization of proof data.
    #[error("Serialization or deserialization error: {0}")]
    SerializationError(String),

    /// Other Error.
    #[error("Errror: {0}")]
    Custom(String),


}
