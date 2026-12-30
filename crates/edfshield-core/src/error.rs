use thiserror::Error;

#[derive(Debug, Error)]
pub enum EdfError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid EDF header: {0}")]
    InvalidHeader(String),

    #[error("invalid EDF format: {0}")]
    InvalidFormat(String),

    #[error("invalid date: {0}")]
    InvalidDate(String),

    #[error("invalid TAL record: {0}")]
    InvalidTal(String),

    #[error("unsupported EDF feature: {0}")]
    Unsupported(String),
}

pub type Result<T> = std::result::Result<T, EdfError>;
