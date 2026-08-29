use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not found")]
    NotFound,
    #[error("this share has expired or reached its download limit")]
    Gone,
    #[error("pin required")]
    PinRequired,
    #[error("locked")]
    Locked,
    #[error("integrity check failed")]
    Integrity,
    #[error("{0}")]
    Aws(String),
    #[error("network: {0}")]
    Network(String),
    #[error("config: {0}")]
    Config(String),
    #[error("{0}")]
    Other(String),
}
