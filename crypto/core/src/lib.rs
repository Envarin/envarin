#![forbid(unsafe_code)]
mod primitives;
mod session;
mod wire;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Entropy,
    Recipient,
    Signature,
    Denied,
    Recovery,
    Stale,
}
pub type Result<T> = std::result::Result<T, Error>;

mod experiment;
pub use experiment::{Peer, dispatch};

pub mod scenario;
