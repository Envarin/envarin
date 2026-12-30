//! Native process-isolation experiment. The direct channel is trusted for pins
//! and the approver checkpoint. Stored objects are independently verified.
use crate::{Error, Result, primitives::*};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod access_review;
pub mod audit;
mod dual;
use dual::{DualAuthor, PublicKeys, Signatures, check_both};
mod identity;
pub(crate) mod portable;
mod project;
pub use project::schema_diff;
#[cfg(not(target_arch = "wasm32"))]
pub mod quorum;
#[cfg(not(target_arch = "wasm32"))]
pub mod standby;
#[cfg(unix)]
pub mod vault;
mod workflow;
use identity::{Directory, Endpoint, Identity, Pins, Proof, Role};
use workflow::{Approved, Baseline, Covered, Proposal, Release, Signed};

#[cfg(target_arch = "wasm32")]
fn unix_seconds() -> Result<u64> {
    Ok((js_sys::Date::now() / 1000.) as u64)
}
#[cfg(not(target_arch = "wasm32"))]
fn unix_seconds() -> Result<u64> {
    use std::time::{SystemTime, UNIX_EPOCH};
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs())
}

pub(super) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || matches!(b, b'a'..=b'f')
            }
        })
}
const PROFILE: &str = "envarin.poc/process-v2/demo-01/epoch-1/xwing-aes256gcm-ed25519-mldsa65";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Public {},
    Prove { root: PublicKeys },
    Challenge { proof: Proof },
    Answer { envelope: Envelope },
    Certify { answer: Signatures },
    Bind { directory: Directory, pins: Pins },
    Seed {},
    Write { base: Box<Signed<Baseline>> },
    Approve { change: Box<Signed<Proposal>> },
    Attest { approval: Box<Approved> },
    Checkpoint { receipt: String },
    Grant { evidence: Box<Covered> },
    Inspect { release: Box<Release> },
}

enum Private {
    Root(Box<Identity>),
    Device(Box<Endpoint>),
}
pub struct Participant {
    private: Private,
    checkpoint: Option<String>,
}
impl Participant {
    pub fn new(kind: &str, role: &str) -> Result<Self> {
        let role = serde_json::from_value::<Role>(json!(role)).map_err(|_| Error::Invalid)?;
        if role == Role::Member {
            return Err(Error::Denied);
        }
        let private = match kind {
            "identity" => Private::Root(Box::new(Identity::new(role)?)),
            "device" => Private::Device(Box::new(Endpoint::new(role)?)),
            _ => return Err(Error::Invalid),
        };
        Ok(Self {
            private,
            checkpoint: None,
        })
    }
    pub fn request(&mut self, input: &[u8]) -> Result<Value> {
        use Request::*;
        let req = crate::wire::parse(input)?;
        let device = match &mut self.private {
            Private::Root(root) => {
                return match req {
                    Public {} => Ok(json!(root.public())),
                    Challenge { proof } => Ok(json!(root.challenge(proof)?)),
                    Certify { answer } => root.certify(answer),
                    _ => Err(Error::Denied),
                };
            }
            Private::Device(d) => d,
        };
        let checkpoint = || self.checkpoint.as_deref().ok_or(Error::Stale);
        match req {
            Answer { envelope } => Ok(json!(device.answer(envelope)?)),
            Prove { root } => Ok(json!(device.prove(root)?)),
            Bind { directory, pins } => {
                device.bind(directory, pins)?;
                Ok(json!(true))
            }
            Seed {} => Ok(json!(device.seed()?)),
            Write { base } => Ok(json!(device.write(*base)?)),
            Approve { change } => {
                let approval = device.approve(*change)?;
                Ok(json!({"approval":approval,"receipt":fingerprint(&approval)?}))
            }
            Attest { approval } => Ok(json!(device.attest(*approval)?)),
            Checkpoint { receipt } => {
                device.roster()?;
                if self.checkpoint.is_some() || receipt.len() != 44 {
                    return Err(Error::Stale);
                }
                self.checkpoint = Some(receipt);
                Ok(json!(true))
            }
            Grant { evidence } => Ok(json!(device.grant(*evidence, checkpoint()?)?)),
            Inspect { release } => device.inspect(&release, checkpoint()?),
            _ => Err(Error::Denied),
        }
    }
}

#[cfg(test)]
mod migration;
