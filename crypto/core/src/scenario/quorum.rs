//! Separate synthetic backup with a three-of-five owner roster. Each process
//! has one role. The dealer and replacement device see the content key.
//! This is an ordinary reconstruction test, not non-disclosing restoration.
use super::*;
use std::collections::BTreeSet;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

const SCOPE: &str = "envarin.poc/quorum-v1/demo-01/production/a/2/value/epoch-1";
const THRESHOLD: usize = 3;
const COUNT: usize = 5;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Contact {
    signing: PublicKeys,
    encryption: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    scope: String,
    owners: [Contact; COUNT],
    content: Content,
    sealed: [Envelope; COUNT],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    backup: Backup,
    signature: Signatures,
}
// Direct, one-time authorization from the simulated trusted owner channel.
// An archive in storage cannot select its own recovery destination or roster.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    dealer: PublicKeys,
    archive_id: String,
    destination: String,
    active: [bool; COUNT],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contribution {
    slot: usize,
    envelope: Envelope,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Public {},
    Create {
        owners: Box<[Contact; COUNT]>,
    },
    Authorize {
        policy: Box<Authorization>,
    },
    Contribute {
        archive: Box<Archive>,
    },
    Restore {
        archive: Box<Archive>,
        contributions: Vec<Contribution>,
    },
}
#[derive(PartialEq)]
enum Kind {
    Dealer,
    Custodian(usize),
    Destination,
}

pub struct Quorum {
    kind: Kind,
    device: Device,
    signer: DualAuthor,
    policy: Option<Authorization>,
    spent: bool,
}
impl Quorum {
    pub fn new(role: &str) -> Result<Self> {
        let kind = match role {
            "dealer" => Kind::Dealer,
            "destination" => Kind::Destination,
            _ => {
                let slot: usize = role.parse().map_err(|_| Error::Invalid)?;
                if slot >= COUNT {
                    return Err(Error::Invalid);
                }
                Kind::Custodian(slot)
            }
        };
        Ok(Self {
            kind,
            device: Device::new()?,
            signer: DualAuthor::new()?,
            policy: None,
            spent: false,
        })
    }
    fn contact(&self) -> Contact {
        Contact {
            signing: self.signer.public(),
            encryption: self.device.public(),
        }
    }
    fn create(&self, owners: [Contact; COUNT]) -> Result<Value> {
        let mut unique = BTreeSet::new();
        for owner in &owners {
            if !unique.insert(&owner.signing.ed25519)
                || !unique.insert(&owner.signing.ml_dsa_65)
                || !unique.insert(&owner.encryption)
            {
                return Err(Error::Recipient);
            }
        }
        let secret = random::<32>()?;
        let (content, key) = Content::seal(&SCOPE, secret.as_slice())?;
        let id = fingerprint(&(SCOPE, &owners, &content))?;
        let shares = Zeroizing::new(
            Gf256::split_bytes(THRESHOLD, COUNT, key.as_slice(), rng()?)
                .map_err(|_| Error::Recovery)?,
        );
        let mut sealed = Vec::new();
        for (slot, owner) in owners.iter().enumerate() {
            sealed.push(wrap(
                &owner.encryption,
                &(SCOPE, "deposit", &id, slot),
                &shares[slot],
            )?);
        }
        let backup = Backup {
            scope: SCOPE.into(),
            owners,
            content,
            sealed: sealed.try_into().map_err(|_| Error::Invalid)?,
        };
        let signature = self
            .signer
            .sign(&(SCOPE, "archive", fingerprint(&backup)?))?;
        let archive = Archive { backup, signature };
        Ok(json!({"archive":archive,"archive_id":fingerprint(&archive)?}))
    }
    fn check(&self, archive: &Archive) -> Result<&Authorization> {
        let policy = self.policy.as_ref().ok_or(Error::Denied)?;
        if archive.backup.scope != SCOPE || policy.archive_id != fingerprint(archive)? {
            return Err(Error::Stale);
        }
        if archive
            .backup
            .owners
            .iter()
            .any(|o| o.encryption == policy.destination)
        {
            return Err(Error::Recipient);
        }
        check_both(
            &policy.dealer,
            &(SCOPE, "archive", fingerprint(&archive.backup)?),
            &archive.signature,
        )?;
        Ok(policy)
    }
    fn contribute(&self, archive: &Archive, slot: usize) -> Result<Value> {
        let policy = self.check(archive)?;
        let backup = &archive.backup;
        if !policy.active[slot] || backup.owners[slot] != self.contact() {
            return Err(Error::Denied);
        }
        let id = fingerprint(&(SCOPE, &backup.owners, &backup.content))?;
        let share = self
            .device
            .open(&backup.sealed[slot], &(SCOPE, "deposit", &id, slot))?;
        let context = (SCOPE, "restore", fingerprint(policy)?, slot);
        let envelope = wrap(&policy.destination, &context, &share)?;
        let signature = self.signer.sign(&(&context, &envelope))?;
        Ok(json!(Contribution {
            slot,
            envelope,
            signature
        }))
    }
    fn restore(&self, archive: &Archive, contributions: Vec<Contribution>) -> Result<Value> {
        let policy = self.check(archive)?;
        if self.device.public() != policy.destination
            || !(THRESHOLD..=COUNT).contains(&contributions.len())
        {
            return Err(Error::Denied);
        }
        let mut people = BTreeSet::new();
        let mut shares = Zeroizing::new(Vec::new());
        for contribution in contributions {
            let slot = contribution.slot;
            if slot >= COUNT || !policy.active[slot] || !people.insert(slot) {
                return Err(Error::Denied);
            }
            let owner = &archive.backup.owners[slot];
            let context = (SCOPE, "restore", fingerprint(policy)?, slot);
            check_both(
                &owner.signing,
                &(&context, &contribution.envelope),
                &contribution.signature,
            )?;
            let mut share = self.device.open(&contribution.envelope, &context)?;
            // Gf256::split_bytes prefixes the default shares with IDs 1..=5.
            if share.len() != 33 || usize::from(share[0]) != slot + 1 {
                return Err(Error::Recovery);
            }
            shares.push(std::mem::take(&mut *share));
        }
        let key =
            Zeroizing::new(Gf256::combine_bytes(shares.as_slice()).map_err(|_| Error::Recovery)?);
        let value = archive.backup.content.open(&SCOPE, &key)?;
        if value.len() != 32 {
            return Err(Error::Recovery);
        }
        Ok(json!({"verified":true,"distinct_owners":people.len(),"mode":"ordinary_reconstruction"}))
    }
    pub fn request(&mut self, input: &[u8]) -> Result<Value> {
        if self.spent {
            return Err(Error::Stale);
        }
        let req = crate::wire::parse(input)?;
        let result = match req {
            Request::Public {} => return Ok(json!(self.contact())),
            Request::Authorize { policy } if self.kind != Kind::Dealer && self.policy.is_none() => {
                if policy.active.iter().filter(|v| **v).count() < THRESHOLD {
                    return Err(Error::Denied);
                }
                self.policy = Some(*policy);
                return Ok(json!(true));
            }
            Request::Create { owners } if self.kind == Kind::Dealer => self.create(*owners)?,
            Request::Contribute { archive } => {
                let Kind::Custodian(slot) = self.kind else {
                    return Err(Error::Denied);
                };
                self.contribute(&archive, slot)?
            }
            Request::Restore {
                archive,
                contributions,
            } if self.kind == Kind::Destination => self.restore(&archive, contributions)?,
            _ => return Err(Error::Denied),
        };
        self.spent = true;
        Ok(result)
    }
}
