//! Synthetic machine-only recovery. A quorum reconstructs only an HPKE
//! envelope. Its intended workload was pinned before the archive was created.
use super::*;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use vsss_rs::Gf256;
use zeroize::Zeroizing;

const SUITE: &str = "envarin.poc/standby-v1/xwing-aes256gcm-ed25519-mldsa65";
const SCOPE: &str = "demo-01/production/a/2/value/epoch-1";
const N: usize = 5;
const K: usize = 3;
const TTL: u64 = 300;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Contact {
    signing: PublicKeys,
    encryption: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    issuer: Contact,
    dealer: Contact,
    workload: Contact,
    custodians: [Contact; N],
}
impl Roster {
    fn check(&self) -> Result<()> {
        let mut keys = BTreeSet::new();
        for c in [&self.issuer, &self.dealer, &self.workload]
            .into_iter()
            .chain(self.custodians.iter())
        {
            for key in [&c.signing.ed25519, &c.signing.ml_dsa_65, &c.encryption] {
                if !keys.insert(key) {
                    return Err(Error::Recipient);
                }
            }
        }
        Ok(())
    }
    fn id(&self) -> Result<String> {
        fingerprint(&(SUITE, SCOPE, K, self))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    suite: String,
    scope: String,
    roster: String,
    content: Content,
    deposits: [Envelope; N],
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    backup: Backup,
    signature: Signatures,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    archive: String,
    nonce: String,
    signature: Signatures,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    claim: Claim,
    operation: String,
    issued: u64,
    expires: u64,
    active: [bool; N],
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    order: Order,
    signature: Signatures,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Vote {
    slot: usize,
    envelope: Envelope,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Public {},
    Bind {
        roster: Box<Roster>,
    },
    Create {},
    Checkpoint {
        archive_id: String,
    },
    Claim {
        archive: Box<Archive>,
    },
    Approve {
        archive: Box<Archive>,
        claim: Claim,
        active: [bool; N],
    },
    Contribute {
        archive: Box<Archive>,
        permit: Box<Permit>,
    },
    Restore {
        archive: Box<Archive>,
        permit: Box<Permit>,
        votes: Vec<Vote>,
    },
}
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Dealer,
    Issuer,
    Workload,
    Custodian(usize),
}

pub struct Standby {
    role: Role,
    signer: DualAuthor,
    device: Device,
    roster: Option<Roster>,
    checkpoint: Option<String>,
    pending: Option<String>,
    spent: bool,
}
impl Standby {
    #[cfg(unix)]
    pub(super) fn resume_workload(signer: DualAuthor, device: Device) -> Self {
        Self {
            role: Role::Workload,
            signer,
            device,
            roster: None,
            checkpoint: None,
            pending: None,
            spent: false,
        }
    }
    pub fn new(role: &str) -> Result<Self> {
        let role = match role {
            "dealer" => Role::Dealer,
            "issuer" => Role::Issuer,
            "workload" => Role::Workload,
            _ => Role::Custodian(
                role.parse::<usize>()
                    .ok()
                    .filter(|i| *i < N)
                    .ok_or(Error::Invalid)?,
            ),
        };
        Ok(Self {
            role,
            signer: DualAuthor::new()?,
            device: Device::new()?,
            roster: None,
            checkpoint: None,
            pending: None,
            spent: false,
        })
    }
    fn contact(&self) -> Contact {
        Contact {
            signing: self.signer.public(),
            encryption: self.device.public(),
        }
    }
    fn bind(&mut self, roster: Roster) -> Result<()> {
        if self.roster.is_some() {
            return Err(Error::Denied);
        }
        roster.check()?;
        let expected = match self.role {
            Role::Dealer => &roster.dealer,
            Role::Issuer => &roster.issuer,
            Role::Workload => &roster.workload,
            Role::Custodian(i) => &roster.custodians[i],
        };
        if *expected != self.contact() {
            return Err(Error::Recipient);
        }
        self.roster = Some(roster);
        Ok(())
    }
    fn roster(&self) -> Result<&Roster> {
        self.roster.as_ref().ok_or(Error::Denied)
    }
    fn create(&self) -> Result<Archive> {
        let roster = self.roster()?;
        let id = roster.id()?;
        let (content, key) = Content::seal(&(SUITE, SCOPE, &id), random::<32>()?.as_slice())?;
        let ctx = (SUITE, SCOPE, &id, fingerprint(&content)?);
        let sealed = wrap(&roster.workload.encryption, &("workload", &ctx), &key)?;
        drop(key);
        // No share is ever produced from the raw data key.
        let shares = Zeroizing::new(
            Gf256::split_bytes(K, N, bytes(&sealed)?, rng()?).map_err(|_| Error::Recovery)?,
        );
        let mut deposits = Vec::new();
        for (i, custodian) in roster.custodians.iter().enumerate() {
            deposits.push(wrap(
                &custodian.encryption,
                &("deposit", &ctx, i),
                &shares[i],
            )?);
        }
        let backup = Backup {
            suite: SUITE.into(),
            scope: SCOPE.into(),
            roster: id,
            content,
            deposits: deposits.try_into().map_err(|_| Error::Invalid)?,
        };
        let signature = self
            .signer
            .sign(&(SUITE, "archive", fingerprint(&backup)?))?;
        Ok(Archive { backup, signature })
    }
    fn verify_archive(&self, archive: &Archive) -> Result<String> {
        let roster = self.roster()?;
        let backup = &archive.backup;
        let digest = fingerprint(archive)?;
        if self.checkpoint.as_ref() != Some(&digest)
            || backup.scope != SCOPE
            || backup.suite != SUITE
            || backup.roster != roster.id()?
        {
            return Err(Error::Stale);
        }
        check_both(
            &roster.dealer.signing,
            &(SUITE, "archive", fingerprint(backup)?),
            &archive.signature,
        )?;
        Ok(digest)
    }
    fn verify_claim(&self, archive: &Archive, claim: &Claim) -> Result<()> {
        if claim.archive != self.verify_archive(archive)? || decode(&claim.nonce)?.len() != 32 {
            return Err(Error::Stale);
        }
        check_both(
            &self.roster()?.workload.signing,
            &(SUITE, "claim", &claim.archive, &claim.nonce),
            &claim.signature,
        )
    }
    fn verify_permit(&self, archive: &Archive, permit: &Permit, now: u64) -> Result<String> {
        let order = &permit.order;
        self.verify_claim(archive, &order.claim)?;
        check_both(
            &self.roster()?.issuer.signing,
            &(SUITE, "permit", order),
            &permit.signature,
        )?;
        if order.operation != "restore-to-standby"
            || order.issued > now
            || order.expires <= now
            || order.issued.checked_add(TTL) != Some(order.expires)
            || order.active.iter().filter(|v| **v).count() < K
        {
            return Err(Error::Denied);
        }
        fingerprint(permit)
    }
    fn fragment(&self, backup: &Backup, i: usize) -> Result<Secret> {
        let ctx = (SUITE, SCOPE, &backup.roster, fingerprint(&backup.content)?);
        self.device.open(&backup.deposits[i], &("deposit", &ctx, i))
    }
    fn contribute(&self, archive: &Archive, permit: &Permit, now: u64) -> Result<Vote> {
        let Role::Custodian(slot) = self.role else {
            return Err(Error::Denied);
        };
        let digest = self.verify_permit(archive, permit, now)?;
        if !permit.order.active[slot] {
            return Err(Error::Denied);
        }
        let fragment = self.fragment(&archive.backup, slot)?;
        let ctx = (SUITE, "vote", digest, slot);
        let envelope = wrap(&self.roster()?.workload.encryption, &ctx, &fragment)?;
        let signature = self.signer.sign(&(&ctx, &envelope))?;
        Ok(Vote {
            slot,
            envelope,
            signature,
        })
    }
    fn restore(
        &self,
        archive: &Archive,
        permit: &Permit,
        votes: &[Vote],
        now: u64,
    ) -> Result<Value> {
        if self.role != Role::Workload
            || self.pending.as_ref() != Some(&permit.order.claim.nonce)
            || !(K..=N).contains(&votes.len())
        {
            return Err(Error::Denied);
        }
        let digest = self.verify_permit(archive, permit, now)?;
        let roster = self.roster()?;
        let mut people = BTreeSet::new();
        let mut fragments = Zeroizing::new(Vec::new());
        for v in votes {
            let i = v.slot;
            if i >= N || !people.insert(i) || !permit.order.active[i] {
                return Err(Error::Denied);
            }
            let ctx = (SUITE, "vote", &digest, i);
            check_both(
                &roster.custodians[i].signing,
                &(&ctx, &v.envelope),
                &v.signature,
            )?;
            let mut fragment = self.device.open(&v.envelope, &ctx)?;
            if fragment.first() != Some(&((i + 1) as u8)) || fragment.len() > 4096 {
                return Err(Error::Recovery);
            }
            fragments.push(std::mem::take(&mut *fragment));
        }
        let envelope = reconstruct(&fragments)?;
        let backup = &archive.backup;
        let ctx = (SUITE, SCOPE, &backup.roster, fingerprint(&backup.content)?);
        let key = self.device.open(&envelope, &("workload", &ctx))?;
        let value = backup.content.open(&(SUITE, SCOPE, &backup.roster), &key)?;
        if value.len() != 32 {
            return Err(Error::Recovery);
        }
        Ok(json!({"mode":"pre_enrolled_workload","verified":true,"distinct_owners":people.len()}))
    }
    pub fn request(&mut self, input: &[u8]) -> Result<Value> {
        let req = crate::wire::parse(input)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Stale)?
            .as_secs();
        self.run(req, now)
    }
    fn run(&mut self, req: Request, now: u64) -> Result<Value> {
        if self.spent {
            return Err(Error::Stale);
        }
        let result = match req {
            Request::Public {} => return Ok(json!(self.contact())),
            Request::Bind { roster } => {
                self.bind(*roster)?;
                return Ok(json!(true));
            }
            Request::Create {} if self.role == Role::Dealer => {
                let archive = self.create()?;
                json!({"archive":archive,"archive_id":fingerprint(&archive)?})
            }
            Request::Checkpoint { archive_id } if self.checkpoint.is_none() => {
                self.roster()?;
                if decode(&archive_id)?.len() != 32 {
                    return Err(Error::Invalid);
                }
                self.checkpoint = Some(archive_id);
                return Ok(json!(true));
            }
            Request::Claim { archive } if self.role == Role::Workload && self.pending.is_none() => {
                let archive = self.verify_archive(&archive)?;
                let nonce = encode(random::<32>()?.as_slice());
                let signature = self.signer.sign(&(SUITE, "claim", &archive, &nonce))?;
                self.pending = Some(nonce.clone());
                return Ok(json!(Claim {
                    archive,
                    nonce,
                    signature
                }));
            }
            Request::Approve {
                archive,
                claim,
                active,
            } if self.role == Role::Issuer => {
                self.verify_claim(&archive, &claim)?;
                if active.iter().filter(|v| **v).count() < K {
                    return Err(Error::Denied);
                }
                let order = Order {
                    claim,
                    operation: "restore-to-standby".into(),
                    issued: now,
                    expires: now.checked_add(TTL).ok_or(Error::Stale)?,
                    active,
                };
                let signature = self.signer.sign(&(SUITE, "permit", &order))?;
                json!(Permit { order, signature })
            }
            Request::Contribute { archive, permit } => {
                json!(self.contribute(&archive, &permit, now)?)
            }
            Request::Restore {
                archive,
                permit,
                votes,
            } => self.restore(&archive, &permit, &votes, now)?,
            _ => return Err(Error::Denied),
        };
        self.spent = true;
        Ok(result)
    }
}
fn reconstruct(fragments: &[Vec<u8>]) -> Result<Envelope> {
    if fragments.len() < K || fragments.iter().any(|f| f.len() != fragments[0].len()) {
        return Err(Error::Recovery);
    }
    let ciphertext = Gf256::combine_bytes(fragments).map_err(|_| Error::Recovery)?;
    serde_json::from_slice(&ciphertext).map_err(|_| Error::Recovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn even_all_five_custodians_recover_only_the_workload_envelope() -> Result<()> {
        let dealer = Standby::new("dealer")?;
        let mut issuer = Standby::new("issuer")?;
        let mut workload = Standby::new("workload")?;
        let mut owners = (0..N)
            .map(|i| Standby::new(&i.to_string()))
            .collect::<Result<Vec<_>>>()?;
        let roster = Roster {
            issuer: issuer.contact(),
            dealer: dealer.contact(),
            workload: workload.contact(),
            custodians: std::array::from_fn(|i| owners[i].contact()),
        };
        let mut dealer = dealer;
        dealer.bind(roster.clone())?;
        let archive = dealer.create()?;
        drop(dealer);
        for endpoint in owners.iter_mut().chain([&mut workload, &mut issuer]) {
            endpoint.bind(roster.clone())?;
            endpoint.checkpoint = Some(fingerprint(&archive)?);
        }
        let fragments = Zeroizing::new(
            owners
                .iter()
                .enumerate()
                .map(|(i, c)| c.fragment(&archive.backup, i))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .map(|mut f| std::mem::take(&mut *f))
                .collect::<Vec<_>>(),
        );
        let sealed = reconstruct(&fragments)?;
        let b = &archive.backup;
        let ctx = (SUITE, SCOPE, &b.roster, fingerprint(&b.content)?);
        for endpoint in owners.iter().chain([&issuer]) {
            assert!(endpoint.device.open(&sealed, &("workload", &ctx)).is_err());
        }
        // Every possible valid group must yield the same sealed bytes.
        for i in 0..N {
            for j in i + 1..N {
                for k in j + 1..N {
                    let group = Zeroizing::new(vec![
                        fragments[i].clone(),
                        fragments[j].clone(),
                        fragments[k].clone(),
                    ]);
                    assert_eq!(bytes(&reconstruct(&group)?)?, bytes(&sealed)?);
                }
            }
        }
        let claim = serde_json::from_value(workload.run(
            Request::Claim {
                archive: Box::new(archive.clone()),
            },
            100,
        )?)
        .unwrap();
        let permit: Permit = serde_json::from_value(issuer.run(
            Request::Approve {
                archive: Box::new(archive.clone()),
                claim,
                active: [true; N],
            },
            100,
        )?)
        .unwrap();
        assert!(owners[0].contribute(&archive, &permit, 99).is_err());
        assert!(owners[0].contribute(&archive, &permit, 100 + TTL).is_err());
        let votes = owners[..K]
            .iter()
            .map(|o| o.contribute(&archive, &permit, 101))
            .collect::<Result<Vec<_>>>()?;
        assert!(
            workload
                .restore(&archive, &permit, &votes, 100 + TTL)
                .is_err()
        );
        assert_eq!(
            workload.restore(&archive, &permit, &votes, 101)?["verified"],
            true
        );
        Ok(())
    }
}
