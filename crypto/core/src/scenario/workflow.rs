//! One fixed policy. Data keys never enter the transport, even for denied probes.
use super::*;
use identity::Role::*;
use subtle::ConstantTimeEq;

const BASE: [&str; 3] = ["staging/a/1", "production/a/1", "production/b/1"];
const CURRENT: &str = "production/a/2";
const PURPOSES: [&str; 2] = ["name", "value"];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Signed<T> {
    body: T,
    signature: Signatures,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    scope: String,
    fields: [Field; 2],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Baseline {
    roster: String,
    records: [Record; 3],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    base: Signed<Baseline>,
    replacement: Record,
}
pub(super) type Approved = Signed<Signed<Proposal>>;
pub(super) type Covered = Signed<Approved>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Delivery {
    evidence: Covered,
    deployment: [Envelope; 2],
    comparison: Envelope,
}
pub(super) type Release = Signed<Delivery>;

impl Approved {
    fn proposal(&self) -> &Proposal {
        &self.body.body
    }
}

impl Proposal {
    fn records(&self) -> impl Iterator<Item = &Record> {
        self.base.body.records.iter().chain([&self.replacement])
    }
}
impl Endpoint {
    fn require(&self, role: Role) -> Result<()> {
        if self.role != role {
            return Err(Error::Denied);
        }
        self.roster()?;
        Ok(())
    }
    fn sign<T: Serialize>(&self, action: &str, body: T) -> Result<Signed<T>> {
        let signature =
            self.signer
                .sign(&(PROFILE, &self.roster()?.id, action, fingerprint(&body)?))?;
        Ok(Signed { body, signature })
    }
    fn check<T: Serialize>(&self, role: Role, action: &str, signed: &Signed<T>) -> Result<()> {
        let roster = self.roster()?;
        roster.verify(
            role,
            &(PROFILE, &roster.id, action, fingerprint(&signed.body)?),
            &signed.signature,
        )
    }
    fn context(&self, scope: &str, purpose: &str) -> Result<String> {
        fingerprint(&(PROFILE, &self.roster()?.id, scope, purpose))
    }
    fn generate(&self, scope: &str) -> Result<Record> {
        let roster = self.roster()?;
        let targets = WriteTargets {
            owner: roster.keys(Owner).encryption.clone(),
            recovery: roster.keys(Recovery).encryption.clone(),
        };
        let name = if scope == BASE[2] {
            "DEMO_OTHER_TOKEN"
        } else {
            "DEMO_QUEUE_TOKEN"
        };
        // Each producer generates a fresh sample locally. No executable contains
        // the prior value or a shared secret fixture.
        let sample = zeroize::Zeroizing::new(encode(random::<32>()?.as_slice()));
        Ok(Record {
            scope: scope.into(),
            fields: [
                targets.encrypt(&self.context(scope, "name")?, name)?,
                targets.encrypt(&self.context(scope, "value")?, &sample)?,
            ],
        })
    }
    pub fn seed(&self) -> Result<Signed<Baseline>> {
        self.require(Owner)?;
        self.sign(
            "baseline",
            Baseline {
                roster: self.roster()?.id.clone(),
                records: [
                    self.generate(BASE[0])?,
                    self.generate(BASE[1])?,
                    self.generate(BASE[2])?,
                ],
            },
        )
    }
    fn check_base(&self, base: &Signed<Baseline>) -> Result<()> {
        self.check(Owner, "baseline", base)?;
        if base.body.roster != self.roster()?.id
            || !base.body.records.iter().map(|r| r.scope.as_str()).eq(BASE)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn write(&self, base: Signed<Baseline>) -> Result<Signed<Proposal>> {
        self.require(Writer)?;
        self.check_base(&base)?;
        self.sign(
            "replace",
            Proposal {
                base,
                replacement: self.generate(CURRENT)?,
            },
        )
    }
    fn check_write(&self, change: &Signed<Proposal>) -> Result<()> {
        self.check_base(&change.body.base)?;
        if change.body.replacement.scope != CURRENT {
            return Err(Error::Denied);
        }
        self.check(Writer, "replace", change)
    }
    pub fn approve(&self, change: Signed<Proposal>) -> Result<Approved> {
        self.require(Approver)?;
        self.check_write(&change)?;
        self.sign("approve", change)
    }
    fn check_approval(&self, approval: &Approved) -> Result<()> {
        self.check_write(&approval.body)?;
        self.check(Approver, "approve", approval)
    }
    fn open_route(&self, record: &Record, i: usize, recovery: bool) -> Result<Secret> {
        let ctx = self.context(&record.scope, PURPOSES[i])?;
        let field = &record.fields[i];
        let key = if recovery {
            self.device.open(&field.recovery, &(&ctx, "recovery"))?
        } else {
            self.device.open(&field.owner, &(&ctx, "owner"))?
        };
        field.encrypted.open(&ctx, &key)?;
        Ok(key)
    }
    pub fn attest(&self, approval: Approved) -> Result<Covered> {
        self.require(Recovery)?;
        self.check_approval(&approval)?;
        for record in approval.proposal().records() {
            for i in 0..2 {
                self.open_route(record, i, true)?;
            }
        }
        self.sign("coverage", approval)
    }
    fn check_coverage(&self, evidence: &Covered, checkpoint: &str) -> Result<()> {
        self.check_approval(&evidence.body)?;
        self.check(Recovery, "coverage", evidence)?;
        if fingerprint(&evidence.body)? != checkpoint {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn grant(&self, evidence: Covered, checkpoint: &str) -> Result<Release> {
        self.require(Owner)?;
        self.check_coverage(&evidence, checkpoint)?;
        let change = evidence.body.proposal();
        let roster = self.roster()?;
        let digest = fingerprint(&evidence)?;
        for record in &change.base.body.records {
            for i in 0..2 {
                self.open_route(record, i, false)?;
            }
        }
        let current = &change.replacement;
        let protect = |i: usize| {
            let key = self.open_route(current, i, false)?;
            wrap(
                &roster.keys(Deployment).encryption,
                &(&digest, CURRENT, PURPOSES[i], Deployment),
                &key,
            )
        };
        let read = |r: &Record| {
            let key = self.open_route(r, 1, false)?;
            r.fields[1]
                .encrypted
                .open(&self.context(&r.scope, "value")?, &key)
        };
        let equal = read(&change.base.body.records[0])?
            .as_slice()
            .ct_eq(read(current)?.as_slice());
        let comparison = wrap(
            &roster.keys(Developer).encryption,
            &(&digest, BASE[0], CURRENT, Developer),
            &[equal.unwrap_u8()],
        )?;
        let deployment = [protect(0)?, protect(1)?];
        self.sign(
            "activate",
            Delivery {
                evidence,
                deployment,
                comparison,
            },
        )
    }
    pub fn inspect(&self, release: &Release, checkpoint: &str) -> Result<Value> {
        let grant = &release.body;
        self.check_coverage(&grant.evidence, checkpoint)?;
        self.check(Owner, "activate", release)?;
        let digest = fingerprint(&grant.evidence)?;
        let change = grant.evidence.body.proposal();
        let mut opened = 0;
        // Test the actual recipient keys, even for roles denied by the policy.
        for record in change.records() {
            for i in 0..2 {
                if self.open_route(record, i, false).is_ok() != (self.role == Owner)
                    || self.open_route(record, i, true).is_ok() != (self.role == Recovery)
                {
                    return Err(Error::Denied);
                }
            }
        }
        for (i, purpose) in PURPOSES.iter().enumerate() {
            let result = self.device.open(
                &grant.deployment[i],
                &(&digest, CURRENT, purpose, Deployment),
            );
            if self.role != Deployment {
                if result.is_ok() {
                    return Err(Error::Denied);
                }
                continue;
            }
            let key = result?;
            for record in change.records() {
                for (j, other) in PURPOSES.iter().enumerate() {
                    let ctx = self.context(&record.scope, other)?;
                    let value = record.fields[j].encrypted.open(&ctx, &key);
                    if record.scope == CURRENT && i == j {
                        let value = value?;
                        if (i == 0 && value.as_slice() != b"DEMO_QUEUE_TOKEN")
                            || (i == 1 && value.len() != 44)
                        {
                            return Err(Error::Invalid);
                        }
                        opened += 1;
                    } else if value.is_ok() {
                        return Err(Error::Denied);
                    }
                }
            }
        }
        let result = self
            .device
            .open(&grant.comparison, &(&digest, BASE[0], CURRENT, Developer));
        let answer = if self.role == Developer {
            match result?.as_slice() {
                [0] => Some("different"),
                [1] => Some("equal"),
                _ => return Err(Error::Invalid),
            }
        } else {
            if result.is_ok() {
                return Err(Error::Denied);
            }
            None
        };
        Ok(
            json!({"role":self.role,"deployment_fields":opened,"comparison":answer,
            "owner_route": self.role==Owner, "recovery_route":self.role==Recovery}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn enroll() -> Result<BTreeMap<Role, Endpoint>> {
        let mut endpoints = BTreeMap::new();
        let mut directory = Directory::new();
        let mut pins = Pins::new();
        for role in identity::ROLES {
            let mut identity = Identity::new(role)?;
            let mut device = Endpoint::new(role)?;
            let proof = device.prove(identity.public())?;
            let challenge = identity.challenge(proof)?;
            let issued = identity.certify(device.answer(challenge)?)?;
            let certificate = serde_json::from_value(issued["certificate"].clone()).unwrap();
            directory.insert(role, certificate);
            pins.insert(role, issued["pin"].as_str().unwrap().to_string());
            endpoints.insert(role, device);
        }
        for device in endpoints.values_mut() {
            device.bind(directory.clone(), pins.clone())?;
        }
        Ok(endpoints)
    }

    #[test]
    fn signed_writer_change_cannot_skip_either_owner_route() -> Result<()> {
        let devices = enroll()?;
        let writer = &devices[&Writer];
        let admin = &devices[&Owner];
        let recovery = &devices[&Recovery];
        for damage_recovery in [true, false] {
            // A writer can legitimately sign a bad envelope. Authorship and
            // approval alone must never suffice for coverage or activation.
            let mut proposal = writer.write(admin.seed()?)?.body;
            let unrelated = writer.generate(CURRENT)?;
            let value = &mut proposal.replacement.fields[1];
            if damage_recovery {
                value.recovery = unrelated.fields[1].recovery.clone();
            } else {
                value.owner = unrelated.fields[1].owner.clone();
            }
            let approval = devices[&Approver].approve(writer.sign("replace", proposal)?)?;
            let checkpoint = fingerprint(&approval)?;
            let evidence = recovery.attest(approval);
            if damage_recovery {
                assert!(matches!(evidence, Err(Error::Denied)));
            } else {
                assert!(matches!(
                    admin.grant(evidence?, &checkpoint),
                    Err(Error::Denied)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn release_is_bound_to_the_approved_roster_and_checkpoint() -> Result<()> {
        let devices = enroll()?;
        let owner = &devices[&Owner];
        let change = devices[&Writer].write(owner.seed()?)?;
        let approval = devices[&Approver].approve(change)?;
        let checkpoint = fingerprint(&approval)?;
        let evidence = devices[&Recovery].attest(approval)?;
        let release = owner.grant(evidence, &checkpoint)?;
        let service = &devices[&Deployment];
        assert_eq!(
            service.inspect(&release, &checkpoint)?["deployment_fields"],
            2
        );
        assert_eq!(service.inspect(&release, "prior"), Err(Error::Stale));
        let other = enroll()?;
        assert!(other[&Deployment].inspect(&release, &checkpoint).is_err());
        let serialized = bytes(&release)?;
        for name in ["DEMO_QUEUE_TOKEN", "DEMO_OTHER_TOKEN"] {
            assert!(!serialized.windows(name.len()).any(|s| s == name.as_bytes()));
        }
        // Verify absence of the actual random plaintext without returning it to Dart.
        for record in release.body.evidence.body.proposal().records() {
            let key = owner.open_route(record, 1, false)?;
            let plaintext = record.fields[1]
                .encrypted
                .open(&owner.context(&record.scope, "value")?, &key)?;
            assert!(
                !serialized
                    .windows(plaintext.len())
                    .any(|s| s == plaintext.as_slice())
            );
        }
        Ok(())
    }
}
