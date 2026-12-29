//! Test-only signature-policy cutover. The original signed ciphertext and both
//! envelope routes are retained. The checkpoint lives outside simulated storage.
use super::*;

const SCOPE: &str = "demo-01/production/a/2/value";
const LEGACY: &str = "migration-v1/ed25519";
const REQUIRED: &str = "migration-v2/ed25519-mldsa65";

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Original {
    field: Field,
    signature: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Plan {
    source: String,
    from: String,
    to: String,
    scope: String,
    epoch: u32,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Staged {
    original: Original,
    plan: Plan,
    authorization: Signatures,
    reader: Option<Signatures>,
    recovery: Option<Signatures>,
}

struct Trust {
    source: String,
    legacy_author: String,
    approver: PublicKeys,
    reader: PublicKeys,
    recovery: PublicKeys,
    committed: Option<String>,
}
impl Trust {
    fn verify_source(&self, old: &Original) -> Result<()> {
        if self.source != fingerprint(old)? {
            return Err(Error::Stale);
        }
        verify(
            &self.legacy_author,
            &(LEGACY, SCOPE, &old.field),
            &old.signature,
        )
    }
    fn check_plan(&self, stage: &Staged) -> Result<String> {
        self.verify_source(&stage.original)?;
        let plan = &stage.plan;
        if plan.source != self.source
            || plan.from != LEGACY
            || plan.to != REQUIRED
            || plan.scope != SCOPE
            || plan.epoch != 2
        {
            return Err(Error::Invalid);
        }
        check_both(&self.approver, &("authorize", plan), &stage.authorization)?;
        fingerprint(&(plan, &stage.authorization))
    }
    fn activate(&mut self, stage: &Staged) -> Result<bool> {
        let id = self.check_plan(stage)?;
        check_both(
            &self.reader,
            &("reader", &id),
            stage.reader.as_ref().ok_or(Error::Denied)?,
        )?;
        check_both(
            &self.recovery,
            &("recovery", &id),
            stage.recovery.as_ref().ok_or(Error::Recovery)?,
        )?;
        let digest = fingerprint(stage)?;
        match &self.committed {
            None => {
                self.committed = Some(digest);
                Ok(true)
            }
            Some(current) if current == &digest => Ok(false),
            Some(_) => Err(Error::Stale),
        }
    }
    fn read_legacy(&self, old: &Original) -> Result<()> {
        if self.committed.is_some() {
            return Err(Error::Stale);
        }
        self.verify_source(old)
    }
}

fn witness(
    trust: &Trust,
    staged: &Staged,
    device: &Device,
    signer: &DualAuthor,
    recovery: bool,
) -> Result<Signatures> {
    let id = trust.check_plan(staged)?;
    let field = &staged.original.field;
    let (purpose, key) = if recovery {
        (
            "recovery",
            device.open(&field.recovery, &(SCOPE, "recovery"))?,
        )
    } else {
        ("reader", device.open(&field.owner, &(SCOPE, "owner"))?)
    };
    field.encrypted.open(&SCOPE, &key)?;
    signer.sign(&(purpose, id))
}

#[test]
fn resume_only_after_both_witnesses_and_prevent_legacy_rollback() -> Result<()> {
    let old_writer = Author::new()?;
    let approver = DualAuthor::new()?;
    let reader = DualAuthor::new()?;
    let recovery = DualAuthor::new()?;
    let recipient = Device::new()?;
    let backup = Device::new()?;
    let targets = WriteTargets {
        owner: recipient.public(),
        recovery: backup.public(),
    };
    let field = targets.encrypt(SCOPE, "synthetic-migration")?;
    let signature = old_writer.sign(&(LEGACY, SCOPE, &field))?;
    let original = Original { field, signature };
    let mut trust = Trust {
        source: fingerprint(&original)?,
        legacy_author: old_writer.public(),
        approver: approver.public(),
        reader: reader.public(),
        recovery: recovery.public(),
        committed: None,
    };
    drop(old_writer);
    let plan = Plan {
        source: trust.source.clone(),
        from: LEGACY.into(),
        to: REQUIRED.into(),
        scope: SCOPE.into(),
        epoch: 2,
    };
    let authorization = approver.sign(&("authorize", &plan))?;
    let mut staged = Staged {
        original: original.clone(),
        plan,
        authorization,
        reader: None,
        recovery: None,
    };
    assert_eq!(trust.activate(&staged), Err(Error::Denied));
    staged.reader = Some(witness(&trust, &staged, &recipient, &reader, false)?);
    assert_eq!(trust.activate(&staged), Err(Error::Recovery));
    trust.read_legacy(&original)?;
    let saved = bytes(&staged)?;
    drop(staged);
    let mut resumed: Staged = serde_json::from_slice(&saved).unwrap();
    resumed.recovery = resumed.reader.clone();
    assert_eq!(trust.activate(&resumed), Err(Error::Signature));
    assert!(witness(&trust, &resumed, &recipient, &recovery, true).is_err());
    resumed.recovery = Some(witness(&trust, &resumed, &backup, &recovery, true)?);
    let mut downgraded = resumed.clone();
    downgraded.plan.to = LEGACY.into();
    downgraded.authorization = approver.sign(&("authorize", &downgraded.plan))?;
    assert_eq!(trust.activate(&downgraded), Err(Error::Invalid));
    let mut swapped = resumed.clone();
    swapped.original.field.recovery = swapped.original.field.owner.clone();
    assert_eq!(trust.activate(&swapped), Err(Error::Stale));
    assert!(trust.committed.is_none());
    assert!(trust.activate(&resumed)?);
    assert!(!trust.activate(&resumed)?);
    assert_eq!(trust.read_legacy(&original), Err(Error::Stale));
    // Historical signatures remain verifiable independently of serving policy.
    trust.verify_source(&original)?;
    assert_eq!(bytes(&original)?, bytes(&resumed.original)?);
    Ok(())
}
