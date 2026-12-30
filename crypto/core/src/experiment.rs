//! Synthetic experiment. Each peer plays multiple roles with separate keys.
//! The caller supplies independent pins and a trusted current receipt.
use crate::{Error, Result, primitives::*};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

const PROFILE: &str = "envarin.poc/1/xwing-hkdf256-aes256gcm-ed25519";
const FIXTURE: &str = include_str!("../../../protocol/fixtures/restricted-v1.json");

#[derive(Deserialize)]
struct Fixture {
    project: String,
    records: Vec<Input>,
    expected: Expected,
}
#[derive(Deserialize)]
struct Input {
    #[serde(flatten)]
    scope: Scope,
    name: String,
    value: String,
}
#[derive(Deserialize)]
struct Expected {
    deployment: Scope,
    compare_against: Scope,
    comparison: String,
}
fn fixture() -> Result<Fixture> {
    serde_json::from_str(FIXTURE).map_err(|_| Error::Invalid)
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Scope {
    environment: String,
    entry: String,
    revision: u32,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Directory {
    identity: String,
    writer: String,
    approver: String,
    owner: String,
    deploy: String,
    developer: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    directory: Directory,
    certificate: String,
}
impl Enrollment {
    fn check(&self, pin: &str) -> Result<()> {
        if fingerprint(&self.directory.identity)? != pin {
            return Err(Error::Recipient);
        }
        verify(
            &self.directory.identity,
            &(PROFILE, "enroll", &self.directory),
            &self.certificate,
        )
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Record {
    scope: Scope,
    name: Field,
    value: Field,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Revision {
    profile: String,
    project: String,
    epoch: u32,
    author: String,
    records: Vec<Record>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Grant {
    recipient: String,
    scope: Scope,
    name: Envelope,
    value: Envelope,
    comparison: Envelope,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Store {
    revision: Revision,
    authored: String,
    approved: String,
    grant: Grant,
    provisioned: String,
}

// The signed manifest uses ordered, typed JSON. Arbitrary maps are never signed.
impl Revision {
    fn context(&self, scope: &Scope, field: &str) -> Result<String> {
        fingerprint(&(
            &self.profile,
            &self.project,
            self.epoch,
            &self.author,
            scope,
            field,
        ))
    }
}
// Keep the initial publication and holder only in the issuing session.
// Invitations never accept a caller-supplied revision, scope or comparison.
struct Active {
    initial: Store,
    holder: Device,
}

pub struct Peer {
    account: Mutex<crate::scenario::portable::Account>,
    session: Mutex<crate::session::Session>,
    active: Mutex<Option<Active>>,
    enrollment: Enrollment,
    writer: Author,
    approver: Author,
    owner: Author,
    deployment: Device,
    developer: Device,
}
impl Peer {
    pub fn new() -> Result<Self> {
        let identity = Author::new()?;
        let writer = Author::new()?;
        let approver = Author::new()?;
        let owner = Author::new()?;
        let deployment = Device::new()?;
        let developer = Device::new()?;
        let directory = Directory {
            identity: identity.public(),
            writer: writer.public(),
            approver: approver.public(),
            owner: owner.public(),
            deploy: deployment.public(),
            developer: developer.public(),
        };
        let certificate = identity.sign(&(PROFILE, "enroll", &directory))?;
        Ok(Self {
            active: Mutex::new(None),
            account: Mutex::default(),
            session: Mutex::default(),
            enrollment: Enrollment {
                directory,
                certificate,
            },
            writer,
            approver,
            owner,
            deployment,
            developer,
        })
    }
    fn pin(&self) -> Result<String> {
        fingerprint(&self.enrollment.directory.identity)
    }

    fn publish(&self, target: &Enrollment, pin: &str) -> Result<Store> {
        target.check(pin)?;
        let data = fixture()?;
        let mut revision = Revision {
            profile: PROFILE.into(),
            project: data.project.clone(),
            epoch: 1,
            author: self.pin()?,
            records: Vec::new(),
        };
        // Single owner and independent recovery device for this experiment only.
        let holder = Device::new()?;
        let recovery = Device::new()?;
        let targets = WriteTargets {
            owner: holder.public(),
            recovery: recovery.public(),
        };
        for row in &data.records {
            let name = targets.encrypt(&revision.context(&row.scope, "name")?, &row.name)?;
            let value = targets.encrypt(&revision.context(&row.scope, "value")?, &row.value)?;
            revision.records.push(Record {
                scope: row.scope.clone(),
                name,
                value,
            });
        }
        let authored = self.writer.sign(&("write", &revision))?;
        let digest = fingerprint(&revision)?;
        let approved = self.approver.sign(&("approve", &digest, &authored))?;
        for record in &revision.records {
            for (purpose, field) in [("name", &record.name), ("value", &record.value)] {
                check_recovery(
                    field,
                    &revision.context(&record.scope, purpose)?,
                    &holder,
                    &recovery,
                )?;
            }
        }
        let grant = provision(&revision, &holder, &target.directory, &data)?;
        let provisioned = self.owner.sign(&("grant", &digest, &approved, &grant))?;
        let initial = Store {
            revision,
            authored,
            approved,
            grant,
            provisioned,
        };
        *self.active.try_lock().map_err(|_| Error::Denied)? = Some(Active {
            initial: initial.clone(),
            holder,
        });
        Ok(initial)
    }

    fn invite(&self, target: &Enrollment, pin: &str, initial_receipt: &str) -> Result<Store> {
        target.check(pin)?;
        let active = self.active.try_lock().map_err(|_| Error::Denied)?;
        let Active { initial, holder } = active.as_ref().ok_or(Error::Denied)?;
        if fingerprint(initial)? != initial_receipt {
            return Err(Error::Stale);
        }
        let grant = provision(&initial.revision, holder, &target.directory, &fixture()?)?;
        let digest = fingerprint(&initial.revision)?;
        let provisioned = self
            .owner
            .sign(&("grant", &digest, &initial.approved, &grant))?;
        Ok(Store {
            grant,
            provisioned,
            ..initial.clone()
        })
    }

    fn consume(
        &self,
        source: &Enrollment,
        pin: &str,
        store: &Store,
        receipt: &str,
    ) -> Result<Value> {
        let data = fixture()?;
        let revision = &store.revision;
        let digest = verify_evidence(source, pin, store, receipt, &self.pin()?)?;
        let current = selected(revision, &data.expected.deployment)?;
        let wanted = data
            .records
            .iter()
            .find(|row| row.scope == current.scope)
            .ok_or(Error::Invalid)?;
        for (purpose, field, envelope, expected) in [
            ("name", &current.name, &store.grant.name, &wanted.name),
            ("value", &current.value, &store.grant.value, &wanted.value),
        ] {
            let context = revision.context(&current.scope, purpose)?;
            let aad = (&digest, &store.grant.recipient, &context, "deploy");
            let key = self.deployment.open(envelope, &aad)?;
            if *field.encrypted.open(&context, &key)? != expected.as_bytes()
                || self.developer.open(envelope, &aad).is_ok()
            {
                return Err(Error::Denied);
            }
            // Actually attempt decryption with the current key against every excluded field.
            for other in &revision.records {
                for (other_purpose, other_field) in [("name", &other.name), ("value", &other.value)]
                {
                    if other.scope == current.scope && purpose == other_purpose {
                        continue;
                    }
                    let other_ctx = revision.context(&other.scope, other_purpose)?;
                    if other_field.encrypted.open(&other_ctx, &key).is_ok() {
                        return Err(Error::Denied);
                    }
                }
            }
        }
        let comparison = self.developer.open(
            &store.grant.comparison,
            &(&digest, &store.grant.recipient, "compare-staging-current"),
        )?;
        let answer = match comparison.as_slice() {
            [0] => "different",
            [1] => "equal",
            _ => return Err(Error::Invalid),
        };
        if answer != data.expected.comparison {
            return Err(Error::Denied);
        }
        Ok(
            json!({"profile":PROFILE,"records":revision.records.len(),"scope":current.scope,
          "comparison":answer,"store_bytes":bytes(store)?.len(),
          "deployment_match":true,"excluded_fields_denied":true,"developer_decryption_denied":true}),
        )
    }
}

fn verify_evidence(
    source: &Enrollment,
    pin: &str,
    store: &Store,
    receipt: &str,
    target_pin: &str,
) -> Result<String> {
    source.check(pin)?;
    let data = fixture()?;
    let revision = &store.revision;
    validate(revision, &data)?;
    if revision.author != pin || store.grant.recipient != target_pin {
        return Err(Error::Recipient);
    }
    let digest = fingerprint(revision)?;
    let keys = &source.directory;
    verify(&keys.writer, &("write", revision), &store.authored)?;
    verify(
        &keys.approver,
        &("approve", &digest, &store.authored),
        &store.approved,
    )?;
    verify(
        &keys.owner,
        &("grant", &digest, &store.approved, &store.grant),
        &store.provisioned,
    )?;
    if receipt != fingerprint(store)? {
        return Err(Error::Stale);
    }
    if store.grant.scope != data.expected.deployment {
        return Err(Error::Denied);
    }
    Ok(digest)
}

fn selected<'a>(revision: &'a Revision, scope: &Scope) -> Result<&'a Record> {
    revision
        .records
        .iter()
        .find(|r| r.scope == *scope)
        .ok_or(Error::Denied)
}
fn validate(revision: &Revision, data: &Fixture) -> Result<()> {
    if revision.profile != PROFILE
        || revision.project != data.project
        || revision.epoch != 1
        || !revision
            .records
            .iter()
            .map(|r| &r.scope)
            .eq(data.records.iter().map(|r| &r.scope))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn check_recovery(
    field: &Field,
    context: &str,
    holder: &Device,
    recovery: &Device,
) -> Result<Secret> {
    let key = holder.open(&field.owner, &(context, "owner"))?;
    let restored = recovery
        .open(&field.recovery, &(context, "recovery"))
        .map_err(|_| Error::Recovery)?;
    if !bool::from(key.as_slice().ct_eq(restored.as_slice())) {
        return Err(Error::Recovery);
    }
    // Both independent routes must authenticate this same encrypted component.
    field
        .encrypted
        .open(&context, &restored)
        .map_err(|_| Error::Recovery)?;
    field.encrypted.open(&context, &key)?;
    Ok(key)
}
fn provision(
    revision: &Revision,
    holder: &Device,
    target: &Directory,
    data: &Fixture,
) -> Result<Grant> {
    validate(revision, data)?;
    let digest = fingerprint(revision)?;
    let current = selected(revision, &data.expected.deployment)?;
    let recipient = fingerprint(&target.identity)?;
    let grant_field = |purpose: &str, field: &Field| {
        let ctx = revision.context(&current.scope, purpose)?;
        let key = holder.open(&field.owner, &(&ctx, "owner"))?;
        wrap(&target.deploy, &(&digest, &recipient, &ctx, "deploy"), &key)
    };
    // Only the two committed fixture scopes are comparable. No candidate API.
    let read = |r: &Record| {
        let ctx = revision.context(&r.scope, "value")?;
        let key = holder.open(&r.value.owner, &(&ctx, "owner"))?;
        r.value.encrypted.open(&ctx, &key)
    };
    let baseline = selected(revision, &data.expected.compare_against)?;
    let equal = read(baseline)?.as_slice().ct_eq(read(current)?.as_slice());
    // Fixed-width answer so envelope length does not reveal equality.
    let comparison = wrap(
        &target.developer,
        &(&digest, &recipient, "compare-staging-current"),
        &[equal.unwrap_u8()],
    )?;
    Ok(Grant {
        recipient: recipient.clone(),
        scope: current.scope.clone(),
        name: grant_field("name", &current.name)?,
        value: grant_field("value", &current.value)?,
        comparison,
    })
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Account {
        input: Value,
    },
    Session {
        input: crate::session::Action,
    },
    Enroll {},
    Publish {
        target: Enrollment,
        pin: String,
    },
    Invite {
        target: Enrollment,
        pin: String,
        initial_receipt: String,
    },
    Consume {
        source: Enrollment,
        pin: String,
        store: Box<Store>,
        receipt: String,
    },
}

pub fn dispatch(peer: &Peer, input: &str) -> Result<String> {
    let request: Request = crate::wire::parse(input.as_bytes())?;
    let response = match request {
        Request::Account { input } => peer
            .account
            .lock()
            .map_err(|_| Error::Invalid)?
            .call(input)?,
        Request::Session { input } => peer
            .session
            .lock()
            .map_err(|_| Error::Invalid)?
            .call(input)?,
        Request::Enroll {} => json!({"enrollment":peer.enrollment,"pin":peer.pin()?}),
        Request::Publish { target, pin } => {
            let store = peer.publish(&target, &pin)?;
            json!({"store":store,"receipt":fingerprint(&store)?})
        }
        Request::Invite {
            target,
            pin,
            initial_receipt,
        } => {
            let store = peer.invite(&target, &pin, &initial_receipt)?;
            json!({"store":store,"receipt":fingerprint(&store)?})
        }
        Request::Consume {
            source,
            pin,
            store,
            receipt,
        } => peer.consume(&source, &pin, &store, &receipt)?,
    };
    Ok(response.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_public_transcript_still_verifies() -> Result<()> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Vector {
            source: Enrollment,
            target: Enrollment,
            store: Store,
            receipt: String,
        }
        let v: Vector = crate::wire::parse(include_bytes!(
            "../../../protocol/fixtures/transcript-v1.json"
        ))?;
        let source = "e+53hpD++K53C+LOZysh0IBBT065zxLrH9Z1oD0j/vY=";
        let target = "J7mKLVIaj9KhJKHbmtKHYKzlO5ix33Irl+qehRmw7qU=";
        assert_eq!(v.receipt, "hz10eBVvOReaSVIRQoOIqEnjXKhYi/lHOjG+VSHvrHM=");
        v.target.check(target)?;
        verify_evidence(&v.source, source, &v.store, &v.receipt, target)?;
        Ok(())
    }

    #[test]
    fn scoped_round_trip_and_storage_privacy() {
        let a = Peer::new().unwrap();
        let b = Peer::new().unwrap();
        let pin = b.pin().unwrap();
        let store = a.publish(&b.enrollment, &pin).unwrap();
        let receipt = fingerprint(&store).unwrap();
        b.consume(&a.enrollment, &a.pin().unwrap(), &store, &receipt)
            .unwrap();
        let json = serde_json::to_string(&store).unwrap();
        for row in fixture().unwrap().records {
            assert!(!json.contains(&row.value) && !json.contains(&row.name));
        }
        assert_eq!(
            a.consume(&a.enrollment, &a.pin().unwrap(), &store, &receipt),
            Err(Error::Recipient)
        );
        assert_ne!(
            receipt,
            fingerprint(&a.publish(&b.enrollment, &pin).unwrap()).unwrap()
        );
    }
    #[test]
    fn invite_only_from_active_owner_session_preserves_approved_content() -> Result<()> {
        let owner = Peer::new()?;
        let first = Peer::new()?;
        let next = Peer::new()?;
        let original = owner.publish(&first.enrollment, &first.pin()?)?;
        let receipt = fingerprint(&original)?;
        let invite = |issuer: &Peer| issuer.invite(&next.enrollment, &next.pin()?, &receipt);
        assert!(matches!(invite(&first), Err(Error::Denied)));
        let copy = invite(&owner)?;
        assert_eq!(bytes(&copy.revision)?, bytes(&original.revision)?);
        assert_eq!(copy.authored, original.authored);
        assert_eq!(copy.approved, original.approved);
        let read = |peer: &Peer, store: &Store| {
            peer.consume(
                &owner.enrollment,
                &owner.pin()?,
                store,
                &fingerprint(store)?,
            )
        };
        read(&first, &original)?;
        read(&next, &copy)?;
        assert_eq!(read(&first, &copy), Err(Error::Recipient));
        assert_eq!(read(&next, &original), Err(Error::Recipient));
        owner.publish(&first.enrollment, &first.pin()?)?;
        assert!(matches!(invite(&owner), Err(Error::Stale)));
        Ok(())
    }

    #[test]
    fn reject_key_substitution_even_with_a_pinned_identity() {
        let a = Peer::new().unwrap();
        let b = Peer::new().unwrap();
        let mut changed = b.enrollment.clone();
        changed.directory.deploy = a.deployment.public();
        assert!(matches!(
            a.publish(&changed, &b.pin().unwrap()),
            Err(Error::Signature)
        ));
        assert!(matches!(
            a.publish(&b.enrollment, &a.pin().unwrap()),
            Err(Error::Recipient)
        ));
    }
    #[test]
    fn reject_replay_corruption_and_wrong_scope() {
        let a = Peer::new().unwrap();
        let b = Peer::new().unwrap();
        let store = a.publish(&b.enrollment, &b.pin().unwrap()).unwrap();
        let receipt = fingerprint(&store).unwrap();
        let read = |s: &Store| b.consume(&a.enrollment, &a.pin().unwrap(), s, &receipt);
        assert_eq!(
            b.consume(&a.enrollment, &a.pin().unwrap(), &store, "old"),
            Err(Error::Stale)
        );
        let mut wrong = store.clone();
        wrong.revision.profile.push('2');
        assert_eq!(read(&wrong), Err(Error::Invalid));
        let mut wrong = store.clone();
        wrong.revision.epoch = 0;
        assert_eq!(read(&wrong), Err(Error::Invalid));
        let mut wrong = store.clone();
        wrong.revision.records[2].scope.environment = "staging".into();
        assert_eq!(read(&wrong), Err(Error::Invalid));
        let mut wrong = store.clone();
        wrong.revision.records[1].value = wrong.revision.records[2].value.clone();
        assert_eq!(read(&wrong), Err(Error::Signature));
        let mut wrong = store.clone();
        wrong.grant.scope.entry = "b".into();
        assert_eq!(read(&wrong), Err(Error::Signature));
        let mut wrong = store.clone();
        wrong.approved = wrong.authored.clone();
        assert_eq!(read(&wrong), Err(Error::Signature));
        let mut incomplete = json!(store);
        incomplete["revision"]["records"][0]["name"]
            .as_object_mut()
            .unwrap()
            .remove("recovery");
        assert!(serde_json::from_value::<Store>(incomplete).is_err());
        assert_eq!(
            dispatch(&a, r#"{"op":"compare","guess":"fake"}"#),
            Err(Error::Invalid)
        );
    }
    #[test]
    fn owner_rejects_an_envelope_for_the_wrong_key() {
        let owner = Device::new().unwrap();
        let recovery = Device::new().unwrap();
        let writer = WriteTargets {
            owner: owner.public(),
            recovery: recovery.public(),
        };
        let mut field = writer.encrypt("test", "sample").unwrap();
        field.recovery = writer.encrypt("test", "other").unwrap().recovery;
        assert_eq!(
            check_recovery(&field, "test", &owner, &recovery),
            Err(Error::Recovery)
        );
        assert!(owner.open(&field.owner, &("other", "owner")).is_err());
        assert!(
            Device::new()
                .unwrap()
                .open(&field.owner, &("test", "owner"))
                .is_err()
        );
    }
}
