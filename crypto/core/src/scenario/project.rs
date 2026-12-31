//! Single revision, one random synthetic value. The holder rewraps its key.
//! The verification code comes from the recipient over a separate channel.
use super::*;
mod configuration;
#[cfg(unix)]
pub(crate) use configuration::agent_request;
pub use configuration::schema_diff;
pub(super) use configuration::{continuity, succession};

const VERSION: &str = "envarin.poc/project-v1";
type Scope = [String; 3];

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contact {
    signing: PublicKeys,
    encryption: String,
}
impl Contact {
    fn pin(&self) -> Result<String> {
        fingerprint(&(&self.signing, &self.encryption))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seed {
    payload: String,
    envelope: String,
    signature: Signatures,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    envelope: String,
    signature: Signatures,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    binding: [String; 14],
    owner: Contact,
    recipient: Contact,
    seed: Option<Seed>,
    verification: Option<Signatures>,
    approval: Option<Signatures>,
    grant: Option<Grant>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Continuity {
        request: Value,
    },
    Config {
        operation: Value,
    },
    Seed {
        scope: Scope,
    },
    Review {
        record: Box<Record>,
    },
    Verify {
        record: Box<Record>,
        expected: String,
    },
    Approve {
        record: Box<Record>,
        expected: String,
    },
    Provision {
        record: Box<Record>,
        expected: String,
    },
    Receive {
        record: Box<Record>,
        expected: String,
    },
}

pub(super) struct Holder(pub DualAuthor, pub Device);
impl Holder {
    fn create(&self, scope: Scope) -> Result<Value> {
        let own = fingerprint(&(self.0.public(), self.1.public()))?;
        if scope[2] != own {
            return Err(Error::Recipient);
        }
        let (content, key) = Content::seal(&(VERSION, &scope), random::<32>()?.as_slice())?;
        let payload = encode(bytes(&content)?);
        let envelope = encode(bytes(&wrap(
            &self.1.public(),
            &(VERSION, "owner", &scope, &payload),
            &key,
        )?)?);
        let signature = self
            .0
            .sign(&(VERSION, "seed", scope, &payload, &envelope))?;
        Ok(json!({"payload":payload,"envelope":envelope,"signature":signature}))
    }

    pub fn request(&self, input: &[u8], root: &PublicKeys) -> Result<Value> {
        let request: Request = crate::wire::parse(input)?;
        use self::Request::*;
        let (record, expected, target) = match &request {
            Continuity { request } => return configuration::for_holder(self, request.clone()),
            Config { operation } => return configuration::execute(operation, self, root),
            Seed { scope } => return self.create(scope.clone()),
            Review { record } => (record, None, true),
            Verify { record, expected }
            | Approve { record, expected }
            | Provision { record, expected } => (record, Some(expected), false),
            Receive { record, expected } => (record, Some(expected), true),
        };
        let b = &record.binding;
        let scope = &b[..3];
        let own = fingerprint(&(self.0.public(), self.1.public()))?;
        if b[2] != record.owner.pin()?
            || b[10] != record.recipient.pin()?
            || b[2] == b[10]
            || b[11] != "consume"
            || b[12] != "1"
            || decode(&b[13])?.len() != 32
            || (target && (b[10] != own || b[8] != fingerprint(root)?))
            || (!target && b[2] != own)
        {
            return Err(Error::Recipient);
        }
        let code = fingerprint(&(VERSION, "verify", b))?;
        let Some(expected) = expected else {
            return Ok(json!({"code":code}));
        };
        if *expected != code {
            return Err(Error::Denied);
        }
        let seed = record.seed.as_ref().ok_or(Error::Invalid)?;
        if fingerprint(&seed.payload)? != b[13] {
            return Err(Error::Stale);
        }
        check_both(
            &record.owner.signing,
            &(VERSION, "seed", scope, &seed.payload, &seed.envelope),
            &seed.signature,
        )?;
        let verification = (VERSION, "verify", &code);
        if matches!(request, Verify { .. }) {
            return Ok(json!({"signature":self.0.sign(&verification)?}));
        }
        check_both(
            &record.owner.signing,
            &verification,
            record.verification.as_ref().ok_or(Error::Denied)?,
        )?;
        let approval = (VERSION, "approve", &code);
        if matches!(request, Approve { .. }) {
            return Ok(json!({"signature":self.0.sign(&approval)?}));
        }
        check_both(
            &record.owner.signing,
            &approval,
            record.approval.as_ref().ok_or(Error::Denied)?,
        )?;
        let content: Content = crate::wire::parse(&decode(&seed.payload)?)?;
        let context = (VERSION, "recipient", &code);
        let key = if target {
            let grant = record.grant.as_ref().ok_or(Error::Invalid)?;
            check_both(
                &record.owner.signing,
                &(VERSION, "provision", &code, &grant.envelope),
                &grant.signature,
            )?;
            self.1
                .open(&crate::wire::parse(&decode(&grant.envelope)?)?, &context)?
        } else {
            self.1.open(
                &crate::wire::parse(&decode(&seed.envelope)?)?,
                &(VERSION, "owner", scope, &seed.payload),
            )?
        };
        if content.open(&(VERSION, scope), &key)?.len() != 32 {
            return Err(Error::Invalid);
        }
        if target {
            return Ok(json!({"signature":self.0.sign(&(VERSION,"ack",&code))?}));
        }
        let envelope = encode(bytes(&wrap(&record.recipient.encryption, &context, &key)?)?);
        let signature = self.0.sign(&(VERSION, "provision", &code, &envelope))?;
        Ok(json!({"envelope":envelope,"signature":signature}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contact(h: &Holder) -> Value {
        json!({"signing":h.0.public(),"encryption":h.1.public()})
    }
    fn pin(h: &Holder) -> String {
        fingerprint(&(h.0.public(), h.1.public())).unwrap()
    }
    #[test]
    fn exact_recipient_and_scope_are_required_even_after_approval() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let target = Holder(DualAuthor::new()?, Device::new()?);
        let other = Holder(DualAuthor::new()?, Device::new()?);
        let root = DualAuthor::new()?.public();
        let seed = owner.create(["project".into(), "env".into(), pin(&owner)])?;
        let mut record = json!({
            "binding":["project","env",pin(&owner),"invite","issuer","subject","org","member",
                fingerprint(&root)?,"device",pin(&target),"consume","1",fingerprint(&seed["payload"])?],
            "owner":contact(&owner),"recipient":contact(&target),"seed":seed
        });
        let result = target.request(&bytes(&json!({"op":"review","record":record}))?, &root)?;
        let command =
            |op: &str, rec: &Value| bytes(&json!({"op":op,"record":rec,"expected":result["code"]}));
        assert!(owner.request(&command("approve", &record)?, &root).is_err());
        record["verification"] =
            owner.request(&command("verify", &record)?, &root)?["signature"].clone();
        assert!(
            owner
                .request(&command("provision", &record)?, &root)
                .is_err()
        );
        record["approval"] =
            owner.request(&command("approve", &record)?, &root)?["signature"].clone();
        for index in 0..14 {
            let mut changed = record.clone();
            changed["binding"][index] = json!("changed");
            assert!(
                owner
                    .request(&command("provision", &changed)?, &root)
                    .is_err()
            );
        }
        let mut replacement = record.clone();
        replacement["recipient"] = contact(&other);
        assert!(
            owner
                .request(&command("provision", &replacement)?, &root)
                .is_err()
        );
        record["grant"] = owner.request(&command("provision", &record)?, &root)?;
        assert!(other.request(&command("receive", &record)?, &root).is_err());
        let ack = target.request(&command("receive", &record)?, &root)?;
        assert_eq!(ack.as_object().unwrap().len(), 1);
        assert!(ack["signature"]["ed25519"].is_string());
        record["grant"]["envelope"] = seed["envelope"].clone();
        assert!(
            target
                .request(&command("receive", &record)?, &root)
                .is_err()
        );
        Ok(())
    }
}
