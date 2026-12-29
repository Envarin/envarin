//! Writer signs packages and deposits one share per administrator. Only the
//! chosen destination can decrypt the independently signed contributions.
use super::*;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use vsss_rs::Gf256;

const PROFILE: &str = "envarin.poc/backup-v2";
const MAX_ADMINS: usize = 12;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Contact {
    signing: PublicKeys,
    encryption: String,
}

impl Contact {
    fn of(h: &project::Holder) -> Self {
        Self {
            signing: h.0.public(),
            encryption: h.1.public(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admin {
    person: String,
    device: Contact,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    threshold: usize,
    writer: Contact,
    restore: Contact,
    exercise: Contact,
    admins: Vec<Admin>,
}

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Denied) }
}

impl Policy {
    fn validate(&self) -> Result<()> {
        require(
            (2..=MAX_ADMINS).contains(&self.admins.len())
                && (2..=self.admins.len()).contains(&self.threshold),
        )?;
        let mut people = BTreeSet::new();
        for a in &self.admins {
            require(audit::uuid(&a.person) && people.insert(&a.person))?;
        }
        let mut keys = BTreeSet::new();
        for c in [&self.writer, &self.restore, &self.exercise]
            .into_iter()
            .chain(self.admins.iter().map(|a| &a.device))
        {
            for (key, n) in [
                (&c.signing.ed25519, 32),
                (&c.signing.ml_dsa_65, 1952),
                (&c.encryption, 1216),
            ] {
                let value = decode(key)?;
                require(value.len() == n && encode(value) == *key && keys.insert(key))?;
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    purpose: String,
    checkpoint: String,
    issued: u64,
    expires: u64,
}

impl Request {
    fn validate(&self, now: u64) -> Result<()> {
        require(
            audit::uuid(&self.id)
                && audit::hex(&self.checkpoint)
                && self.issued <= now
                && now < self.expires
                && self.expires - self.issued <= 86400,
        )
    }

    fn target<'a>(&self, p: &'a Policy, now: u64) -> Result<&'a Contact> {
        self.validate(now)?;
        match self.purpose.as_str() {
            "restore" => Ok(&p.restore),
            "exercise" => Ok(&p.exercise),
            _ => Err(Error::Invalid),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vote {
    slot: usize,
    envelope: Option<Envelope>,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    policy: Policy,
    request: Option<Request>,
    votes: Option<Vec<Vote>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    scope: String,
    content: Content,
    deposits: Vec<Envelope>,
    signature: Signatures,
}

impl Sealed {
    fn seal(p: &Policy, scope: String, h: &project::Holder, data: &[u8]) -> Result<Self> {
        require(Contact::of(h) == p.writer)?;
        let (content, key) = Content::seal(&(PROFILE, &scope), data)?;
        let id = fingerprint(&(PROFILE, &scope, &content))?;
        let parts = Zeroizing::new(
            Gf256::split_bytes(p.threshold, p.admins.len(), key.as_slice(), rng()?)
                .map_err(|_| Error::Recovery)?,
        );
        let mut deposits = Vec::new();
        for (slot, a) in p.admins.iter().enumerate() {
            deposits.push(wrap(
                &a.device.encryption,
                &(PROFILE, "deposit", &id, slot),
                &parts[slot],
            )?);
        }
        let signature = h.0.sign(&(PROFILE, "archive", &id, &deposits))?;
        Ok(Self {
            scope,
            content,
            deposits,
            signature,
        })
    }

    fn verify(&self, p: &Policy, scope: &str) -> Result<String> {
        require(self.scope == scope && self.deposits.len() == p.admins.len())?;
        let id = fingerprint(&(PROFILE, scope, &self.content))?;
        check_both(
            &p.writer.signing,
            &(PROFILE, "archive", &id, &self.deposits),
            &self.signature,
        )?;
        fingerprint(&(PROFILE, id, &self.signature))
    }

    fn vote(
        &self,
        p: &Policy,
        scope: &str,
        h: &project::Holder,
        r: &Request,
        now: u64,
    ) -> Result<Vote> {
        r.validate(now)?;
        let package = self.verify(p, scope)?;
        let sender = Contact::of(h);
        let slot = p
            .admins
            .iter()
            .position(|a| a.device == sender)
            .ok_or(Error::Denied)?;
        if r.purpose == "expire" {
            let signature = h.0.sign(&(PROFILE, "expire", package, r, slot))?;
            return Ok(Vote {
                slot,
                envelope: None,
                signature,
            });
        }
        let target = r.target(p, now)?;
        let id = fingerprint(&(PROFILE, scope, &self.content))?;
        let part =
            h.1.open(&self.deposits[slot], &(PROFILE, "deposit", &id, slot))?;
        require(part.len() == 33 && part[0] as usize == slot + 1)?;
        let context = (PROFILE, "contribution", package, r, slot);
        let envelope = wrap(&target.encryption, &context, &part)?;
        let signature = h.0.sign(&(&context, &envelope))?;
        Ok(Vote {
            slot,
            envelope: Some(envelope),
            signature,
        })
    }

    fn expiration(
        &self,
        p: &Policy,
        scope: &str,
        r: &Request,
        votes: &[Vote],
        now: u64,
    ) -> Result<()> {
        r.validate(now)?;
        require(r.purpose == "expire" && (p.threshold..=p.admins.len()).contains(&votes.len()))?;
        let package = self.verify(p, scope)?;
        let mut seen = BTreeSet::new();
        for v in votes {
            require(v.envelope.is_none() && v.slot < p.admins.len() && seen.insert(v.slot))?;
            check_both(
                &p.admins[v.slot].device.signing,
                &(PROFILE, "expire", &package, r, v.slot),
                &v.signature,
            )?;
        }
        Ok(())
    }

    fn open(
        &self,
        p: &Policy,
        scope: &str,
        h: &project::Holder,
        r: &Request,
        votes: &[Vote],
        now: u64,
    ) -> Result<Secret> {
        require(
            r.target(p, now)? == &Contact::of(h)
                && (p.threshold..=p.admins.len()).contains(&votes.len()),
        )?;
        let package = self.verify(p, scope)?;
        let mut seen = BTreeSet::new();
        let mut parts = Zeroizing::new(Vec::new());
        for v in votes {
            let slot = v.slot;
            require(slot < p.admins.len() && seen.insert(slot))?;
            let envelope = v.envelope.as_ref().ok_or(Error::Invalid)?;
            let context = (PROFILE, "contribution", &package, r, slot);
            check_both(
                &p.admins[slot].device.signing,
                &(&context, envelope),
                &v.signature,
            )?;
            let mut part = h.1.open(envelope, &context)?;
            require(part.len() == 33 && part[0] as usize == slot + 1)?;
            parts.push(std::mem::take(&mut *part));
        }
        let key =
            Zeroizing::new(Gf256::combine_bytes(parts.as_slice()).map_err(|_| Error::Recovery)?);
        self.content.open(&(PROFILE, scope), &key)
    }
}

pub(super) fn run(
    args: &[String],
    holder: Option<&project::Holder>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    let [op, deployment, parent, pin, ..] = args else {
        return Err(Error::Invalid);
    };
    if op == "v2-contact" {
        return io(output.write_all(&bytes(&Contact::of(holder.ok_or(Error::Denied)?))?));
    }
    let mut line = Vec::new();
    io(input.take(LIMIT + 1).read_until(b'\n', &mut line))?;
    let Options {
        policy,
        request,
        votes,
    } = crate::wire::parse(&line)?;
    policy.validate()?;
    if holder.is_none() {
        require(fingerprint(&(&policy.writer.signing, &policy.writer.encryption))? == *pin)?;
    }
    let scope = fingerprint(&(PROFILE, deployment, parent, &policy))?;
    if op == "v2-seal" {
        let doc = Sealed::seal(
            &policy,
            scope,
            holder.ok_or(Error::Denied)?,
            &read_payload(input, CLEAR_LIMIT)?,
        )?;
        return io(output.write_all(&bytes(&doc)?));
    }
    let data = read_payload(input, SEALED_LIMIT)?;
    let doc: Sealed = serde_json::from_slice(&data).map_err(|_| Error::Invalid)?;
    require(bytes(&doc)? == *data)?;
    if op == "v2-verify" {
        doc.verify(&policy, &scope)?;
        return Ok(());
    }
    let r = request.ok_or(Error::Invalid)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs();
    if op == "v2-expire" {
        return doc.expiration(&policy, &scope, &r, &votes.ok_or(Error::Invalid)?, now);
    }
    let h = holder.ok_or(Error::Denied)?;
    match op.as_str() {
        "v2-vote" => io(output.write_all(&bytes(&doc.vote(&policy, &scope, h, &r, now)?)?)),
        "v2-open" => io(output.write_all(&doc.open(
            &policy,
            &scope,
            h,
            &r,
            &votes.ok_or(Error::Invalid)?,
            now,
        )?)),
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn holder() -> Result<project::Holder> {
        Ok(project::Holder(DualAuthor::new()?, Device::new()?))
    }
    fn roster(people: &[project::Holder]) -> Policy {
        Policy {
            threshold: 2,
            writer: Contact::of(&people[0]),
            restore: Contact::of(&people[1]),
            exercise: Contact::of(&people[2]),
            admins: people[3..]
                .iter()
                .enumerate()
                .map(|(i, h)| Admin {
                    person: format!("12345678-1000-4000-8000-{i:012}"),
                    device: Contact::of(h),
                })
                .collect(),
        }
    }
    fn request(purpose: &str) -> Request {
        Request {
            id: "12345678-1000-4000-8000-000000000001".into(),
            purpose: purpose.into(),
            checkpoint: "a".repeat(64),
            issued: 1,
            expires: 100,
        }
    }
    #[test]
    fn rejects_duplicate_people_devices_and_bad_thresholds() -> Result<()> {
        let holders = (0..6).map(|_| holder()).collect::<Result<Vec<_>>>()?;
        let mut p = roster(&holders);
        p.validate()?;
        p.threshold = 1;
        assert!(p.validate().is_err());
        p.threshold = 4;
        assert!(p.validate().is_err());
        p.threshold = 3;
        p.validate()?;
        p.admins[1].person = p.admins[0].person.clone();
        assert!(p.validate().is_err());
        let mut p = roster(&holders);
        p.admins[2].device.encryption = p.writer.encryption.clone();
        assert!(p.validate().is_err());
        Ok(())
    }
    #[test]
    fn approvals_are_bound_to_operation_package_device_and_time() -> Result<()> {
        let h = (0..6).map(|_| holder()).collect::<Result<Vec<_>>>()?;
        let p = roster(&h);
        let doc = Sealed::seal(&p, "scope".into(), &h[0], b"payload")?;
        let r = request("restore");
        let a = doc.vote(&p, "scope", &h[3], &r, 10)?;
        let b = doc.vote(&p, "scope", &h[5], &r, 10)?;
        let open =
            |who: usize, v: &[Vote], r: &Request, t: u64| doc.open(&p, "scope", &h[who], r, v, t);
        assert!(open(1, std::slice::from_ref(&a), &r, 10).is_err());
        let duplicate = doc.vote(&p, "scope", &h[3], &r, 10)?;
        assert!(open(1, &[a, duplicate], &r, 10).is_err());
        let votes = [doc.vote(&p, "scope", &h[3], &r, 10)?, b];
        assert_eq!(&**open(1, &votes, &r, 10)?, b"payload");
        assert!(open(0, &votes, &r, 10).is_err());
        assert!(open(2, &votes, &request("exercise"), 10).is_err());
        assert!(open(1, &votes, &r, 100).is_err());
        assert!(doc.verify(&p, "other").is_err());
        let mut changed = request("restore");
        changed.checkpoint = "b".repeat(64);
        assert!(open(1, &votes, &changed, 10).is_err());
        let other = Sealed::seal(&p, "scope".into(), &h[0], b"payload")?;
        assert!(other.open(&p, "scope", &h[1], &r, &votes, 10).is_err());
        let expiry = request("expire");
        assert!(doc.expiration(&p, "scope", &expiry, &votes, 10).is_err());
        let signed = [
            doc.vote(&p, "scope", &h[3], &expiry, 10)?,
            doc.vote(&p, "scope", &h[4], &expiry, 10)?,
        ];
        assert!(signed.iter().all(|v| v.envelope.is_none()));
        doc.expiration(&p, "scope", &expiry, &signed, 10)?;
        assert!(open(1, &signed, &r, 10).is_err());
        Ok(())
    }
}
