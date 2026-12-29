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
    // Omit both fields for the original signed v2 profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suite: Option<String>,
}

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Denied) }
}

impl Policy {
    fn chacha(&self) -> bool {
        self.suite.as_deref() == Some("chacha20")
    }

    fn transition(&self, next: &Self) -> Result<()> {
        next.validate()?;
        require(
            self.epoch.unwrap_or(0).checked_add(1) == next.epoch
                && next.epoch.is_some()
                && next.threshold >= self.threshold
                && (!self.chacha() || next.chacha()),
        )?;
        // A retained key must still represent the same principal and role.
        for (role, old) in self.contacts() {
            for (new_role, new) in next.contacts() {
                if old.encryption == new.encryption
                    || old.signing.ed25519 == new.signing.ed25519
                    || old.signing.ml_dsa_65 == new.signing.ml_dsa_65
                {
                    require(role != "writer" && role == new_role && old == new)?;
                }
            }
        }
        Ok(())
    }
    fn contacts(&self) -> impl Iterator<Item = (&str, &Contact)> {
        [
            ("writer", &self.writer),
            ("exercise", &self.exercise),
            ("restore", &self.restore),
        ]
        .into_iter()
        .chain(self.admins.iter().map(|a| (a.person.as_str(), &a.device)))
    }

    fn validate(&self) -> Result<()> {
        require(
            matches!(
                (self.epoch, self.suite.as_deref()),
                (None, None) | (Some(1..), Some("aes256" | "chacha20"))
            ) && (2..=MAX_ADMINS).contains(&self.admins.len())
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    successor: Option<Policy>,
}

impl Request {
    fn validate(&self, now: u64) -> Result<()> {
        require(
            (self.successor.is_some() == (self.purpose == "rotate"))
                && audit::uuid(&self.id)
                && audit::hex(&self.checkpoint)
                && self.issued <= now
                && now < self.expires
                && self.expires - self.issued <= 86400,
        )
    }

    fn target<'a>(&'a self, p: &'a Policy, now: u64) -> Result<&'a Contact> {
        self.validate(now)?;
        match self.purpose.as_str() {
            "rotate" => {
                let next = self.successor.as_ref().ok_or(Error::Invalid)?;
                p.transition(next)?;
                Ok(&next.writer)
            }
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
    new_parent: Option<String>,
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
            deposits.push(crate::primitives::wrap_suite(
                &a.device.encryption,
                &(PROFILE, "deposit", &id, slot),
                &parts[slot],
                p.chacha(),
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
        let part = h.1.open_suite(
            &self.deposits[slot],
            &(PROFILE, "deposit", &id, slot),
            p.chacha(),
        )?;
        require(part.len() == 33 && part[0] as usize == slot + 1)?;
        let context = (PROFILE, "contribution", package, r, slot);
        let envelope = crate::primitives::wrap_suite(
            &target.encryption,
            &context,
            &part,
            r.successor.as_ref().unwrap_or(p).chacha(),
        )?;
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
            let mut part = h.1.open_suite(
                envelope,
                &context,
                r.successor.as_ref().unwrap_or(p).chacha(),
            )?;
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
        new_parent,
    } = crate::wire::parse(&line)?;
    policy.validate()?;
    if holder.is_none() {
        require(fingerprint(&(&policy.writer.signing, &policy.writer.encryption))? == *pin)?;
    }
    if op == "v2-transition" {
        let r = request.ok_or(Error::Invalid)?;
        require(r.purpose == "rotate" && r.checkpoint == *parent)?;
        r.target(&policy, r.issued)?;
        return Ok(());
    }
    let scope = fingerprint(&(PROFILE, deployment, parent, &policy))?;
    // Transfer only the change-detection catalog reconstructed by a successful
    // exercise. Bind the receipt to the exact candidate and exercise ID.
    if op == "v2-receipt" || op == "v2-catalog" {
        let h = holder.ok_or(Error::Denied)?;
        let r = request.ok_or(Error::Invalid)?;
        require(r.purpose == "exercise" && r.checkpoint == *parent && audit::uuid(&r.id))?;
        let context = (PROFILE, "catalog", &scope, &r);
        if op == "v2-receipt" {
            require(Contact::of(h) == policy.exercise)?;
            let raw = read_payload(input, CLEAR_LIMIT)?;
            let encrypted = crate::primitives::wrap_suite(
                &policy.writer.encryption,
                &context,
                &raw,
                policy.chacha(),
            )?;
            let signature = h.0.sign(&(&context, &encrypted))?;
            return io(output.write_all(&bytes(&(encrypted, signature))?));
        }
        require(Contact::of(h) == policy.writer)?;
        let data = read_payload(input, SEALED_LIMIT)?;
        let (encrypted, signature): (Envelope, Signatures) =
            serde_json::from_slice(&data).map_err(|_| Error::Invalid)?;
        check_both(
            &policy.exercise.signing,
            &(&context, &encrypted),
            &signature,
        )?;
        let raw = h.1.open_suite(&encrypted, &context, policy.chacha())?;
        return io(output.write_all(&Package::seal(h, deployment, parent, &raw)?));
    }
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
        "v2-migrate" if r.purpose == "rotate" => {
            let next = r.successor.as_ref().ok_or(Error::Invalid)?;
            let link = new_parent.ok_or(Error::Invalid)?;
            require(if parent == "initial" {
                link == "initial"
            } else {
                audit::hex(&link)
            })?;
            let clear = doc.open(&policy, &scope, h, &r, &votes.ok_or(Error::Invalid)?, now)?;
            let scope = fingerprint(&(PROFILE, deployment, link, next))?;
            let replacement = Sealed::seal(next, scope, h, &clear)?;
            io(output.write_all(&bytes(&replacement)?))
        }
        "v2-open" if r.purpose != "rotate" => io(output.write_all(&doc.open(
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
            epoch: None,
            suite: None,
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
            successor: None,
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
    fn replacement_and_suite_are_bound_to_quorum() -> Result<()> {
        let h = (0..8).map(|_| holder()).collect::<Result<Vec<_>>>()?;
        let p = roster(&h[..6]);
        let mut next = p.clone();
        next.epoch = Some(1);
        next.suite = Some("chacha20".into());
        assert!(p.transition(&next).is_err());
        next.writer = Contact::of(&h[6]);
        next.admins[2].device = Contact::of(&h[7]);
        let old = Sealed::seal(&p, "old".into(), &h[0], b"payload")?;
        let mut r = request("rotate");
        r.successor = Some(next.clone());
        let votes = [
            old.vote(&p, "old", &h[3], &r, 10)?,
            old.vote(&p, "old", &h[4], &r, 10)?,
        ];
        assert!(old.open(&p, "old", &h[0], &r, &votes, 10).is_err());
        let clear = old.open(&p, "old", &h[6], &r, &votes, 10)?;
        r.successor.as_mut().unwrap().suite = Some("aes256".into());
        assert!(old.open(&p, "old", &h[6], &r, &votes, 10).is_err());
        let new = Sealed::seal(&next, "new".into(), &h[6], &clear)?;
        assert_ne!(bytes(&old.content)?, bytes(&new.content)?);
        let exercise = request("exercise");
        assert!(new.vote(&next, "new", &h[5], &exercise, 10).is_err());
        let votes = [
            new.vote(&next, "new", &h[3], &exercise, 10)?,
            new.vote(&next, "new", &h[7], &exercise, 10)?,
        ];
        assert_eq!(
            &**new.open(&next, "new", &h[2], &exercise, &votes, 10)?,
            b"payload"
        );
        let mut downgrade = next.clone();
        downgrade.epoch = Some(2);
        downgrade.writer = p.writer.clone();
        downgrade.suite = Some("aes256".into());
        assert!(next.transition(&downgrade).is_err());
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
