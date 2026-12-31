//! Continuous coverage of connected sets. The standby is unique to one
//! publication. Every environment encrypts the preceding layer independently.
use super::super::Contact;
use super::*;
use crate::scenario::{
    DualAuthor,
    portable::{Locked, root_scope, seeded_bundle},
    unix_seconds, uuid as valid,
};
use std::collections::BTreeSet;

const DOMAIN: &str = "envarin.poc/continuity-v1";
type Rules = BTreeMap<String, (usize, Vec<String>)>;
type Shares = BTreeMap<String, String>;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    project: String,
    membership: String,
    device: String,
    owner: Contact,
    receiver: String,
    members: BTreeMap<String, Contact>,
    rules: Rules,
}
impl Policy {
    fn digest(&self) -> Result<String> {
        ensure(
            valid(&self.project)
                && valid(&self.membership)
                && valid(&self.device)
                && (1..=8).contains(&self.rules.len())
                && (1..=5).contains(&self.members.len()),
        )?;
        let owner = self.owner.pin()?;
        let mut used = BTreeSet::new();
        for (env, (k, pins)) in &self.rules {
            ensure(
                valid(env)
                    && (1..=pins.len()).contains(k)
                    && pins.iter().collect::<BTreeSet<_>>().len() == pins.len(),
            )?;
            for p in pins {
                ensure(*p != owner && self.members.get(p).ok_or(Error::Denied)?.pin()? == *p)?;
                used.insert(p);
            }
        }
        ensure(used.len() == self.members.len())?;
        fingerprint(&(
            DOMAIN,
            "policy",
            &self.project,
            &self.membership,
            &self.device,
            owner,
            &self.receiver,
            &self.rules,
        ))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    policy: Policy,
    signature: Signatures,
}
impl Plan {
    fn verify(&self) -> Result<String> {
        let d = self.policy.digest()?;
        check_both(
            &self.policy.owner.signing,
            &(DOMAIN, "policy", &d),
            &self.signature,
        )?;
        Ok(d)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Card {
    project: String,
    membership: String,
    owner: String,
    plan: String,
    root: Locked,
    receiver: Locked,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capsule {
    plan: Plan,
    standby: Contact,
    transfer: Value,
    wrapped: String,
    boxes: BTreeMap<String, Envelope>,
    signature: Signatures,
}
fn contact(h: &Holder) -> Contact {
    Contact {
        signing: h.0.public(),
        encryption: h.1.public(),
    }
}
fn stamp(
    d: &str,
    successor: &str,
    wrapped: &str,
    boxes: &BTreeMap<String, Envelope>,
) -> Result<String> {
    let list: Vec<_> = boxes
        .iter()
        .map(|(p, e)| (p, &e.encapsulation, &e.ciphertext))
        .collect();
    fingerprint(&(DOMAIN, "coverage", d, successor, wrapped, list))
}
impl Capsule {
    fn verify(&self) -> Result<(String, String)> {
        let d = self.plan.verify()?;
        let p = &self.plan.policy;
        let s = self.standby.pin()?;
        ensure(
            self.transfer["successor"] == s
                && self.transfer["previous"] == p.owner.pin()?
                && self.transfer["membership"] == p.membership
                && self.transfer["device"] == p.device
                && self.transfer["project"] == p.project
                && self.boxes.keys().eq(p.members.keys()),
        )?;
        let hash = stamp(&d, &s, &self.wrapped, &self.boxes)?;
        check_both(
            &p.owner.signing,
            &(DOMAIN, "coverage", hash),
            &self.signature,
        )?;
        Ok((d, s))
    }
}
fn cover(old: &Holder, plan: Plan, snapshot: Value) -> Result<Value> {
    let d = plan.verify()?;
    let p = &plan.policy;
    ensure(
        p.owner.pin()? == pin(old)?
            && snapshot["device"] == p.device
            && snapshot["project"] == p.project
            && snapshot["membership"] == p.membership
            && snapshot["policies"]
                .as_object()
                .ok_or(Error::Denied)?
                .keys()
                .collect::<BTreeSet<_>>()
                == p.rules.keys().collect(),
    )?;
    let seed = random::<96>()?;
    let new = Holder(
        DualAuthor::from_seeds(&seed[..64])?,
        Device::from_seed(&seed[64..])?,
    );
    let transfer = succession(old, &new, snapshot)?;
    let standby = contact(&new);
    let successor = standby.pin()?;
    let mut parts: BTreeMap<&str, Shares> = BTreeMap::new();
    let mut raw = Zeroizing::new(seed.to_vec());
    for (env, (k, pins)) in &p.rules {
        let scope = (DOMAIN, "layer", &d, &successor, env);
        let (sealed, key) = Content::seal(&scope, &raw)?;
        let pieces = Zeroizing::new(if *k == 1 {
            (1..=pins.len())
                .map(|i| [&[i as u8][..], key.as_slice()].concat())
                .collect::<Vec<_>>()
        } else {
            vsss_rs::Gf256::split_bytes(*k, pins.len(), &key, rng()?)
                .map_err(|_| Error::Recovery)?
        });
        let test = combine(*k, &pieces[..*k])?;
        ensure(sealed.open(&scope, &test)? == raw)?;
        raw = Zeroizing::new(bytes(&sealed)?);
        for (who, share) in pins.iter().zip(pieces.iter()) {
            parts
                .entry(who)
                .or_default()
                .insert(env.clone(), encode(share));
        }
    }
    let wrapped = encode(&*raw);
    let mut boxes = BTreeMap::new();
    for (who, mut values) in parts {
        let clear = Zeroizing::new(bytes(&values)?);
        for value in values.values_mut() {
            zeroize::Zeroize::zeroize(value);
        }
        boxes.insert(
            who.to_owned(),
            wrap(
                &p.members[who].encryption,
                &(DOMAIN, "share", &d, &successor, who),
                &clear,
            )?,
        );
    }
    let hash = stamp(&d, &successor, &wrapped, &boxes)?;
    let signature = old.0.sign(&(DOMAIN, "coverage", hash))?;
    let result = json!(Capsule {
        plan,
        standby,
        transfer,
        wrapped,
        boxes,
        signature
    });
    // Leave room for votes and offline credentials in the bounded bridge.
    ensure(bytes(&result)?.len() < 375 * 1024)?;
    Ok(result)
}
fn combine(k: usize, parts: &[Vec<u8>]) -> Result<Secret> {
    ensure(k > 0 && parts.len() >= k && parts.iter().all(|v| v.len() == 33))?;
    Ok(Zeroizing::new(if k == 1 {
        parts[0][1..].to_vec()
    } else {
        vsss_rs::Gf256::combine_bytes(&parts[..k]).map_err(|_| Error::Recovery)?
    }))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Vote {
    envelope: Envelope,
    signature: Signatures,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
    kind: String,
    expires: String,
    votes: BTreeMap<String, Vote>,
}
impl Challenge {
    fn check(&self) -> Result<()> {
        let now = unix_seconds()?;
        let expiry = self.expires.parse::<u64>().map_err(|_| Error::Invalid)?;
        ensure(
            (now..=now + 1000).contains(&expiry)
                && valid(&self.nonce)
                && matches!(self.kind.as_str(), "exercise" | "restore" | "replace"),
        )
    }
    fn scope(&self, s: &str, pin: &str) -> impl Serialize {
        (
            DOMAIN,
            "vote",
            s.to_string(),
            self.nonce.clone(),
            self.kind.clone(),
            self.expires.clone(),
            pin.to_string(),
        )
    }
}
fn vote(c: &Capsule, h: &Holder, ch: &Challenge, expected: &str) -> Result<Value> {
    ch.check()?;
    let (d, s) = c.verify()?;
    let p = &c.plan.policy;
    ensure(expected == p.owner.pin()?)?;
    let who = pin(h)?;
    let part = h.1.open(
        c.boxes.get(&who).ok_or(Error::Denied)?,
        &(DOMAIN, "share", d, &s, &who),
    )?;
    let scope = ch.scope(&s, &who);
    let message = if ch.kind == "replace" {
        &b"replace"[..]
    } else {
        &part[..]
    };
    let envelope = wrap(&p.receiver, &scope, message)?;
    let signature =
        h.0.sign(&(scope, &envelope.encapsulation, &envelope.ciphertext))?;
    Ok(json!(Vote {
        envelope,
        signature
    }))
}
fn recover_seed(c: &Capsule, ch: &Challenge, card: &Card, password: &[u8]) -> Result<Secret> {
    ch.check()?;
    let (d, s) = c.verify()?;
    let p = &c.plan.policy;
    ensure(
        card.plan == d
            && card.owner == p.owner.pin()?
            && card.project == p.project
            && card.membership == p.membership,
    )?;
    let receiver = Device::from_seed(&card.receiver.decrypt(password, &(DOMAIN, "receiver", &d))?)?;
    ensure(receiver.public() == p.receiver)?;
    let mut pieces: BTreeMap<&str, Zeroizing<Vec<Vec<u8>>>> = BTreeMap::new();
    for (who, v) in &ch.votes {
        let scope = ch.scope(&s, who);
        let member = p.members.get(who).ok_or(Error::Denied)?;
        check_both(
            &member.signing,
            &(&scope, &v.envelope.encapsulation, &v.envelope.ciphertext),
            &v.signature,
        )?;
        let mut shares: Shares = crate::wire::parse(&receiver.open(&v.envelope, &scope)?)?;
        for (env, (_, pins)) in &p.rules {
            if let Some(i) = pins.iter().position(|pin| pin == who) {
                let token = Zeroizing::new(shares.remove(env).ok_or(Error::Denied)?);
                let part = decode(&token)?;
                ensure(part.len() == 33 && part[0] as usize == i + 1)?;
                pieces.entry(env).or_default().push(part);
            }
        }
        ensure(shares.is_empty())?;
    }
    let mut raw = Zeroizing::new(decode(&c.wrapped)?);
    for (env, (k, _)) in p.rules.iter().rev() {
        let key = combine(*k, pieces.get(env.as_str()).ok_or(Error::Denied)?)?;
        let sealed: Content = crate::wire::parse(&raw)?;
        raw = sealed.open(&(DOMAIN, "layer", &d, &s, env), &key)?;
    }
    ensure(raw.len() == 96)?;
    Ok(raw)
}

fn check_documents(c: &Capsule, h: &Holder) -> Result<()> {
    let p = &c.plan.policy;
    let t = &c.transfer;
    let s = pin(h)?;
    ensure(s == c.standby.pin()?)?;
    let updates = t["updates"].as_object().ok_or(Error::Denied)?;
    let policies = t["policies"].as_object().ok_or(Error::Denied)?;
    ensure(!updates.is_empty() && policies.len() == p.rules.len())?;
    let mut digests = BTreeMap::new();
    for (set, value) in updates {
        let packet: Packet = read(value.clone())?;
        let rev = packet
            .context
            .get(2)
            .ok_or(Error::Denied)?
            .parse()
            .map_err(|_| Error::Invalid)?;
        let doc = Head {
            project: p.project.clone(),
            set: set.clone(),
            revision: rev,
            packet: packet.clone(),
        }
        .open(h)?;
        ensure(doc.agents.is_empty())?;
        doc.validate()?;
        digests.insert(set, packet.digest()?);
    }
    let mut versions = BTreeMap::new();
    for (env, value) in policies {
        ensure(p.rules.contains_key(env))?;
        let digest = if value.is_null() {
            "-".into()
        } else {
            let packet: Packet = read(value.clone())?;
            distribution::book(h, &p.project, env, &packet)?;
            packet.digest()?
        };
        versions.insert(env, digest);
    }
    check_both(
        &p.owner.signing,
        &(
            "envarin.poc/succession-v1",
            &p.membership,
            &p.project,
            &p.device,
            p.owner.pin()?,
            s,
            digests,
            versions,
        ),
        &read(t["signature"].clone())?,
    )
}
fn read<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| Error::Invalid)
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Inspect {
        capsule: Box<Capsule>,
        exercise: Value,
    },
    Setup {
        snapshot: Value,
        rules: Rules,
        members: BTreeMap<String, Contact>,
        root: Box<Locked>,
        password: String,
        relationship: String,
    },
    Cover {
        snapshot: Value,
        plan: Box<Plan>,
    },
    Vote {
        capsule: Box<Capsule>,
        challenge: Challenge,
        expected: String,
    },
    Finish {
        capsule: Box<Capsule>,
        challenge: Challenge,
        card: Box<Card>,
        password: String,
        relationship: String,
    },
}
// The CLI can refresh an existing plan and contribute with its selected
// device. Card creation and replacement stay in the portable owner workflow.
pub(in crate::scenario) fn for_holder(holder: &Holder, input: Value) -> Result<Value> {
    match read(input)? {
        Request::Cover { snapshot, plan } => cover(holder, *plan, snapshot),
        Request::Vote {
            capsule,
            challenge,
            expected,
        } => vote(&capsule, holder, &challenge, &expected),
        _ => Err(Error::Denied),
    }
}
pub(in crate::scenario) fn run(
    active: Option<&(Holder, PublicKeys)>,
    input: Value,
) -> Result<Value> {
    match read(input)? {
        Request::Inspect { capsule, exercise } => {
            let (digest, s) = capsule.verify()?;
            if exercise["successor"] == s {
                let nonce: String = read(exercise["nonce"].clone())?;
                let expires: String = read(exercise["expires"].clone())?;
                check_both(
                    &capsule.standby.signing,
                    &(DOMAIN, "exercise", &s, nonce, expires),
                    &read(exercise["proof"].clone())?,
                )?;
            }
            Ok(json!({"plan":digest}))
        }
        Request::Setup {
            snapshot,
            rules,
            members,
            root,
            password,
            relationship,
        } => {
            let (old, public) = active.ok_or(Error::Denied)?;
            let password = Zeroizing::new(password);
            let relationship = Zeroizing::new(relationship);
            ensure(
                password != relationship
                    && DualAuthor::from_seeds(
                        &root.decrypt(relationship.as_bytes(), &root_scope())?,
                    )?
                    .public()
                        == *public,
            )?;
            let seed = random::<32>()?;
            let policy = Policy {
                project: read(snapshot["project"].clone())?,
                device: read(snapshot["device"].clone())?,
                membership: read(snapshot["membership"].clone())?,
                owner: contact(old),
                receiver: Device::from_seed(&seed[..])?.public(),
                members,
                rules,
            };
            let d = policy.digest()?;
            let signature = old.0.sign(&(DOMAIN, "policy", &d))?;
            let card = Card {
                project: policy.project.clone(),
                membership: policy.membership.clone(),
                owner: policy.owner.pin()?,
                receiver: Locked::encrypt(
                    password.as_bytes(),
                    &(DOMAIN, "receiver", &d),
                    &seed[..],
                )?,
                plan: d,
                root: *root,
            };
            let capsule = cover(old, Plan { policy, signature }, snapshot)?;
            Ok(json!({"card":card,"capsule":capsule}))
        }
        Request::Cover { snapshot, plan } => {
            cover(&active.ok_or(Error::Denied)?.0, *plan, snapshot)
        }
        Request::Vote {
            capsule,
            challenge,
            expected,
        } => vote(
            &capsule,
            &active.ok_or(Error::Denied)?.0,
            &challenge,
            &expected,
        ),
        Request::Finish {
            capsule,
            challenge,
            card,
            password,
            relationship,
        } => {
            let password = Zeroizing::new(password);
            let relationship = Zeroizing::new(relationship);
            ensure(challenge.kind != "replace")?;
            let root = DualAuthor::from_seeds(
                &card.root.decrypt(relationship.as_bytes(), &root_scope())?,
            )?;
            let seed = recover_seed(&capsule, &challenge, &card, password.as_bytes())?;
            let (new, file) = seeded_bundle(&root, &card.root, password.as_bytes(), &seed)?;
            check_documents(&capsule, &new)?;
            if challenge.kind == "exercise" {
                let proof = new.0.sign(&(
                    DOMAIN,
                    "exercise",
                    pin(&new)?,
                    challenge.nonce,
                    challenge.expires,
                ))?;
                return Ok(json!({"proof":proof,"pin":fingerprint(&root.public())?}));
            }
            Ok(
                json!({"bundle":file,"pin":fingerprint(&root.public())?,"transfer":capsule.transfer}),
            )
        }
    }
}
