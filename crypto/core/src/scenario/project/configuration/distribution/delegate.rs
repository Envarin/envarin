//! An owner-signed mandate is the only source of the destination key, rights
//! and policy. Both the recipient and owner authenticate delegated packets.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    agent: Contact,
    mandate: Packet,
}

#[derive(Deserialize)]
pub(in super::super) struct Delivered {
    #[serde(flatten)]
    packet: Packet,
    authority: Option<Box<Authority>>,
}

impl std::ops::Deref for Delivered {
    type Target = Packet;
    fn deref(&self) -> &Packet {
        &self.packet
    }
}

fn revision(c: &[String]) -> Result<u32> {
    c.get(2)
        .ok_or(Error::Invalid)?
        .parse()
        .map_err(|_| Error::Invalid)
}

impl Delivered {
    pub(in super::super) fn verify(&self, owner: &Contact, env: Option<&str>) -> Result<()> {
        let c = &self.context;
        let receipt = env.is_none();
        let size = if receipt { 13 } else { 7 };
        let purpose = if receipt { "continuation" } else { "view" };
        let Some(proof) = &self.authority else {
            ensure(c.len() == size)?;
            return self.check(&owner.signing, purpose);
        };
        proof.mandate.check(&owner.signing, "redistribution")?;
        let m = &proof.mandate.context;
        ensure(
            m.len() == 13
                && c.len() == size + if receipt { 2 } else { 1 }
                && m[..2] == c[..2]
                && m[3..6] == c[3..6]
                && revision(m)? < revision(c)?
                && env.is_none_or(|value| m[7] == value)
                && m[9] == proof.agent.pin()?
                && m[12] == owner.pin()?
                && c[size] == proof.mandate.digest()?
                && rights_valid(&m[5]),
        )?;
        if receipt {
            ensure(c[9] == m[11] && c[11] == "agent")?;
        }
        self.check(&proof.agent.signing, purpose)
    }
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Delivery {
    mandate: Packet,
    progress: Option<Packet>,
    parent: String,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    recipient: Contact,
    snapshot: Snapshot,
    policy: Policy,
}

// Only reached through the persisted assignment and signed governance chain.
#[cfg(unix)]
pub(in super::super) fn dispatch(
    h: &Holder,
    owner: &Contact,
    input: &Packet,
    delivery: Option<Delivery>,
    cursors: &mut BTreeMap<String, (u32, String)>,
) -> Result<Value> {
    let j = &input.context;
    let Some(Delivery {
        mandate,
        progress,
        parent,
    }) = delivery
    else {
        return Ok(json!({"revision":j[2],"input":input.digest()?}));
    };
    mandate.check(&owner.signing, "redistribution")?;
    let m = &mandate.context;
    ensure(
        m.len() == 13
            && m[..2] == j[..2]
            && m[7] == j[3]
            && m[8] == j[8]
            && m[9] == j[10]
            && m[10] == j[14]
            && m[12] == j[4]
            && rights_valid(&m[5])
            && revision(m)? < revision(j)?,
    )?;
    // A retry can use the same parent until the next accepted receipt is
    // observed. Earlier parents and conflicting versions stay retired locally.
    let source = progress.as_ref().unwrap_or(&mandate);
    let cursor = (revision(&source.context)?, source.digest()?);
    if let Some(old) = cursors.get(&m[3]) {
        ensure(old == &cursor || old.0 < cursor.0)?;
    } else {
        ensure(cursors.len() < 2048)?;
    }
    let auth: Authorization = mandate.open(h, "redistribution")?;
    let previous = if let Some(p) = progress {
        p.check(&h.0.public(), "redistribution-progress")?;
        let c = &p.context;
        ensure(
            c.len() == 14
                && c[..2] == m[..2]
                && c[3..6] == m[3..6]
                && c[6] == parent
                && c[13] == mandate.digest()?
                && revision(m)? < revision(c)?
                && revision(c)? < revision(j)?,
        )?;
        p.open(h, "redistribution-progress")?
    } else {
        ensure(parent == m[6])?;
        auth.snapshot
    };
    let mut data: Value = input.open(h, "agent-input")?;
    let mut view = data["view"].take();
    let permits = |right: &str| m[5].split(',').any(|v| v == right);
    let entries = view["entries"].as_array_mut().ok_or(Error::Invalid)?;
    if permits("export") {
        ensure(data["ready"] == true && permits("config.read") && permits("secret.read"))?;
        entries.extend_from_slice(data["defaults"].as_array().ok_or(Error::Invalid)?);
    } else {
        entries.retain_mut(|item| {
            if item["kind"] == "config" {
                return permits("config.read");
            }
            if item["kind"] != "secret" {
                return false;
            }
            if permits("secret.read") {
                return true;
            }
            if let Some(row) = item.as_object_mut() {
                row.remove("value");
            }
            permits("secret.name")
        });
    }
    if permits("secret.read") || permits("config.read") || permits("secret.name") {
        view["title"] = data["title"].take();
    }
    let mut next = compare(
        &mut view,
        Some(&previous),
        &auth.policy,
        &m[1],
        &m[3],
        previous.version,
    )?;
    // An Agent can skip revisions while offline. Never date a change across a gap.
    let adjacent = cursor.0.checked_add(1) == Some(revision(j)?);
    record_history(&mut view, &mut next, adjacent.then_some(&previous), &m[5])?;
    let pending = !next.pending.is_empty();
    if pending {
        view["incomplete"] = json!(true);
    }
    let mut c = m[..7].to_vec();
    c[2] = j[2].clone();
    c[6] = uuid()?;
    let mut scope = c.clone();
    scope.push(mandate.digest()?);
    let view = Packet::seal(h, &auth.recipient.encryption, "view", scope, &view)?;
    c.extend([
        view.digest()?,
        j[9].clone(),
        m[11].clone(),
        parent,
        "agent".into(),
        if pending {
            "review".into()
        } else {
            "clear".into()
        },
        mandate.digest()?,
    ]);
    let progress = Packet::seal(
        h,
        &h.1.public(),
        "redistribution-progress",
        c.clone(),
        &next,
    )?;
    c.push(progress.digest()?);
    let receipt = Packet::seal(h, &owner.encryption, "continuation", c, &next)?;
    cursors.insert(m[3].clone(), cursor);
    Ok(
        json!({"delivery":{"view":view,"receipt":receipt,"progress":progress},"digest":receipt.digest()?,
        "review":pending,"revision":j[2]}),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;
    fn contact(h: &Holder) -> Contact {
        Contact {
            signing: h.0.public(),
            encryption: h.1.public(),
        }
    }

    #[test]
    fn delegated_views_need_the_owner_and_agent_and_preserve_pending_entries() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let agent = Holder(DualAuthor::new()?, Device::new()?);
        let reader = Holder(DualAuthor::new()?, Device::new()?);
        let initial = json!({"entries":[{"id":"a","kind":"secret","name":"DB","value":"old"}]});
        let policy = Policy::default();
        let snapshot = compare(&mut initial.clone(), None, &policy, "set", "invite", 1)?;
        let mut m: Vec<_> = [
            "project",
            "set",
            "1",
            "invite",
            "code",
            "secret.read",
            "grant",
            "prod",
            "binding",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        m.extend([pin(&agent)?, "expiry".into(), "policy".into(), pin(&owner)?]);
        let mandate = Packet::seal(
            &owner,
            &agent.1.public(),
            "redistribution",
            m,
            &json!({"recipient":contact(&reader),"snapshot":snapshot,"policy":policy}),
        )?;
        let job = |rev: &str, env: &str| {
            let scope = vec![
                "project".into(),
                "set".into(),
                rev.into(),
                env.into(),
                pin(&owner)?,
                "-".into(),
                "-".into(),
                "-".into(),
                "binding".into(),
                "digest".into(),
                pin(&agent)?,
                "client".into(),
                "subject".into(),
                "redistribute".into(),
                "expiry".into(),
            ];
            Packet::seal(
                &owner,
                &agent.1.public(),
                "agent-input",
                scope,
                &json!({"title":"payments","view":{"entries":[
                {"id":"a","kind":"secret","name":"DB","value":"changed"},
                {"id":"b","kind":"secret","name":"NEW","value":"held"},
                {"id":"c","kind":"config","name":"TIMEOUT","value":"30"}]}}),
            )
        };
        let request = || {
            Some(Delivery {
                mandate: mandate.clone(),
                parent: "grant".into(),
                progress: None,
            })
        };
        let mut cursors = BTreeMap::new();
        let mut run = |rev: &str, env: &str, task: Option<Delivery>| {
            dispatch(
                &agent,
                &contact(&owner),
                &job(rev, env)?,
                task,
                &mut cursors,
            )
        };
        assert!(run("2", "stage", request()).is_err());
        assert!(run("1", "prod", request()).is_err());
        let next = run("2", "prod", request())?;
        let packets = &next["delivery"];
        let authority = json!({"mandate":mandate,"agent":contact(&agent)});
        let parse = |v: Value| serde_json::from_value::<Delivered>(v).map_err(|_| Error::Invalid);
        let mut data = packets["view"].clone();
        assert!(
            parse(data.clone())?
                .verify(&contact(&owner), Some("prod"))
                .is_err()
        );
        data["authority"] = authority.clone();
        let view = parse(data.clone())?;
        view.verify(&contact(&owner), Some("prod"))?;
        assert!(view.verify(&contact(&owner), Some("stage")).is_err());
        let visible: Value = view.open(&reader, "view")?;
        assert_eq!(visible["entries"].as_array().unwrap().len(), 1);
        assert_eq!(visible["entries"][0]["value"], "changed");
        assert_eq!(visible["incomplete"], true);
        assert!(!visible.to_string().contains("NEW"));
        data["context"][5] = json!("config.read,secret.read");
        assert!(parse(data)?.verify(&contact(&owner), Some("prod")).is_err());
        let mut evidence = packets["receipt"].clone();
        evidence["authority"] = authority;
        let receipt = parse(evidence)?;
        receipt.verify(&contact(&owner), None)?;
        let summary: Snapshot = receipt.open(&owner, "continuation")?;
        assert_eq!(summary.pending["b"], "NEW");
        let p: Packet = serde_json::from_value(packets["progress"].clone()).unwrap();
        let advanced = run(
            "4",
            "prod",
            Some(Delivery {
                mandate: mandate.clone(),
                parent: p.context[6].clone(),
                progress: Some(p),
            }),
        )?;
        assert_eq!(advanced["review"], true);
        assert!(run("5", "prod", request()).is_err());

        let mut scope = mandate.context.clone();
        scope[5] = "config.read,delivery.read,history.read,secret.read".into();
        let mut history = compare(&mut initial.clone(), None, &policy, "set", "invite", 1)?;
        record_history(&mut initial.clone(), &mut history, None, &scope[5])?;
        let delegated = Packet::seal(
            &owner,
            &agent.1.public(),
            "redistribution",
            scope,
            &json!({"recipient": contact(&reader), "snapshot":history, "policy":policy}),
        )?;
        for (version, expected) in [("2", 3), ("4", 1)] {
            let delivery = Delivery {
                mandate: delegated.clone(),
                parent: "grant".into(),
                progress: None,
            };
            let output = dispatch(
                &agent,
                &contact(&owner),
                &job(version, "prod")?,
                Some(delivery),
                &mut BTreeMap::new(),
            )?;
            let packet = parse(output["delivery"]["view"].clone())?;
            let view: Value = packet.open(&reader, "view")?;
            assert_eq!(view["entries"][0]["history"], expected);
            assert_eq!(view["entries"][1]["history"], 1);
        }
        Ok(())
    }
}
