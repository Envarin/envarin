//! Pre-authorize exact successor ciphertexts. No previous private device
//! key or reusable transfer signature enters a recovery package.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    project: String,
    membership: String,
    device: String,
    heads: Vec<Head>,
    policies: BTreeMap<String, Option<Packet>>,
}

pub(in crate::scenario) fn prepare(old: &Holder, new: &Holder, input: Value) -> Result<Value> {
    let Snapshot {
        project,
        membership,
        device,
        heads,
        policies,
    } = serde_json::from_value(input).map_err(|_| Error::Invalid)?;
    ensure(
        [&project, &membership, &device]
            .iter()
            .all(|s| crate::scenario::uuid(s))
            && (1..=64).contains(&heads.len()),
    )?;
    let previous = pin(old)?;
    let successor = pin(new)?;
    ensure(previous != successor)?;
    let mut updates = BTreeMap::new();
    let mut digests = BTreeMap::new();
    for head in heads {
        ensure(head.project == project && crate::scenario::uuid(&head.set) && head.revision > 0)?;
        let mut doc = head.open(old)?;
        doc.validate()?;
        // Never bootstrap unattended authority on a replacement device.
        doc.agents.clear();
        let packet: Packet = serde_json::from_value(head.next(new, &doc, "recovery", false)?)
            .map_err(|_| Error::Invalid)?;
        packet.check(&new.0.public(), "revision")?;
        let verified: Document = packet.open(new, "revision")?;
        ensure(fingerprint(&doc)? == fingerprint(&verified)?)?;
        ensure(digests.insert(head.set.clone(), packet.digest()?).is_none())?;
        updates.insert(head.set, packet);
    }
    let mut rules = BTreeMap::new();
    let mut versions = BTreeMap::new();
    for (env, policy) in policies {
        ensure(crate::scenario::uuid(&env))?;
        let restored = if let Some(source) = policy {
            let (version, book) = distribution::book(old, &project, &env, &source)?;
            let next = version.checked_add(1).ok_or(Error::Invalid)?;
            let packet = Packet::seal(
                new,
                &new.1.public(),
                "distribution",
                vec![
                    project.clone(),
                    env.clone(),
                    successor.clone(),
                    next.to_string(),
                ],
                &book,
            )?;
            let (_, check) = distribution::book(new, &project, &env, &packet)?;
            ensure(fingerprint(&check)? == fingerprint(&book)?)?;
            Some(packet)
        } else {
            None
        };
        versions.insert(
            env.clone(),
            match &restored {
                Some(packet) => packet.digest()?,
                None => "-".into(),
            },
        );
        rules.insert(env, restored);
    }
    let signature = old.0.sign(&(
        "envarin.poc/succession-v1",
        &membership,
        &project,
        &device,
        &previous,
        &successor,
        &digests,
        &versions,
    ))?;
    Ok(
        json!({"membership":membership,"project":project,"device":device,"previous":previous,"successor":successor,
        "updates":updates,"policies":rules,"signature":signature}),
    )
}
