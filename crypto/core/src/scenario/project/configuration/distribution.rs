//! Encrypted policy and comparison material. The service never receives an
//! entry identifier, name, plaintext digest or value in distribution metadata.
use super::super::Contact;
use super::*;
mod delegate;
pub(super) use delegate::Delivered;
#[cfg(unix)]
pub(super) use delegate::{Delivery, dispatch};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Rules {
    #[serde(skip_serializing_if = "Option::is_none")]
    variable_updates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_variables: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_updates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_secrets: Option<bool>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct Policy {
    environment: Rules,
    sets: BTreeMap<String, Rules>,
    recipients: BTreeMap<String, Rules>,
    entries: BTreeMap<String, Rules>,
}

impl Policy {
    fn allows(&self, set: &str, invite: &str, key: &str, secret: bool, new: bool) -> bool {
        [
            self.entries.get(&format!("{set}/{key}")),
            self.recipients.get(&format!("{set}/{invite}")),
            self.sets.get(set),
            Some(&self.environment),
        ]
        .into_iter()
        .flatten()
        .find_map(|r| match (secret, new) {
            (true, true) => r.new_secrets,
            (true, false) => r.secret_updates,
            (false, true) => r.new_variables,
            (false, false) => r.variable_updates,
        })
        .unwrap_or(!(secret && new))
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Save {
        project: String,
        environment: String,
        version: u32,
        policy: Policy,
    },
    Load {
        project: String,
        environment: String,
        policy: Packet,
    },
    Distributors {
        head: Head,
        environment: String,
    },
    Issue {
        head: Head,
        access: Box<Access>,
        rights: String,
        policy: Packet,
        pinned: bool,
        binding: Option<String>,
    },
    Renew {
        head: Head,
        record: Box<Record>,
        policy: Packet,
        receipt: Packet,
    },
    Pending {
        head: Head,
        receipt: Delivered,
    },
}

pub(super) fn book(h: &Holder, project: &str, env: &str, packet: &Packet) -> Result<(u32, Policy)> {
    packet.check(&h.0.public(), "distribution")?;
    let c = &packet.context;
    ensure(c.len() == 4 && c[0] == project && c[1] == env && c[2] == pin(h)?)?;
    let version = c[3].parse().map_err(|_| Error::Invalid)?;
    ensure(version > 0)?;
    Ok((version, packet.open(h, "distribution")?))
}

// Only an actually released entry counts as existing. Keep withheld entries
// withheld even after unrelated edits, policy changes and value replacements.
#[derive(Serialize, Deserialize, Default)]
struct Snapshot {
    version: u32,
    released: BTreeMap<String, (String, String)>,
    pending: BTreeMap<String, String>,
    // Aligned with released in BTreeMap order. Legacy receipts have no history.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    history: Vec<u32>,
}

fn entry_key(row: &Value) -> Result<String> {
    let name = row["name"].as_str().ok_or(Error::Invalid)?;
    Ok(row["id"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("default/{name}")))
}

// Only already-disclosed entries can accumulate history. The highest set bit
// anchors the first observation. Lower bits mark value changes, newest first.
// No old value, digest, identifier or equality capability is sent to the reader.
fn record_history(
    view: &mut Value,
    next: &mut Snapshot,
    prior: Option<&Snapshot>,
    rights: &str,
) -> Result<()> {
    let permits = |right: &str| rights.split(',').any(|r| r == right);
    if !permits("history.read") {
        return Ok(());
    }
    let previous = prior.filter(|p| p.pending.is_empty() && p.history.len() == p.released.len());
    let old: BTreeMap<_, _> = previous
        .into_iter()
        .flat_map(|p| p.released.iter().zip(&p.history))
        .map(|((id, pair), bits)| (id, (pair, *bits)))
        .collect();
    let mut markers = BTreeMap::new();
    for row in view["entries"].as_array_mut().ok_or(Error::Invalid)? {
        let key = entry_key(row)?;
        if row["kind"] == "secret" && !(permits("secret.read") || permits("secret.compare")) {
            markers.insert(key, 0);
            continue;
        }
        let current = next.released.get(&key).ok_or(Error::Invalid)?;
        let bits = match old.get(&key) {
            Some((prior, bits)) if *bits != 0 && prior.0 == current.0 => {
                let anchor = bits & (1 << 31);
                anchor | (bits << 1) | u32::from(current.1 != prior.1)
            }
            _ => 1,
        };
        row["history"] = json!(bits);
        markers.insert(key, bits);
    }
    next.history = markers.into_values().collect();
    Ok(())
}

fn compare(
    view: &mut Value,
    previous: Option<&Snapshot>,
    policy: &Policy,
    set: &str,
    invite: &str,
    version: u32,
) -> Result<Snapshot> {
    let mut next = Snapshot {
        version,
        ..Default::default()
    };
    let entries = view["entries"].as_array_mut().ok_or(Error::Invalid)?;
    for item in std::mem::take(entries) {
        let name = item["name"].as_str().ok_or(Error::Invalid)?;
        // Schema defaults have no entry ID. Names stay inside the sealed receipt.
        let key = entry_key(&item)?;
        ensure(!next.pending.contains_key(&key) && !next.released.contains_key(&key))?;
        let identity = fingerprint(&(&item["name"], &item["kind"]))?;
        let value = fingerprint(&item["value"])?;
        if let Some(old) = previous {
            let existing = old.released.get(&key);
            let fresh = existing.is_none();
            let reclassified = existing.is_some_and(|(id, _)| id != &identity);
            let changed = existing.is_none_or(|(_, digest)| digest != &value);
            if old.pending.contains_key(&key)
                || reclassified
                || (changed && !policy.allows(set, invite, &key, item["kind"] == "secret", fresh))
            {
                next.pending.insert(key, name.to_owned());
                continue;
            }
        }
        next.released.insert(key, (identity, value));
        entries.push(item);
    }
    Ok(next)
}

impl Request {
    pub(super) fn execute(self, h: &Holder, root: &PublicKeys) -> Result<Value> {
        match self {
            Self::Save {
                project,
                environment,
                version,
                policy,
            } => {
                ensure(version > 0)?;
                Ok(json!(Packet::seal(
                    h,
                    &h.1.public(),
                    "distribution",
                    vec![project, environment, pin(h)?, version.to_string()],
                    &policy
                )?))
            }
            Self::Load {
                project,
                environment,
                policy,
            } => {
                let (version, rules) = book(h, &project, &environment, &policy)?;
                Ok(json!({"version":version,"rules":rules}))
            }
            Self::Pending { head, receipt } => {
                receipt.verify(
                    &Contact {
                        signing: h.0.public(),
                        encryption: h.1.public(),
                    },
                    None,
                )?;
                let c = &receipt.context;
                ensure(c[0] == head.project && c[1] == head.set && c[8] == head.packet.digest()?)?;
                let snap: Snapshot = receipt.open(h, "continuation")?;
                Ok(json!({"names":snap.pending.values().collect::<Vec<_>>()}))
            }
            Self::Distributors { head, environment } => {
                let doc = head.open(h)?;
                Ok(
                    json!({"agents":doc.agents.iter().filter(|(_,b)| b.distributor(&environment).is_ok())
                    .map(|(id,b)|json!({"id":id,"client":b.label()})).collect::<Vec<_>>()}),
                )
            }
            Self::Issue {
                head,
                access,
                rights,
                policy,
                pinned,
                binding,
            } => {
                ensure(!pinned || binding.is_none())?;
                issue(
                    h,
                    root,
                    head,
                    *access,
                    rights,
                    policy,
                    if pinned {
                        "pinned"
                    } else if binding.is_some() {
                        "agent"
                    } else {
                        "follow"
                    },
                    binding,
                    None,
                )
            }
            Self::Renew {
                head,
                record,
                policy,
                receipt,
            } => {
                receipt.check(&h.0.public(), "continuation")?;
                let c = &receipt.context;
                ensure(
                    c.len() == 13
                        && c[0] == head.project
                        && c[1] == head.set
                        && c[3] == record.binding[3]
                        && c[11] == "follow"
                        && head.revision > 1
                        && c[2] == (head.revision - 1).to_string()
                        && head.packet.context.get(4) == Some(&c[8]),
                )?;
                let snap: Snapshot = receipt.open(h, "continuation")?;
                let access = Access {
                    record: *record,
                    expected: c[4].clone(),
                };
                issue(
                    h,
                    root,
                    head,
                    access,
                    c[5].clone(),
                    policy,
                    "follow",
                    None,
                    Some((c[6].clone(), snap)),
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn issue(
    h: &Holder,
    root: &PublicKeys,
    head: Head,
    access: Access,
    rights: String,
    policy: Packet,
    mode: &str,
    binding: Option<String>,
    prior: Option<(String, Snapshot)>,
) -> Result<Value> {
    access.validate(h, root, true)?;
    let b = &access.record.binding;
    ensure(head.project == b[0] && rights_valid(&rights))?;
    let (version, mut rules) = book(h, &head.project, &b[1], &policy)?;
    let doc = head.open(h)?;
    let comparison = rights.split(',').any(|r| r == "secret.compare");
    let mut projection = if comparison {
        // Evaluate withholding on real values, then replace them before sealing.
        ensure(binding.is_none() && mode != "agent")?;
        doc.view(&b[1], Some(&format!("{rights},secret.read")))
    } else if rights.split(',').any(|r| r == "export") {
        doc.ready_view(&b[1])?.0
    } else {
        doc.view(&b[1], Some(&rights))
    };
    let (parent, previous) = match prior {
        None => ("manual".to_owned(), None),
        Some((id, snapshot)) => {
            ensure(version >= snapshot.version)?;
            (id, Some(snapshot))
        }
    };
    let mut next = compare(
        &mut projection,
        previous.as_ref(),
        &rules,
        &head.set,
        &b[3],
        version,
    )?;
    record_history(&mut projection, &mut next, previous.as_ref(), &rights)?;
    if comparison {
        use hmac::{Hmac, KeyInit, Mac};
        #[derive(Deserialize)]
        struct Capability {
            comparison_key: String,
        }
        let capability: Capability = head.packet.open(h, "revision")?;
        let key = Zeroizing::new(decode(&capability.comparison_key)?);
        ensure(key.len() == 32)?;
        for row in projection["entries"].as_array_mut().ok_or(Error::Invalid)? {
            if row["kind"] != "secret" {
                continue;
            }
            let value = row
                .as_object_mut()
                .ok_or(Error::Invalid)?
                .remove("value")
                .ok_or(Error::Invalid)?;
            ensure(value.is_string())?;
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).map_err(|_| Error::Invalid)?;
            mac.update(&Zeroizing::new(bytes(&(
                "envarin.poc/equality-v1",
                &head.project,
                &head.set,
                head.revision,
                &b[7],
                &b[10],
                &row["name"],
                value,
            ))?));
            row["equality"] = json!(encode(mac.finalize().into_bytes()));
            let id = row["id"].as_str().ok_or(Error::Invalid)?;
            if let Some(old) = previous.as_ref().and_then(|s| s.released.get(id)) {
                row["changed_since_delivery"] = json!(Some(old) != next.released.get(id));
            }
        }
    }
    let pending = !next.pending.is_empty();
    if pending {
        projection["incomplete"] = json!(true);
    }
    if rights
        .split(',')
        .any(|r| r.ends_with(".read") || r == "secret.name")
    {
        projection["title"] = json!(doc.title);
    }
    let mut context = vec![
        head.project,
        head.set,
        head.revision.to_string(),
        b[3].clone(),
        access.expected,
        rights,
        uuid()?,
    ];
    let view = Packet::seal(
        h,
        &access.record.recipient.encryption,
        "view",
        context.clone(),
        &projection,
    )?;
    context.extend([
        view.digest()?,
        head.packet.digest()?,
        policy.digest()?,
        parent,
        mode.into(),
        if pending { "review" } else { "clear" }.into(),
    ]);
    let receipt = Packet::seal(h, &h.1.public(), "continuation", context, &next)?;
    let mut result = json!({"view":view,"receipt":receipt});
    if let Some(id) = binding {
        let (key, expires) = doc
            .agents
            .get(&id)
            .ok_or(Error::Denied)?
            .distributor(&b[1])?;
        ensure(key.pin()? != b[10])?;
        let mut scope = view.context.clone();
        scope.extend([
            b[1].clone(),
            id,
            key.pin()?,
            expires.to_string(),
            policy.digest()?,
            pin(h)?,
        ]);
        rules.sets.retain(|k, _| k == &scope[1]);
        rules
            .recipients
            .retain(|k, _| k == &format!("{}/{}", scope[1], b[3]));
        rules
            .entries
            .retain(|k, _| k.starts_with(&format!("{}/", scope[1])));
        result["mandate"] = json!(Packet::seal(
            h,
            &key.encryption,
            "redistribution",
            scope,
            &json!({"recipient":access.record.recipient,"snapshot":next,"policy":rules})
        )?);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rows(timeout: u32, secret: &str) -> Value {
        json!({"entries":[{"id":"a","kind":"config","name":"TIMEOUT","value":timeout},
        {"id":"b","kind":"secret","name":"TOKEN","value":secret}]})
    }
    #[test]
    fn history_tracks_only_continuous_disclosed_values() -> Result<()> {
        let step = |mut view: Value, prior: Option<&Snapshot>, rights: &str| -> Result<_> {
            let mut next = compare(&mut view, prior, &Policy::default(), "s", "i", 1)?;
            record_history(&mut view, &mut next, prior, rights)?;
            Ok((view["entries"].take(), next))
        };
        let rights = "config.read,delivery.read,history.read,secret.compare,secret.name";
        let (first, a) = step(rows(30, "one"), None, rights)?;
        assert_eq!(first[0]["history"], 1);
        let mut reversed = rows(60, "one");
        reversed["entries"].as_array_mut().unwrap().reverse();
        let (second, b) = step(reversed, Some(&a), rights)?;
        assert_eq!(second[0]["history"], 2);
        assert_eq!(second[1]["history"], 3);
        let (third, mut c) = step(rows(60, "two"), Some(&b), rights)?;
        assert_eq!(third[0]["history"], 6);
        assert_eq!(third[1]["history"], 5);
        for _ in 0..35 {
            c = step(rows(60, "two"), Some(&c), rights)?.1;
        }
        assert_eq!(c.history, vec![1 << 31, 1 << 31]);
        c.pending.insert("new".into(), "held".into());
        assert_eq!(step(rows(90, "two"), Some(&c), rights)?.0[0]["history"], 1);
        let (names, _) = step(
            rows(30, "one"),
            None,
            "config.read,delivery.read,history.read,secret.name",
        )?;
        assert!(names[1].get("history").is_none());
        let (legacy, snapshot) = step(rows(30, "one"), None, "config.read")?;
        assert!(legacy[0].get("history").is_none() && snapshot.history.is_empty());
        Ok(())
    }

    #[test]
    fn separate_updates_additions_and_overrides() -> Result<()> {
        let mut policy = Policy::default();
        let initial = compare(&mut rows(30, "one"), None, &policy, "s", "i", 1)?;
        let mut updated = rows(60, "two");
        updated["entries"].as_array_mut().unwrap().extend([
            json!({"id":"c","kind":"secret","name":"NEW","value":"three"}),
            json!({"id":"d","kind":"config","name":"PORT","value":80}),
        ]);
        let mut candidate = updated.clone();
        let next = compare(&mut candidate, Some(&initial), &policy, "s", "i", 1)?;
        assert_eq!(next.released.len(), 3);
        assert_eq!(next.pending["c"], "NEW");
        assert!(!candidate.to_string().contains("three"));
        policy.environment.new_secrets = Some(true);
        policy.sets.entry("s".into()).or_default().secret_updates = Some(false);
        policy
            .recipients
            .entry("s/i".into())
            .or_default()
            .variable_updates = Some(false);
        policy
            .entries
            .entry("s/a".into())
            .or_default()
            .variable_updates = Some(true);
        let x = compare(&mut updated.clone(), Some(&initial), &policy, "s", "i", 2)?;
        assert!(
            x.pending.contains_key("b")
                && x.released.contains_key("a")
                && x.released.contains_key("c")
        );
        let x = compare(&mut updated, Some(&next), &policy, "s", "i", 2)?;
        assert!(x.pending.contains_key("c") && x.released.contains_key("b"));
        let mut renamed = rows(80, "two");
        renamed["entries"][1]["name"] = json!("OTHER");
        assert!(
            compare(&mut renamed, Some(&initial), &policy, "s", "i", 2)?
                .pending
                .contains_key("b")
        );
        Ok(())
    }
}
