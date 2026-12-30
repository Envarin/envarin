//! Replay owner decisions independently of the server's retention projection.
use super::*;
use std::collections::BTreeSet;

const DOMAIN: &str = "envarin.poc/retention-v1";

#[derive(Default)]
struct Policy {
    previous: Option<String>,
    ordinal: u64,
    days: Option<u64>,
    holds: BTreeSet<String>,
}
impl Policy {
    fn previous(&self) -> &str {
        self.previous.as_deref().unwrap_or("-")
    }
    fn cutoff(&self, issued: u64) -> Result<u64> {
        valid(self.holds.is_empty())?;
        issued
            .checked_sub(self.days.ok_or(Error::Invalid)? * 86400)
            .and_then(|seconds| seconds.checked_mul(1_000_000))
            .ok_or(Error::Invalid)
    }
}

struct Leaf {
    env: String,
    micros: u64,
    height: u64,
    previous: String,
    link: String,
}
fn manifest(leaves: &[&Leaf]) -> String {
    let mut hash = Sha256::new();
    for row in leaves {
        hash.update(format!(
            "{}:{}:{}:{}|",
            row.height, row.micros, row.previous, row.link
        ));
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize)]
pub(super) struct Segment {
    decision: String,
    issued: u64,
    previous: String,
    environment: String,
    count: usize,
    archive: String,
    through: u64,
    root: String,
    manifest: String,
}

#[derive(Default)]
pub(super) struct History {
    policies: BTreeMap<String, Policy>,
    ids: BTreeSet<String>,
    pulses: BTreeMap<u64, String>,
    live: Vec<Leaf>,
    pending: BTreeMap<String, Vec<Leaf>>,
    pub(super) expired: usize,
    pub(super) segments: Vec<Segment>,
}

fn number(s: &str) -> Result<u64> {
    let n = s.parse::<u64>().map_err(|_| Error::Invalid)?;
    valid(n.to_string() == s)?;
    Ok(n)
}

impl History {
    pub(super) fn summary(&self) -> Value {
        Value::Object(
            self.policies
                .iter()
                .map(|(env, p)| (env.clone(), json!({"days":p.days,"holds":p.holds.len()})))
                .collect(),
        )
    }
    pub(super) fn record(&mut self, frame: &[String; 14], head: &Head) -> Result<()> {
        if frame[5] == "witness-pulse" {
            self.pulses.insert(head.height, head.root.clone());
        } else if frame[7] != "-"
            && !matches!(
                frame[5].as_str(),
                "config-revision"
                    | "access-review"
                    | "secret-rotation"
                    | "workload-trust"
                    | "fleet-trust"
                    | "distribution"
            )
        {
            self.live.push(Leaf {
                env: frame[7].clone(),
                micros: number(&frame[3])?,
                height: head.height,
                previous: frame[2].clone(),
                link: head.root.clone(),
            });
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn check_archive(&self, id: &str, receipt: &Receipt, archive: &Scan) -> Result<()> {
        let segment = self
            .segments
            .iter()
            .find(|s| s.decision == id)
            .ok_or(Error::Invalid)?;
        valid(
            segment.archive == fingerprint(receipt)?
                && segment.through == archive.head.height
                && segment.root == archive.head.root,
        )?;
        let env = &segment.environment;
        let policy = archive.lifecycle.policies.get(env).ok_or(Error::Invalid)?;
        valid(policy.previous() == segment.previous)?;
        let cutoff = policy.cutoff(segment.issued)?;
        let rows = archive.lifecycle.eligible(env, cutoff);
        valid(segment.count == rows.len() && segment.manifest == manifest(&rows))
    }

    #[cfg(unix)]
    fn eligible(&self, env: &str, cutoff: u64) -> Vec<&Leaf> {
        self.live
            .iter()
            .filter(|l| l.env == env && l.micros <= cutoff)
            .take(128)
            .collect()
    }

    pub(super) fn complete(&self) -> Result<()> {
        valid(self.pending.is_empty())
    }

    pub(super) fn advance(
        &mut self,
        project: &str,
        head: &Head,
        f: &[String],
        authority: Option<&str>,
    ) -> Result<String> {
        let pin = authority.ok_or(Error::Invalid)?;
        if let [kind, stream, index, prev, time, env, link, id] = f {
            valid(
                kind == "expired"
                    && stream == project
                    && number(index)? == head.height + 1
                    && prev == &head.root
                    && uuid(env)
                    && hex(link)
                    && uuid(id),
            )?;
            let group = self.pending.entry(id.clone()).or_default();
            valid(group.len() < 128)?;
            group.push(Leaf {
                env: env.clone(),
                micros: number(time)?,
                height: head.height + 1,
                previous: prev.clone(),
                link: link.clone(),
            });
            return Ok(link.clone());
        }
        let [
            domain,
            stream,
            env,
            prev,
            id,
            action,
            arg,
            time,
            height,
            root,
            receipt,
            digest,
            ed,
            ml,
            encryption,
            classic,
            pq,
        ] = f
        else {
            return Err(Error::Invalid);
        };
        valid(
            domain == DOMAIN
                && stream == project
                && uuid(env)
                && uuid(id)
                && self.ids.insert(id.clone()),
        )?;
        let key = PublicKeys {
            ed25519: ed.clone(),
            ml_dsa_65: ml.clone(),
        };
        valid(fingerprint(&(&key, encryption))? == pin)?;
        let signatures = Signatures {
            ed25519: classic.clone(),
            ml_dsa_65: pq.clone(),
        };
        check_both(&key, &&f[..15], &signatures)?;
        let policy = self.policies.entry(env.clone()).or_default();
        valid(prev == policy.previous())?;
        let issued = number(time)?;
        if action != "expire" {
            valid(f[8..12].iter().all(|v| v == "-"))?;
        }
        match action.as_str() {
            "policy" => {
                let days = number(arg)?;
                valid((policy.days.unwrap_or(1)..=36500).contains(&days))?;
                policy.days = Some(days);
            }
            "hold" => valid(arg == "-" && policy.holds.insert(id.clone()))?,
            "release" => valid(policy.holds.remove(arg))?,
            "expire" => {
                let cutoff = policy.cutoff(issued)?;
                let through = number(height)?;
                valid(
                    policy.ordinal < through
                        && self.pulses.get(&through) == Some(root)
                        && decode(receipt)?.len() == 32,
                )?;
                let group = self.pending.remove(id).ok_or(Error::Invalid)?;
                valid(
                    group.len().to_string() == *arg
                        && group
                            .iter()
                            .all(|l| l.env == *env && l.height <= through && l.micros <= cutoff)
                        && manifest(&group.iter().collect::<Vec<_>>()) == *digest,
                )?;
                self.expired += group.len();
                self.segments.push(Segment {
                    decision: id.clone(),
                    issued,
                    previous: prev.clone(),
                    environment: env.clone(),
                    count: group.len(),
                    archive: receipt.clone(),
                    through,
                    root: root.clone(),
                    manifest: digest.clone(),
                });
            }
            _ => return Err(Error::Invalid),
        }
        policy.previous = Some(id.clone());
        policy.ordinal = head.height + 1;
        let hash = Sha256::digest(format!(
            "envarin.poc/control-v1|{}|{}|{}",
            head.height + 1,
            head.root,
            f.join("|")
        ));
        Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
    }
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    op: String,
    project: String,
    env: String,
    previous: String,
    id: String,
    action: String,
    arg: String,
    archive: Option<String>,
    pin: Option<String>,
}

#[cfg(unix)]
pub(crate) fn authorize(h: &project::Holder, dir: &Path, input: &[u8]) -> Result<Value> {
    let Decision {
        op,
        project,
        env,
        previous,
        id,
        action,
        mut arg,
        archive,
        pin,
    } = crate::wire::parse(input)?;
    valid(
        op == "audit_decide"
            && uuid(&project)
            && uuid(&env)
            && uuid(&id)
            && (previous == "-" || uuid(&previous)),
    )?;
    let key = h.0.public();
    let encryption = h.1.public();
    let issued = now()?;
    let mut evidence = [
        String::from("-"),
        String::from("-"),
        String::from("-"),
        String::from("-"),
    ];
    match action.as_str() {
        "policy" => valid((1..=36500).contains(&number(&arg)?))?,
        "hold" => valid(arg == "-")?,
        "release" => valid(uuid(&arg))?,
        "expire" => {
            let path = Path::new(archive.as_deref().ok_or(Error::Invalid)?);
            let witness = pin.ok_or(Error::Invalid)?;
            let owner = fingerprint(&(&key, &encryption))?;
            let data = load(path)?;
            let (receipt, scan) = parse(&data, &project, &witness)?;
            valid(
                witness != owner
                    && receipt.body.authority.as_ref() == Some(&owner)
                    && age(&receipt)? <= 300,
            )?;
            let policy = scan.lifecycle.policies.get(&env).ok_or(Error::Invalid)?;
            valid(policy.previous() == previous)?;
            let cutoff = policy.cutoff(issued)?;
            let rows = scan.lifecycle.eligible(&env, cutoff);
            valid(!rows.is_empty() && arg == "-")?;
            // The input can be a rolling witness file. Preserve these exact
            // verified rows outside the service before releasing the signature.
            let start = data
                .iter()
                .position(|b| *b == b'\n')
                .ok_or(Error::Invalid)?
                + 1;
            save(
                dir,
                &dir.join(format!("retained-{id}.jsonl")),
                &receipt,
                &data[start..],
                false,
            )?;
            arg = rows.len().to_string();
            evidence = [
                scan.head.height.to_string(),
                scan.head.root,
                fingerprint(&receipt)?,
                manifest(&rows),
            ];
        }
        _ => return Err(Error::Invalid),
    }
    let mut fields = vec![
        DOMAIN.into(),
        project,
        env,
        previous,
        id,
        action,
        arg,
        issued.to_string(),
    ];
    fields.extend(evidence);
    fields.extend([key.ed25519, key.ml_dsa_65, encryption]);
    let signature = h.0.sign(&fields)?;
    fields.extend([signature.ed25519, signature.ml_dsa_65]);
    Ok(json!({"fields":fields}))
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROJECT: &str = "12345678-1000-4000-8000-000000000001";
    const ENV: &str = "12345678-1000-4000-8000-000000000002";
    const ID: &str = "12345678-1000-4000-8000-000000000003";
    const OTHER: &str = "12345678-1000-4000-8000-000000000004";

    fn decision(
        owner: &project::Holder,
        previous: &str,
        id: &str,
        action: &str,
        arg: &str,
    ) -> Result<Vec<String>> {
        let request = json!({"op":"audit_decide","project":PROJECT,"env":ENV,"previous":previous,
            "id":id,"action":action,"arg":arg});
        let signed = authorize(owner, Path::new("."), &bytes(&request)?)?;
        crate::wire::parse(&bytes(&signed["fields"])?)
    }

    #[test]
    fn policy_requires_pinned_owner_both_signatures_and_ordered_changes() -> Result<()> {
        let owner = project::Holder(DualAuthor::new()?, Device::new()?);
        let pin = fingerprint(&(owner.0.public(), owner.1.public()))?;
        let initial = Head {
            height: 0,
            root: "initial".into(),
        };
        let policy = decision(&owner, "-", ID, "policy", "30")?;
        for authority in [None, Some("unknown")] {
            assert!(
                History::default()
                    .advance(PROJECT, &initial, &policy, authority)
                    .is_err()
            );
        }
        for index in [1, 2, 6, 15, 16] {
            let mut bad = policy.clone();
            bad[index] = if index == 6 {
                "10".into()
            } else {
                OTHER.into()
            };
            assert!(
                History::default()
                    .advance(PROJECT, &initial, &bad, Some(&pin))
                    .is_err()
            );
        }
        for (prev, days, accept) in [(ID, "29", false), ("-", "31", false), (ID, "31", true)] {
            let mut history = History::default();
            let root = history.advance(PROJECT, &initial, &policy, Some(&pin))?;
            let next = decision(&owner, prev, OTHER, "policy", days)?;
            assert_eq!(
                history
                    .advance(PROJECT, &Head { height: 1, root }, &next, Some(&pin))
                    .is_ok(),
                accept
            );
        }
        for days in ["0", "-1", "36501", "01"] {
            assert!(decision(&owner, "-", ID, "policy", days).is_err());
        }
        Ok(())
    }

    #[test]
    fn active_holds_and_missing_authorizations_block_expiration() -> Result<()> {
        let mut policy = Policy::default();
        assert!(policy.cutoff(86401).is_err());
        policy.days = Some(1);
        policy.holds.extend([ID.into(), OTHER.into()]);
        policy.holds.remove(ID);
        assert!(policy.cutoff(86401).is_err());
        policy.holds.remove(OTHER);
        assert_eq!(policy.cutoff(86401)?, 1_000_000);
        let mut history = History::default();
        let initial = Head {
            height: 0,
            root: "initial".into(),
        };
        let link = "a".repeat(64);
        let compact = ["expired", PROJECT, "1", "initial", "1", ENV, &link, ID].map(String::from);
        history.advance(PROJECT, &initial, &compact, Some("pin"))?;
        assert!(history.complete().is_err());
        Ok(())
    }

    #[test]
    fn selection_is_bounded_and_includes_exact_cutoff_only_in_target_environment() {
        let mut history = History::default();
        for height in 1..=140 {
            history.live.push(Leaf {
                env: if height == 1 { OTHER } else { ENV }.into(),
                micros: if height == 2 { 11 } else { 10 },
                height,
                previous: "p".into(),
                link: "h".into(),
            });
        }
        let rows = history.eligible(ENV, 10);
        assert_eq!(rows.len(), 128);
        assert_eq!(rows.first().unwrap().height, 3);
        assert_eq!(rows.last().unwrap().height, 130);
        assert_ne!(manifest(&rows), manifest(&rows[1..]));
    }
}
