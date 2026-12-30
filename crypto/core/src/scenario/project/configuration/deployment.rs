//! An owner-signed snapshot for one pinned workload. Reports go back only to
//! the owner. The release digest binds every observation to the same snapshot.
use super::super::Contact;
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifierHealth {
    fields: Vec<String>,
    signature: String,
}

impl VerifierHealth {
    fn check(&self, policy: &[String]) -> Result<()> {
        let f = &self.fields;
        ensure(
            policy.len() >= 15
                && f.len() == 12
                && f[0] == "envarin.poc/verifier-health-v1"
                && f[1] == policy[3]
                && (f[4] == policy[10] || policy.get(15) == Some(&f[4])),
        )?;
        let key = decode(&policy[14])?;
        ensure(key.len() == 44 && encode(&key[..12]) == "MCowBQYDK2VwAyEA")?;
        verify(&encode(&key[12..]), f, &self.signature)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    owner: Contact,
    workload: Contact,
    packet: Packet,
}
impl Release {
    fn check(&self, h: &Holder, recipient: bool, receipt: &str) -> Result<()> {
        let c = &self.packet.context;
        // Owners can verify historical reports predating readiness. Never
        // authorize workload retrieval or a fresh report without the new fields.
        let legacy = !recipient && c.len() == 10;
        ensure(
            legacy
                || (c.len() == 12
                    && decode(&c[10])?.len() == 32
                    && matches!(c[11].as_str(), "validated" | "unconfigured")),
        )?;
        ensure(
            c[4] == self.owner.pin()?
                && c[5] == self.workload.pin()?
                && c[4] != c[5]
                && c[if recipient { 5 } else { 4 }] == pin(h)?
                && self.packet.digest()? == receipt,
        )?;
        self.packet.check(&self.owner.signing, "release")
    }
}

// BTreeMap fixes ordering. Suppressed and absent declarations are omitted,
// while explicit empty strings remain present.
pub(super) fn resolve(
    head: &Head,
    h: &Holder,
    environment: &str,
) -> Result<(BTreeMap<String, String>, String)> {
    ensure(!environment.is_empty() && environment != "base")?;
    let doc = head.open(h)?;
    doc.validate()?;
    let (view, status) = doc.ready_view(environment)?;
    Ok((values(&view)?, status))
}
pub(super) fn values(view: &Value) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for row in view["entries"].as_array().ok_or(Error::Invalid)? {
        let name = row["name"].as_str().ok_or(Error::Invalid)?;
        let value = row["value"].as_str().ok_or(Error::Invalid)?;
        ensure(
            !value.contains('\0') && result.insert(name.to_owned(), value.to_owned()).is_none(),
        )?;
    }
    Ok(result)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    name: String,
    target: String,
    client: String,
    subject: String,
    expected: String,
    key: Contact,
}

impl Profile {
    fn check(&self, h: &Holder) -> Result<()> {
        ensure(
            !self.name.trim().is_empty()
                && self.name.len() <= 128
                && !self.name.chars().any(char::is_control)
                && !self.client.is_empty()
                && self.client.len() <= 100
                && self
                    .client
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && self.expected == self.key.pin()?
                && self.expected != pin(h)?,
        )
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Deployment {
    Key,
    Overview {
        head: Head,
        environment: String,
    },
    Enroll {
        project: String,
        set: String,
        environment: String,
        profile: Profile,
    },
    OpenProfile {
        project: String,
        set: String,
        environment: String,
        packet: Packet,
    },
    Fleet {
        fields: Vec<String>,
        inputs: Option<fleet::Inputs>,
    },
    FleetExport {
        project: String,
        environment: String,
        target: String,
        stage: fleet::Signed,
    },
    Trust {
        fields: Vec<String>,
    },
    SignBaseline {
        head: Head,
        environment: String,
        fields: Vec<String>,
    },
    VerifyBaseline {
        project: String,
        environment: String,
        fields: Vec<String>,
        proof: Signatures,
        health: Option<VerifierHealth>,
    },
    Attest {
        nonce: String,
        receipt: String,
        quote: String,
    },
    Snapshot {
        head: Head,
        environment: String,
    },
    Publish {
        #[serde(default)]
        reports: BTreeMap<String, Packet>,
        head: Head,
        environment: String,
        target: String,
        client: String,
        subject: String,
        id: String,
        workload: Contact,
        expected: String,
    },
    Fetch {
        release: Release,
        receipt: String,
    },
    Report {
        release: Release,
        receipt: String,
        instance: String,
        mode: String,
        challenge: String,
        observed: String,
        success: bool,
        lease_renewed: Option<bool>,
    },
    Evidence {
        release: Release,
        receipt: String,
        id: String,
        set: String,
        reports: Vec<Packet>,
    },
}

const LEASE_KEY: &str = "ENVARIN_DATABASE_LEASE";

fn lease_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

// Return only a well-formed commitment, never arbitrary content stored under
// the reserved key. Check effective values including imported declarations.
fn lease_overview(doc: &Document, env: &str) -> Value {
    let view = doc.view(env, None);
    let Some(rows) = view["entries"].as_array() else {
        return Value::Null;
    };
    let conflict = rows.iter().any(|e| {
        matches!(e["name"].as_str(), Some("DB_USERNAME" | "DB_PASSWORD"))
            && e.get("value").is_some()
    });
    let marker = rows.iter().find(|e| e["name"] == LEASE_KEY);
    let binding = marker
        .and_then(|e| e["value"].as_str())
        .filter(|v| lease_digest(v));
    let local = marker.is_none_or(|e| e["kind"] == "secret" && e.get("reference").is_none());
    let present = marker.is_some_and(|e| e.get("value").is_some());
    let valid = !present
        || (local && binding.is_some() && marker.is_some_and(|e| e["origin"] == "override"));
    json!({"conflict":conflict,"local":local,"present":present,"valid":valid,
      "entry":marker.map(|e|&e["id"]),"binding":binding})
}

fn mode_valid(mode: &str) -> bool {
    matches!(mode, "exit" | "environment")
}
impl Deployment {
    pub(super) fn execute(self, h: &Holder) -> Result<Value> {
        match self {
            Self::Overview { head, environment } => {
                ensure(!environment.is_empty() && environment != "base")?;
                let doc = head.open(h)?;
                doc.validate()?;
                let result = doc.readiness(&environment);
                Ok(
                    json!({"title":doc.title,"ready":result["ready"],"status":result["status"],"lease":lease_overview(&doc,&environment)}),
                )
            }
            Self::Enroll {
                project,
                set,
                environment,
                profile,
            } => {
                profile.check(h)?;
                let packet = Packet::seal(
                    h,
                    &h.1.public(),
                    "workload-profile",
                    vec![project, set, environment, pin(h)?],
                    &profile,
                )?;
                Ok(json!({"packet":packet}))
            }
            Self::OpenProfile {
                project,
                set,
                environment,
                packet,
            } => {
                ensure(packet.context == [project, set, environment, pin(h)?])?;
                packet.check(&h.0.public(), "workload-profile")?;
                let profile: Profile = packet.open(h, "workload-profile")?;
                profile.check(h)?;
                Ok(json!(profile))
            }
            Self::Fleet { fields, inputs } => fleet::prepare(h, fields, inputs),
            Self::FleetExport {
                project,
                environment,
                target,
                stage,
            } => fleet::export(h, project, environment, target, stage),
            // The portable owner can sign only a scoped enrollment, never
            // an attestation, arbitrary trust payload or fleet transition.
            Self::SignBaseline {
                head,
                environment,
                fields,
            } => {
                head.open(h)?.validate()?;
                ensure(
                    fields.len() == 15
                        && fields[0] == head.project
                        && fields[1] == environment
                        && fields.iter().all(|v| !v.is_empty() && v.len() <= 1024)
                        && matches!(fields[12].as_str(), "workload" | "agent" | "ci" | "witness")
                        && fields[7] != pin(h)?,
                )?;
                Self::Trust { fields }.execute(h)
            }
            Self::VerifyBaseline {
                project,
                environment,
                fields,
                proof,
                health,
            } => {
                ensure(
                    matches!(fields.len(), 12 | 15 | 18)
                        && fields[0] == project
                        && fields[1] == environment,
                )?;
                check_both(&h.0.public(), &(VERSION, "workload-trust", &fields), &proof)?;
                if let Some(ref report) = health {
                    report.check(&fields)?;
                }
                Ok(
                    json!({"owner":{"signing":h.0.public(),"encryption":h.1.public()}, "health_verified":health.is_some()}),
                )
            }
            Self::Trust { fields } => {
                ensure(
                    matches!(fields.len(), 12 | 15 | 18)
                        && fields.iter().all(|f| !f.is_empty() && f.len() <= 1024),
                )?;
                let proof = h.0.sign(&(VERSION, "workload-trust", &fields))?;
                Ok(json!({"fields":fields,"proof":proof}))
            }
            Self::Attest {
                nonce,
                receipt,
                quote,
            } => {
                ensure(
                    nonce.len() == 64
                        && decode(&receipt)?.len() == 32
                        && decode(&quote)?.len() == 32,
                )?;
                let proof =
                    h.0.sign(&(VERSION, "workload-quote", nonce, receipt, quote))?;
                Ok(json!({"proof":proof}))
            }
            Self::Key => Ok(
                json!({"pin":pin(h)?,"contact":{"signing":h.0.public(),"encryption":h.1.public()}}),
            ),
            Self::Snapshot { head, environment } => {
                Ok(json!({"values":resolve(&head,h,&environment)?.0}))
            }
            Self::Publish {
                reports,
                head,
                environment,
                target,
                client,
                subject,
                id,
                workload,
                expected,
            } => {
                let owner = pin(h)?;
                ensure(expected == workload.pin()? && expected != owner)?;
                let doc = head.open(h)?;
                let evidence = doc.evidence(h, &head, &environment, &reports)?;
                ensure(evidence["required"] == false || evidence["ready"] == true)?;
                let (values, status) = resolve(&head, h, &environment)?;
                if values.contains_key(LEASE_KEY) {
                    let lease = lease_overview(&doc, &environment);
                    ensure(lease["valid"] == true && lease["conflict"] == false)?;
                }
                // A checker must have at least one managed input to measure.
                ensure(!values.is_empty())?;
                let context = vec![
                    head.project,
                    head.set,
                    head.revision.to_string(),
                    environment,
                    owner,
                    expected,
                    target,
                    client,
                    subject,
                    id,
                    head.packet.digest()?,
                    status,
                ];
                let packet = Packet::seal(h, &workload.encryption, "release", context, &values)?;
                Ok(json!({"packet":packet,"receipt":packet.digest()?}))
            }
            Self::Fetch { release, receipt } => {
                release.check(h, true, &receipt)?;
                let values: BTreeMap<String, String> = release.packet.open(h, "release")?;
                Ok(json!({"values":values}))
            }
            Self::Report {
                release,
                receipt,
                instance,
                mode,
                challenge,
                observed,
                success,
                lease_renewed,
            } => {
                release.check(h, true, &receipt)?;
                ensure(mode_valid(&mode))?;
                // Legacy results use 0/1. Reserve 2/3 for a cleaned up lease,
                // 4/5 for renewal and cleanup. The low bit remains job success.
                let mut result = u8::from(success);
                if let Some(renewed) = lease_renewed {
                    let values: BTreeMap<String, String> = release.packet.open(h, "release")?;
                    ensure(
                        mode == "exit"
                            && values.get(LEASE_KEY).is_some_and(|v| lease_digest(v))
                            && !values.contains_key("DB_USERNAME")
                            && !values.contains_key("DB_PASSWORD"),
                    )?;
                    result += if renewed { 4 } else { 2 };
                }
                let context = vec![
                    release.packet.context[9].clone(),
                    receipt,
                    instance,
                    mode,
                    challenge,
                    observed,
                ];
                // A fixed-width result avoids disclosing status by ciphertext length.
                Ok(json!(Packet::seal(
                    h,
                    &release.owner.encryption,
                    "report",
                    context,
                    &result
                )?))
            }
            Self::Evidence {
                release,
                receipt,
                id,
                set,
                reports,
            } => {
                release.check(h, false, &receipt)?;
                let scope = &release.packet.context;
                ensure(scope[9] == id && scope[1] == set)?;
                let mut observations = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                for report in reports {
                    let c = &report.context;
                    ensure(
                        c.len() == 6
                            && c[0] == id
                            && c[1] == receipt
                            && mode_valid(&c[3])
                            && seen.insert(c[4].clone()),
                    )?;
                    report.check(&release.workload.signing, "report")?;
                    let result: u8 = report.open(h, "report")?;
                    ensure(result <= 1 || (c[3] == "exit" && result <= 5))?;
                    let mut observation = json!({"instance":c[2],"mode":c[3],"challenge":c[4],"observed":c[5],"success":result%2==1});
                    if result >= 2 {
                        observation["lease"] = json!({"renewed":result>=4,"cleanup":true});
                    }
                    observations.push(observation);
                }
                Ok(
                    json!({"environment":scope[3],"target":scope[6],"pin":scope[5],"client":scope[7],"subject":scope[8],"digest":scope.get(10),"revision":scope[2],"readiness":scope.get(11).map(String::as_str).unwrap_or("unavailable"),"observations":observations}),
                )
            }
        }
    }
}

#[cfg(test)]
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
    fn only_a_complete_grant_can_export() {
        for rights in [
            "export",
            "config.read,export",
            "export,secret.read",
            "config.read,export,secret.name",
        ] {
            assert!(!rights_valid(rights));
        }
        assert!(rights_valid("config.read,export,secret.read"));
        assert!(values(&json!({"entries":[{"name":"LAB"}]})).is_err());
        assert!(
            values(&json!({"entries":[{"name":"LAB","value":"1"},{"name":"LAB","value":"2"}]}))
                .is_err()
        );
        assert_eq!(
            values(&json!({"entries":[{"name":"LAB","value":""}]})).unwrap()["LAB"],
            ""
        );
    }

    #[test]
    fn lease_overview_never_returns_malformed_secret_values() {
        let doc:Document=serde_json::from_value(json!({"title":"payments","local":{
          "one":{"name":LEASE_KEY,"kind":"secret","environments":{"prod":{"override":"private-marker"}}},
          "two":{"name":"DB_PASSWORD","kind":"secret","environments":{"prod":{"override":"private-password"}}}}})).unwrap();
        let data = lease_overview(&doc, "prod");
        assert_eq!(data["valid"], false);
        assert_eq!(data["conflict"], true);
        assert!(!data.to_string().contains("private"));
        assert!(lease_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!lease_digest(&format!("sha256:{}", "A".repeat(64))));
    }

    #[test]
    fn reports_bind_release_workload_and_single_use_challenge() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let machine = Holder(DualAuthor::new()?, Device::new()?);
        let mut scope = vec![String::new(); 12];
        scope[1] = "set".into();
        scope[4] = pin(&owner)?;
        scope[5] = pin(&machine)?;
        scope[9] = "release".into();
        let old = Release {
            owner: contact(&owner),
            workload: contact(&machine),
            packet: Packet::seal(
                &owner,
                &machine.1.public(),
                "release",
                scope[..10].to_vec(),
                &json!({"CONFIG":"test"}),
            )?,
        };
        let legacy_receipt = old.packet.digest()?;
        assert!(old.check(&machine, true, &legacy_receipt).is_err());
        let evidence = Deployment::Evidence {
            release: old,
            receipt: legacy_receipt,
            id: "release".into(),
            set: "set".into(),
            reports: vec![],
        }
        .execute(&owner)?;
        assert_eq!(evidence["readiness"], "unavailable");
        scope[10] = encode([0; 32]);
        scope[11] = "validated".into();
        let packet = Packet::seal(
            &owner,
            &machine.1.public(),
            "release",
            scope,
            &json!({"CONFIG":"test"}),
        )?;
        let release = || Release {
            owner: contact(&owner),
            workload: contact(&machine),
            packet: packet.clone(),
        };
        let receipt = packet.digest()?;
        let observe = |success| {
            Deployment::Report {
                release: release(),
                receipt: receipt.clone(),
                instance: "replica".into(),
                mode: "environment".into(),
                challenge: "nonce".into(),
                observed: "1700000000".into(),
                success,
                lease_renewed: None,
            }
            .execute(&machine)
        };
        let positive: Packet = serde_json::from_value(observe(true)?).unwrap();
        let negative: Packet = serde_json::from_value(observe(false)?).unwrap();
        assert_eq!(
            positive.envelope.ciphertext.len(),
            negative.envelope.ciphertext.len()
        );
        assert!(positive.open::<u8>(&machine, "report").is_err());
        let read = |reports| {
            Deployment::Evidence {
                release: release(),
                receipt: receipt.clone(),
                id: "release".into(),
                set: "set".into(),
                reports,
            }
            .execute(&owner)
        };
        assert_eq!(
            read(vec![positive.clone()])?["observations"][0]["success"],
            true
        );
        assert!(read(vec![positive.clone(), negative]).is_err());
        let mut changed = positive.clone();
        changed.context[2] = "other".into();
        assert!(read(vec![changed]).is_err());
        let forged = Packet::seal(&owner, &owner.1.public(), "report", positive.context, &1u8)?;
        assert!(read(vec![forged]).is_err());
        Ok(())
    }
}
