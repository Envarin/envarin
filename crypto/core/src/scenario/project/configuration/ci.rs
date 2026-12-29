//! CI receives an encrypted repository contract and a single readiness bit.
//! Only the holder can open an incoming build or propose it as a governed edit.
use super::super::Contact;
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    repository: Option<Value>,
    ready: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    owner: Contact,
    machine: Contact,
    packet: Packet,
}
impl Grant {
    fn check(&self) -> Result<()> {
        let c = &self.packet.context;
        ensure(
            c.len() == 10
                && c[4] == self.owner.pin()?
                && c[5] == self.machine.pin()?
                && c[4] != c[5]
                && decode(&c[9])?.len() == 32,
        )?;
        self.packet.check(&self.owner.signing, "ci-grant")
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Authorize {
        head: Head,
        environment: String,
        client: String,
        subject: String,
        machine: Contact,
        expected: String,
        id: String,
    },
    Submit {
        grant: Grant,
        expected: String,
        set: String,
        environment: String,
        client: String,
        id: String,
        build: String,
        contract: Value,
    },
    Review {
        head: Head,
        peers: Vec<Head>,
        grant: Grant,
        packet: Packet,
        id: String,
        receipt: String,
        apply: bool,
        accept_breaking: bool,
    },
}

impl Request {
    pub(super) fn execute(self, h: &Holder) -> Result<Value> {
        match self {
            Self::Authorize {
                head,
                environment,
                client,
                subject,
                machine,
                expected,
                id,
            } => {
                let owner = pin(h)?;
                ensure(machine.pin()? == expected && owner != expected && environment != "base")?;
                let doc = head.open(h)?;
                doc.validate()?;
                let baseline = Baseline {
                    ready: doc.readiness(&environment)["status"] == "validated",
                    repository: doc
                        .schemas
                        .get("repository")
                        .map(|layer| layer.contract.clone()),
                };
                let context = vec![
                    head.project,
                    head.set,
                    head.revision.to_string(),
                    environment,
                    owner.clone(),
                    expected,
                    client,
                    subject,
                    id,
                    head.packet.digest()?,
                ];
                let packet = Packet::seal(h, &machine.encryption, "ci-grant", context, &baseline)?;
                Ok(json!({"packet":packet,"receipt":packet.digest()?,"owner":owner}))
            }
            Self::Submit {
                grant,
                expected,
                set,
                environment,
                client,
                id,
                build,
                contract,
            } => {
                grant.check()?;
                let c = &grant.packet.context;
                ensure(
                    c[1] == set
                        && c[3] == environment
                        && c[4] == expected
                        && c[5] == pin(h)?
                        && c[6] == client,
                )?;
                let baseline: Baseline = grant.packet.open(h, "ci-grant")?;
                let mut report = schema::compare(baseline.repository.as_ref(), &contract)?;
                let status = match report["compatibility"].as_str() {
                    Some("identical") if baseline.ready => "ready",
                    Some("identical") => "blocked",
                    Some("incompatible") => "incompatible",
                    _ => "pending",
                };
                let context = vec![c[8].clone(), grant.packet.digest()?, id, build];
                let packet = Packet::seal(
                    h,
                    &grant.owner.encryption,
                    "ci-submission",
                    context,
                    &contract,
                )?;
                report["status"] = json!(status);
                report["revision"] = json!(c[2]);
                Ok(json!({"packet":packet,"receipt":packet.digest()?,"report":report}))
            }
            Self::Review {
                head,
                peers,
                grant,
                packet,
                id,
                receipt,
                apply,
                accept_breaking,
            } => {
                grant.check()?;
                let c = &grant.packet.context;
                ensure(
                    c[0] == head.project
                        && c[1] == head.set
                        && c[2] == head.revision.to_string()
                        && c[4] == pin(h)?
                        && c[9] == head.packet.digest()?,
                )?;
                let s = &packet.context;
                ensure(
                    s.len() == 4
                        && s[0] == c[8]
                        && s[1] == grant.packet.digest()?
                        && s[2] == id
                        && packet.digest()? == receipt,
                )?;
                packet.check(&grant.machine.signing, "ci-submission")?;
                let contract: Value = packet.open(h, "ci-submission")?;
                let mut doc = head.open(h)?;
                let mut report = schema::compare(
                    doc.schemas.get("repository").map(|l| &l.contract),
                    &contract,
                )?;
                if apply {
                    ensure(
                        report["compatibility"] != "identical"
                            && (report["compatibility"] != "incompatible" || accept_breaking)
                            && !report["changes"]
                                .as_array()
                                .ok_or(Error::Invalid)?
                                .iter()
                                .any(|code| code == "application" || code == "secrecy-downgrade"),
                    )?;
                    return references::Graph::open(h, head, peers)?.schema(
                        h,
                        "repository".into(),
                        Some(contract),
                    );
                }
                doc.schemas.insert(
                    "repository".into(),
                    schema::Installed {
                        revision: 0,
                        contract,
                    },
                );
                report["preview"] = doc.readiness(&c[3]);
                report["environment"] = json!(c[3]);
                report["build"] = json!(s[3]);
                report["revision"] = json!(head.revision);
                Ok(report)
            }
        }
    }
}
