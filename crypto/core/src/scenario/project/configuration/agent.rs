//! A holder delegates one environment projection. The Agent never receives
//! an owner credential, another environment's inputs or a signing mandate for edits.
#[cfg(unix)]
pub(crate) mod trust;
use super::super::Contact;
use super::*;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 86400;
#[cfg(target_arch = "wasm32")]
fn now() -> Result<u64> {
    Ok((js_sys::Date::now() / 1000.) as u64)
}
#[cfg(not(target_arch = "wasm32"))]
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Principal {
    client: String,
    subject: String,
    key: Contact,
    expected: String,
}
impl Principal {
    fn check(&self, h: &Holder) -> Result<()> {
        ensure(self.key.pin()? == self.expected && self.expected != pin(h)?)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub environment: String,
    instance: Principal,
    pipeline: Option<Principal>,
    expires: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rotation: Option<RotationScope>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    redistribute: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RotationScope {
    entry: String,
    binding: String,
    policy: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    layers: schema::Layers,
    rows: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    owner: Contact,
    agent: Contact,
    machine: Option<Contact>,
    packet: Packet,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authority {
    agent: Contact,
    packet: Packet,
}

impl Authority {
    pub(super) fn candidate(
        &self,
        h: &Holder,
        submission: &Packet,
        contract: &Value,
    ) -> Result<Packet> {
        let c = &submission.context;
        Packet::seal(
            h,
            &self.agent.encryption,
            "agent-candidate",
            vec![c[1].clone(), c[2].clone(), submission.digest()?],
            contract,
        )
    }

    pub(super) fn preview(
        &self,
        h: &Holder,
        packet: &Packet,
        receipt: &str,
        contract: &Value,
    ) -> Result<Value> {
        packet.check(&self.agent.signing, "agent-preview")?;
        let c = &packet.context;
        ensure(c.len() == 3 && c[0] == self.packet.digest()? && c[1] == receipt)?;
        let payload: Value = packet.open(h, "agent-preview")?;
        // Never publish a stable digest of the proposed contract. The two
        // independently encrypted copies must match before showing an assessment.
        ensure(payload["contract"] == fingerprint(contract)?)?;
        Ok(payload["assessment"].clone())
    }

    pub(super) fn check(&self, owner: &Contact, grant: &Packet) -> Result<()> {
        let time = now()?;
        let c = &self.packet.context;
        let g = &grant.context;
        ensure(
            c.len() == 15
                && g.len() == 10
                && c[..8] == g[..8]
                && c[9] == g[9]
                && c[10] == self.agent.pin()?
                && c[13] == "refresh"
                && c[14].parse::<u64>().is_ok_and(|t| t > time),
        )?;
        self.packet.check(&owner.signing, "agent-input")?;
        grant.check(&self.agent.signing, "ci-grant")
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Enroll {
        head: Box<Head>,
        peers: Vec<Head>,
        environment: String,
        id: String,
        instance: Principal,
        pipeline: Option<Principal>,
        rotation: Option<RotationScope>,
        #[serde(default)]
        redistribute: bool,
    },
    Remove {
        head: Head,
        peers: Vec<Head>,
        id: String,
    },
    List {
        head: Head,
    },
    RotationControl {
        head: Box<Head>,
        environment: String,
        id: String,
        input: String,
        journal: String,
        report: Box<Packet>,
        instruction: Option<rotation::Instruction>,
    },
    Heartbeat {
        head: Head,
        environment: String,
        id: String,
        input: String,
        packet: Packet,
    },
    Inspect {
        head: Head,
        environment: String,
        reports: BTreeMap<String, Packet>,
    },
    #[serde(skip)]
    #[cfg_attr(not(unix), allow(dead_code))]
    Run {
        job: Box<Job>,
        expected: String,
        client: String,
        set: String,
        environment: String,
        id: String,
        mode: String,
        grant: String,
        previous: Option<Packet>,
        candidate: Option<Box<Packet>>,
    },
}

impl Request {
    pub(super) fn execute(self, h: &Holder) -> Result<Value> {
        match self {
            Self::Enroll {
                head,
                peers,
                environment,
                id,
                instance,
                pipeline,
                rotation,
                redistribute,
            } => {
                ensure(!redistribute || (rotation.is_none() && pipeline.is_none()))?;
                ensure(rotation.is_none() || pipeline.is_none())?;
                instance.check(h)?;
                if let Some(ci) = &pipeline {
                    ci.check(h)?;
                    ensure(
                        ci.expected != instance.expected
                            && ci.subject != instance.subject
                            && ci.client != instance.client,
                    )?;
                }
                let binding = Binding {
                    environment,
                    instance,
                    pipeline,
                    rotation,
                    redistribute,
                    expires: now()? + 30 * DAY,
                };
                references::Graph::open(h, *head, peers)?.bind(h, id, Some(binding))
            }
            Self::Remove { head, peers, id } => {
                references::Graph::open(h, head, peers)?.bind(h, id, None)
            }
            Self::List { head } => {
                let doc = head.open(h)?;
                Ok(
                    json!({"revision":head.revision,"anchor":head.packet.digest()?,"owner":pin(h)?,"agents":doc.agents.iter().map(|(id,b)|json!({
                    "id":id,"environment":b.environment,"client":b.instance.client,"mode":b.mode(),"expires":b.expires,
                    "pin":b.instance.expected,"subject":b.instance.subject,"rotation":b.rotation.as_ref().map(|r|&r.binding),
                    "rotation_name":b.rotation.as_ref().and_then(|r|doc.entries.get(&r.entry)).map(|e|&e.name),
                    "pipeline_pin":b.pipeline.as_ref().map(|p|&p.expected),
                    "pipeline":b.pipeline.as_ref().map(|p|&p.client),
                })).collect::<Vec<_>>()}),
                )
            }
            Self::RotationControl {
                head,
                environment,
                id,
                input,
                journal,
                report,
                instruction,
            } => {
                let doc = head.open(h)?;
                let b = doc.agents.get(&id).ok_or(Error::Denied)?;
                ensure(b.environment == environment && b.rotation.is_some())?;
                let mut scope = vec![
                    head.project.clone(),
                    head.set.clone(),
                    head.revision.to_string(),
                    environment,
                    id,
                    input,
                    head.packet.digest()?,
                    journal,
                ];
                report.check(&b.instance.key.signing, "rotation-report")?;
                let c = &report.context;
                ensure(c.len() == 10 && c[..8] == scope)?;
                let issued = c[8].parse::<u64>().map_err(|_| Error::Invalid)?;
                let time = now()?;
                ensure(issued <= time + 60 && issued < b.expires)?;
                let status: Value = report.open(h, "rotation-report")?;
                if let Some(command) = instruction {
                    ensure(time < b.expires && time <= issued + 300 && status["control"] == true)?;
                    command.validate(time, b.expires)?;
                    if matches!(command.operation.as_str(), "emergency" | "schedule") {
                        ensure(status["emergency"] == true)?;
                    }
                    scope.extend([time.to_string(), command.id.clone()]);
                    let request = Packet::seal(
                        h,
                        &b.instance.key.encryption,
                        "rotation-request",
                        scope,
                        &command,
                    )?;
                    return Ok(json!({"receipt":request.digest()?,"packet":request}));
                }
                Ok(json!({"issued":issued,"status":status,"ack":c[9]}))
            }
            Self::Heartbeat {
                head,
                environment,
                id,
                input,
                packet,
            } => {
                let doc = head.open(h)?;
                let b = doc.agents.get(&id).ok_or(Error::Denied)?;
                ensure(b.environment == environment)?;
                packet.check(&b.instance.key.signing, "agent-heartbeat")?;
                let c = &packet.context;
                ensure(
                    c.len() == 8
                        && c[0] == head.project
                        && c[1] == head.set
                        && c[2] == head.revision.to_string()
                        && c[3] == environment
                        && c[4] == id
                        && c[5] == input
                        && c[6] == head.packet.digest()?,
                )?;
                let issued = c[7].parse::<u64>().map_err(|_| Error::Invalid)?;
                ensure(issued <= now()? + 60 && issued < b.expires)?;
                Ok(json!({"issued":issued}))
            }
            Self::Inspect {
                head,
                environment,
                reports,
            } => {
                let doc = head.open(h)?;
                doc.evidence(h, &head, &environment, &reports)
            }
            Self::Run {
                job,
                expected,
                client,
                set,
                environment,
                id,
                mode,
                grant,
                previous,
                candidate,
            } => {
                let c = &job.packet.context;
                let time = now()?;
                ensure(
                    c.len() == 15
                        && c[1] == set
                        && c[3] == environment
                        && c[4] == expected
                        && expected == job.owner.pin()?
                        && c[8] == id
                        && c[10] == pin(h)?
                        && c[10] == job.agent.pin()?
                        && c[11] == client
                        && c[13] == mode
                        && matches!(mode.as_str(), "validate" | "refresh" | "rotate")
                        && c[14]
                            .parse::<u64>()
                            .is_ok_and(|t| t > time && t <= time + 31 * DAY),
                )?;
                job.packet.check(&job.owner.signing, "agent-input")?;
                let digest = job.packet.digest()?;
                if mode == "rotate" {
                    ensure(job.machine.is_none() && candidate.is_none() && previous.is_none())?;
                    let rotation: RotationScope = job.packet.open(h, "agent-input")?;
                    return Ok(
                        json!({"rotation":rotation,"project":c[0],"pin":c[10],"owner":job.owner,"anchor":c[9],
                        "input":digest,"revision":c[2],"expires":c[14]}),
                    );
                }
                let data: Projection = job.packet.open(h, "agent-input")?;
                let assessment = schema::assess_rows(&data.layers, &environment, &data.rows).0;
                let status = assessment["status"].as_str().ok_or(Error::Invalid)?;
                if let Some(prior) = previous {
                    prior.check(&h.0.public(), "agent-result")?;
                    let p = &prior.context;
                    ensure(p.len() == 5 && p[0] == id && p[1] == c[9] && p[2] == digest)?;
                    let issued = p[4].parse::<u64>().map_err(|_| Error::Invalid)?;
                    ensure(issued <= time + 60)?;
                    if issued + 6 * DAY > time {
                        let mut outcome = json!({"status":status,"revision":c[2],"current":true});
                        if let Some(candidate) = candidate {
                            let machine = job.machine.as_ref().ok_or(Error::Invalid)?;
                            ensure(mode == "refresh" && machine.pin()? == c[5])?;
                            candidate.check(&machine.signing, "agent-candidate")?;
                            let cc = &candidate.context;
                            ensure(cc.len() == 3 && cc[0] == p[3])?;
                            // A malformed build must not clog the queue or expose
                            // the outcome to the runner through an error response.
                            let payload = data
                                .preview(h, &candidate, &environment)
                                .unwrap_or_else(|_| json!({"assessment":{"status":"invalid"}}));
                            let preview = Packet::seal(
                                h,
                                &job.owner.encryption,
                                "agent-preview",
                                vec![digest, cc[2].clone(), candidate.digest()?],
                                &payload,
                            )?;
                            outcome["preview_receipt"] = json!(preview.digest()?);
                            outcome["preview"] = json!(preview);
                        }
                        return Ok(outcome);
                    }
                }
                let renewal = if mode == "refresh" {
                    let machine = job.machine.ok_or(Error::Invalid)?;
                    ensure(machine.pin()? == c[5] && c[5] != c[10] && c[5] != c[4])?;
                    let mut scope = c[..10].to_vec();
                    scope[8] = grant;
                    Some(ci::baseline(
                        h,
                        &machine,
                        scope,
                        &data.layers,
                        status == "validated",
                    )?)
                } else {
                    ensure(job.machine.is_none())?;
                    None
                };
                let receipt = match &renewal {
                    Some(g) => g.digest()?,
                    None => "-".into(),
                };
                let scope = vec![id, c[9].clone(), digest, receipt, time.to_string()];
                let result =
                    Packet::seal(h, &job.owner.encryption, "agent-result", scope, &assessment)?;
                Ok(
                    json!({"status":status,"revision":c[2],"current":false,"receipt":result.digest()?,
                    "response":{"result":result,"grant":renewal}}),
                )
            }
        }
    }
}

impl Projection {
    fn preview(mut self, h: &Holder, candidate: &Packet, env: &str) -> Result<Value> {
        let contract: Value = candidate.open(h, "agent-candidate")?;
        let digest = fingerprint(&contract)?;
        schema::compare(
            self.layers.get("repository").map(|layer| &layer.contract),
            &contract,
        )?;
        self.layers.insert(
            "repository".into(),
            schema::Installed {
                revision: 0,
                contract,
            },
        );
        let (assessment, _) = schema::assess_rows(&self.layers, env, &self.rows);
        Ok(json!({"contract":digest,"assessment":assessment}))
    }
}

impl Binding {
    pub(super) fn distributor(&self, env: &str) -> Result<(&Contact, u64)> {
        ensure(self.redistribute && self.environment == env && self.expires > now()?)?;
        Ok((&self.instance.key, self.expires))
    }
    pub(super) fn label(&self) -> &str {
        &self.instance.client
    }
    fn mode(&self) -> &'static str {
        if self.redistribute {
            "redistribute"
        } else if self.rotation.is_some() {
            "rotate"
        } else if self.pipeline.is_some() {
            "refresh"
        } else {
            "validate"
        }
    }
    pub(super) fn conflicts(&self, other: &Self) -> bool {
        self.environment == other.environment
            && (self
                .rotation
                .as_ref()
                .zip(other.rotation.as_ref())
                .is_some_and(|(a, b)| a.entry == b.entry || a.binding == b.binding)
                || self.instance.expected == other.instance.expected
                || self.instance.subject == other.instance.subject
                || self
                    .pipeline
                    .as_ref()
                    .zip(other.pipeline.as_ref())
                    .is_some_and(|(a, b)| a.client == b.client && a.subject == b.subject))
    }
}
impl Document {
    pub(super) fn jobs(
        &self,
        h: &Holder,
        next: &Packet,
        jobs: &mut BTreeMap<String, Value>,
        digests: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        for (id, b) in &self.agents {
            if b.expires <= now()? {
                continue;
            }
            let env = &b.environment;
            let c = &next.context;
            let (machine, client, subject) = match &b.pipeline {
                Some(ci) => (ci.expected.clone(), ci.client.clone(), ci.subject.clone()),
                None => ("-".into(), "-".into(), "-".into()),
            };
            let scope = vec![
                c[0].clone(),
                c[1].clone(),
                c[2].clone(),
                env.clone(),
                pin(h)?,
                machine,
                client,
                subject,
                id.clone(),
                next.digest()?,
                b.instance.expected.clone(),
                b.instance.client.clone(),
                b.instance.subject.clone(),
                b.mode().into(),
                b.expires.to_string(),
            ];
            if b.redistribute {
                ensure(b.rotation.is_none() && b.pipeline.is_none())?;
                let (report, defaults) = self.assess(env);
                let projection = json!({"title":self.title,"view":self.view(env, Some("config.read,secret.read")),
                    "ready":report["ready"],"defaults":defaults});
                let packet = Packet::seal(
                    h,
                    &b.instance.key.encryption,
                    "agent-input",
                    scope,
                    &projection,
                )?;
                digests.insert(format!("agent/{id}"), packet.digest()?);
                ensure(
                    jobs.insert(
                        id.clone(),
                        json!({"packet":packet,"agent":b.instance.key,"machine":null}),
                    )
                    .is_none(),
                )?;
                continue;
            }
            // Rotation receives only a capability for a stable provider handle.
            // Never project the environment or include a CI recipient in this mode.
            if let Some(rotation) = &b.rotation {
                let entry = self.entries.get(&rotation.entry).ok_or(Error::Denied)?;
                ensure(
                    b.pipeline.is_none()
                        && entry.kind == Kind::Secret
                        && matches!(entry.environments.get(env), Some(Declaration::Override(v))
                        if *v == format!("envarin-provider:{}", rotation.binding)),
                )?;
                let packet = Packet::seal(
                    h,
                    &b.instance.key.encryption,
                    "agent-input",
                    scope,
                    rotation,
                )?;
                digests.insert(format!("agent/{id}"), packet.digest()?);
                ensure(
                    jobs.insert(
                        id.clone(),
                        json!({"packet":packet,"agent":b.instance.key,"machine":null}),
                    )
                    .is_none(),
                )?;
                continue;
            }
            let layers: BTreeMap<_, _> = self
                .schemas
                .iter()
                .filter(|(k, _)| matches!(k.as_str(), "repository" | "project") || *k == env)
                .collect();
            let view = self.view(env, None);
            let mut rows = Vec::new();
            for row in view["entries"].as_array().ok_or(Error::Invalid)? {
                // Preserve absence for defaults without disclosing unrelated declarations.
                let name = row["name"].as_str().ok_or(Error::Invalid)?;
                if row["value"].is_string()
                    || layers
                        .values()
                        .any(|l| l.contract["variables"].get(name).is_some())
                {
                    rows.push(json!({"name":name,"kind":row["kind"],"value":row["value"]}));
                }
            }
            let packet = Packet::seal(
                h,
                &b.instance.key.encryption,
                "agent-input",
                scope,
                &json!({"layers":layers,"rows":rows}),
            )?;
            digests.insert(format!("agent/{id}"), packet.digest()?);
            ensure(jobs.insert(id.clone(),json!({"packet":packet,"agent":b.instance.key,"machine":b.pipeline.as_ref().map(|p|&p.key)})).is_none())?;
        }
        Ok(())
    }

    pub(super) fn evidence(
        &self,
        h: &Holder,
        head: &Head,
        env: &str,
        reports: &BTreeMap<String, Packet>,
    ) -> Result<Value> {
        let mut ready = true;
        let mut results = BTreeMap::new();
        for (id, b) in &self.agents {
            if b.environment != env || b.rotation.is_some() || b.redistribute {
                continue;
            }
            let time = now()?;
            let Some(result) = reports.get(id) else {
                ready = false;
                results.insert(id, json!({"status":"unavailable"}));
                continue;
            };
            let c = &result.context;
            ensure(c.len() == 5 && c[0] == *id && c[1] == head.packet.digest()?)?;
            result.check(&b.instance.key.signing, "agent-result")?;
            let issued = c[4].parse::<u64>().map_err(|_| Error::Invalid)?;
            ensure(issued <= time + 60)?;
            if b.expires <= time || issued + 7 * DAY <= time {
                ready = false;
                results.insert(id, json!({"status":"stale"}));
                continue;
            }
            let assessment: Value = result.open(h, "agent-result")?;
            ready &= assessment["status"] == "validated" && assessment["ready"] == true;
            results.insert(id, assessment);
        }
        Ok(
            json!({"revision":head.revision,"ready":ready && !results.is_empty(),"required":!results.is_empty(),"agents":results}),
        )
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
    fn rotation_only_delegates_the_bound_handle() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let agent = Holder(DualAuthor::new()?, Device::new()?);
        let mut doc: Document = serde_json::from_value(json!({
            "title":"private title",
            "local":{
                "one":{"name":"PRIVATE","kind":"secret","environments":{
                    "prod":{"override":"envarin-provider:handle"}}},
                "two":{"name":"OTHER","kind":"secret","environments":{
                    "prod":{"override":"unrelated secret"}}}
            }
        }))
        .unwrap();
        doc.agents.insert(
            "id".into(),
            Binding {
                environment: "prod".into(),
                instance: Principal {
                    client: "agent".into(),
                    subject: "person".into(),
                    key: contact(&agent),
                    expected: pin(&agent)?,
                },
                pipeline: None,
                redistribute: false,
                expires: now()? + DAY,
                rotation: Some(RotationScope {
                    entry: "one".into(),
                    binding: "handle".into(),
                    policy: "digest".into(),
                }),
            },
        );
        let packet: Packet =
            serde_json::from_value(revision(&owner, "project", "set", 1, "-", "edit", &doc)?)
                .unwrap();
        let mut jobs = BTreeMap::new();
        doc.jobs(&owner, &packet, &mut jobs, &mut BTreeMap::new())?;
        let input: Packet = serde_json::from_value(jobs["id"]["packet"].clone()).unwrap();
        assert_eq!(input.context[13], "rotate");
        assert_eq!(
            input.open::<Value>(&agent, "agent-input")?,
            json!({"entry":"one","binding":"handle","policy":"digest"})
        );
        // A report and its response are usable only at the same journal head.
        let mut scope = vec![
            "project".into(),
            "set".into(),
            "1".into(),
            "prod".into(),
            "id".into(),
            input.digest()?,
            packet.digest()?,
            "first".into(),
        ];
        let sealed = rotation::Request::Report {
            owner: contact(&owner),
            expected: pin(&owner)?,
            scope: scope.clone(),
            ack: "-".into(),
            status: json!({"control":true,"emergency":true}),
        }
        .execute(&agent)?;
        let command = json!({"operation":"recover","id":uuid()?});
        let control = |journal: &str| -> Result<Value> {
            Request::RotationControl {
                head: Box::new(Head {
                    project: "project".into(),
                    set: "set".into(),
                    revision: 1,
                    packet: packet.clone(),
                }),
                environment: "prod".into(),
                id: "id".into(),
                input: input.digest()?,
                journal: journal.into(),
                report: Box::new(serde_json::from_value(sealed["packet"].clone()).unwrap()),
                instruction: Some(serde_json::from_value(command.clone()).unwrap()),
            }
            .execute(&owner)
        };
        assert!(control("second").is_err());
        let signed = control("first")?;
        let receive = |scope: Vec<String>, signer: &Holder| -> Result<Value> {
            rotation::Request::Receive {
                owner: contact(signer),
                expected: pin(signer)?,
                scope,
                packet: serde_json::from_value(signed["packet"].clone()).unwrap(),
                expires: now()? + 60,
            }
            .execute(&agent)
        };
        assert_eq!(receive(scope.clone(), &owner)?["id"], command["id"]);
        assert!(receive(scope.clone(), &agent).is_err());
        scope[7] = "second".into();
        assert!(receive(scope, &owner).is_err());
        doc.entries
            .get_mut("one")
            .unwrap()
            .environments
            .insert("prod".into(), Declaration::Override("static".into()));
        assert!(
            doc.jobs(&owner, &packet, &mut BTreeMap::new(), &mut BTreeMap::new())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn preview_must_match_owner_copy_and_submission() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let agent = Holder(DualAuthor::new()?, Device::new()?);
        let assignment = Authority {
            agent: contact(&agent),
            packet: Packet::seal(&owner, &agent.1.public(), "agent-input", vec![], &())?,
        };
        let contract = json!({"variables":{"TOKEN":{"minLength":20}}});
        let preview = Packet::seal(
            &agent,
            &owner.1.public(),
            "agent-preview",
            vec![
                assignment.packet.digest()?,
                "submission".into(),
                "candidate".into(),
            ],
            &json!({"contract":fingerprint(&contract)?,"assessment":{"ready":false}}),
        )?;
        let verify = |receipt, body| assignment.preview(&owner, &preview, receipt, body);
        assert_eq!(verify("submission", &contract)?["ready"], false);
        assert!(verify("other", &contract).is_err());
        assert!(
            verify(
                "submission",
                &json!({"variables":{"TOKEN":{"minLength":1}}})
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn delegated_inputs_are_scoped_and_renewals_follow_signed_time() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let agent = Holder(DualAuthor::new()?, Device::new()?);
        let ci = Holder(DualAuthor::new()?, Device::new()?);
        let principal = |h: &Holder, name: &str| -> Result<Principal> {
            Ok(Principal {
                client: name.into(),
                subject: name.into(),
                key: contact(h),
                expected: pin(h)?,
            })
        };
        let mut doc: Document = serde_json::from_value(json!({
            "title":"private title",
            "local":{
                "first":{"name":"VISIBLE","kind":"secret","base":"private base","environments":{
                    "prod":{"override":"scoped"},"other":{"override":"private override"}}},
                "second":{"name":"HIDDEN","kind":"secret","base":"private secret","environments":{}}
            },
            "schemas":{
                "repository":{"revision":1,"contract":{"schemaVersion":1,"application":"app",
                    "variables":{"VISIBLE":{"type":"string","secret":true,"required":true}}}},
                "other":{"revision":1,"contract":{"variables":{"HIDDEN":{}}}}
            }
        }))
        .unwrap();
        doc.agents.insert(
            "binding".into(),
            Binding {
                environment: "prod".into(),
                instance: principal(&agent, "agent")?,
                pipeline: Some(principal(&ci, "ci")?),
                redistribute: false,
                expires: now()? + DAY,
                rotation: None,
            },
        );
        let head = Head {
            project: "project".into(),
            set: "set".into(),
            revision: 1,
            packet: serde_json::from_value(revision(
                &owner, "project", "set", 1, "-", "edit", &doc,
            )?)
            .unwrap(),
        };
        let mut jobs = BTreeMap::new();
        doc.jobs(&owner, &head.packet, &mut jobs, &mut BTreeMap::new())?;
        let input: Packet = serde_json::from_value(jobs["binding"]["packet"].clone()).unwrap();
        let data: Value = input.open(&agent, "agent-input")?;
        assert_eq!(
            data,
            json!({"layers":{"repository":doc.schemas["repository"]},
            "rows":[{"name":"VISIBLE","kind":"secret","value":"scoped"}]})
        );
        assert!(input.open::<Value>(&ci, "agent-input").is_err());
        let issued = now()?;
        let pulse = |signer: &Holder, time: u64, revision: &str, digest: String| {
            let packet = Packet::seal(
                signer,
                &owner.1.public(),
                "agent-heartbeat",
                vec![
                    head.project.clone(),
                    head.set.clone(),
                    revision.into(),
                    "prod".into(),
                    "binding".into(),
                    digest,
                    head.packet.digest()?,
                    time.to_string(),
                ],
                &(),
            )?;
            Request::Heartbeat {
                head: Head {
                    project: head.project.clone(),
                    set: head.set.clone(),
                    revision: head.revision,
                    packet: head.packet.clone(),
                },
                environment: "prod".into(),
                id: "binding".into(),
                input: input.digest()?,
                packet,
            }
            .execute(&owner)
        };
        assert_eq!(
            pulse(&agent, issued, "1", input.digest()?)?["issued"],
            issued
        );
        assert!(pulse(&ci, issued, "1", input.digest()?).is_err());
        assert!(pulse(&agent, issued + DAY, "1", input.digest()?).is_err());
        assert!(pulse(&agent, issued, "2", input.digest()?).is_err());
        assert!(pulse(&agent, issued, "1", "other".into()).is_err());
        let prior = |age: u64, digest: String| {
            Packet::seal(
                &agent,
                &owner.1.public(),
                "agent-result",
                vec![
                    "binding".into(),
                    head.packet.digest()?,
                    digest,
                    "grant".into(),
                    (now()? - age).to_string(),
                ],
                &json!({"status":"validated","ready":true}),
            )
        };
        let run = |previous| {
            Request::Run {
                job: Box::new(Job {
                    owner: contact(&owner),
                    agent: contact(&agent),
                    machine: Some(contact(&ci)),
                    packet: input.clone(),
                }),
                expected: pin(&owner)?,
                client: "agent".into(),
                set: "set".into(),
                environment: "prod".into(),
                id: "binding".into(),
                mode: "refresh".into(),
                grant: "new".into(),
                previous: Some(previous),
                candidate: None,
            }
            .execute(&agent)
        };
        assert!(run(prior(0, "other".into())?).is_err());
        assert_eq!(run(prior(5 * DAY, input.digest()?)?)?["current"], true);
        let renewed = run(prior(6 * DAY, input.digest()?)?)?;
        assert_eq!(renewed["current"], false);
        assert_eq!(renewed["response"]["grant"]["context"][8], "new");
        let expired = BTreeMap::from([("binding".into(), prior(7 * DAY, input.digest()?)?)]);
        assert_eq!(
            doc.evidence(&owner, &head, "prod", &expired)?["ready"],
            false
        );
        Ok(())
    }
}
