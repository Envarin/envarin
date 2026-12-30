//! Verify the complete signed batch and the owner's eligible reviewer roster
//! before opening any projected values. No server vote counts are inputs.
use super::*;
use crate::scenario::audit::Guard;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vote {
    signing: PublicKeys,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    id: String,
    stamp: String,
    commitment: String,
    org: String,
    rules: BTreeMap<String, [u32; 2]>,
    // Environment, issuer/subject fingerprint, organization, signing pin, note receipt.
    roster: BTreeMap<String, [String; 5]>,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    target: String,
    source: String,
    scope: String,
    parents: BTreeMap<String, String>,
    updates: BTreeMap<String, String>,
    signature: Signatures,
    policy: Policy,
    votes: BTreeMap<String, Vote>,
    release: Option<Signatures>,
}

impl Proof {
    fn verify(&self, job: &Job, floor: [u32; 2]) -> Result<String> {
        let c = &job.packet.context;
        let key = &job.owner.signing;
        ensure(
            self.updates.get(&c[1]) == Some(&c[9])
                && self.updates.get(&format!("agent/{}", c[8])) == Some(&job.packet.digest()?)
                && self.parents.contains_key(&c[1])
                && self.updates.contains_key(&self.target),
        )?;
        let batch = (
            VERSION,
            "batch-v2",
            &c[0],
            &self.target,
            &self.source,
            &self.scope,
            &self.parents,
            &self.updates,
        );
        check_both(key, &batch, &self.signature)?;
        let digest = fingerprint(&batch)?;
        let p = &self.policy;
        let mandate = (
            VERSION,
            "agent-policy",
            &digest,
            &p.id,
            &p.stamp,
            &p.commitment,
            &p.org,
            fingerprint(&(&p.rules, &p.roster))?,
        );
        check_both(key, &mandate, &p.signature)?;
        ensure(
            !p.org.is_empty()
                && p.org != "direct"
                && !p.id.is_empty()
                && if p.rules.is_empty() {
                    p.commitment == "-"
                } else {
                    decode(&p.commitment)?.len() == 32
                },
        )?;
        let applicable = self.scope == "all" || self.scope == c[3];
        let local = p.rules.get(&c[3]).copied().unwrap_or_default();
        if applicable {
            ensure(local[0] >= floor[0] && local[1] >= floor[1])?;
        }
        let mut people = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut counts = BTreeMap::<&str, [u32; 2]>::new();
        for (invite, vote) in &self.votes {
            let [env, person, org, signer, receipt] = p.roster.get(invite).ok_or(Error::Denied)?;
            ensure(
                p.rules.get(env).is_some_and(|rule| rule[0] > 0)
                    && *signer == fingerprint(&vote.signing)?
                    && vote.signing != *key
                    && people.insert((env, person))
                    && keys.insert((env, signer)),
            )?;
            check_both(
                &vote.signing,
                &(VERSION, "change-vote", receipt, "approve"),
                &vote.signature,
            )?;
            let n = counts.entry(env).or_default();
            n[0] += 1;
            n[1] += u32::from(org == &p.org);
        }
        for (env, [total, internal]) in &p.rules {
            let n = counts.get(env.as_str()).copied().unwrap_or_default();
            ensure(
                (self.scope == "all" || self.scope == *env)
                    && *total <= 12
                    && internal <= total
                    && n[0] >= *total
                    && n[1] >= *internal,
            )?;
        }
        if p.rules.values().any(|rule| rule[0] > 0) {
            check_both(
                key,
                &(
                    VERSION,
                    "agent-release",
                    &digest,
                    &p.id,
                    &p.stamp,
                    &p.commitment,
                ),
                self.release.as_ref().ok_or(Error::Denied)?,
            )?;
        } else {
            ensure(self.release.is_none() && p.roster.is_empty())?;
        }
        fingerprint(&mandate)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    expected: String,
    client: String,
    set: String,
    environment: String,
    id: String,
    mode: String,
    issuer: String,
    api: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    job: Box<Job>,
    authorization: Proof,
    previous: Option<Packet>,
    candidate: Option<Box<Packet>>,
    delivery: Option<distribution::Delivery>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    witness: Option<Guard>,
    assignment: String,
    revision: u32,
    head: String,
    floor: [u32; 2],
    organization: Option<String>,
    decision: Option<String>,
    result: Option<String>,
    // Until the server returns the signed result on GET we can re-send exactly
    // the same encrypted response after a crash, never mint a second grant.
    pending: Option<Value>,
    replaces: Option<String>,
    previews: BTreeSet<String>,
    last_preview: Option<(String, Value)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    deliveries: BTreeMap<String, (u32, String)>,
}

impl State {
    fn link(&mut self, revision: u32, head: &str, parent: &str, decision: String) -> Result<()> {
        if revision == self.revision {
            ensure(head == self.head && self.decision.as_ref().is_none_or(|v| v == &decision))?;
        } else {
            ensure(
                self.decision.is_some()
                    && self.revision.checked_add(1) == Some(revision)
                    && parent == self.head,
            )?;
            self.revision = revision;
            self.head = head.to_owned();
            self.result = None;
            self.replaces = None;
            self.pending = None;
            self.previews.clear();
            self.last_preview = None;
        }
        self.decision = Some(decision);
        Ok(())
    }

    fn process(&mut self, h: &Holder, a: Assignment, task: Task, history: bool) -> Result<Value> {
        let Task {
            job,
            authorization,
            previous,
            candidate,
            delivery,
        } = task;
        let c = &job.packet.context;
        let time = now()?;
        ensure(
            c.len() == 15
                && c[1] == a.set
                && c[3] == a.environment
                && c[4] == a.expected
                && job.owner.pin()? == a.expected
                && c[8] == a.id
                && c[10] == pin(h)?
                && c[10] == job.agent.pin()?
                && c[11] == a.client
                && c[13] == a.mode
                && c[14]
                    .parse::<u64>()
                    .is_ok_and(|t| t > time && t <= time + 31 * DAY)
                && self
                    .organization
                    .as_ref()
                    .is_none_or(|org| org == &authorization.policy.org),
        )?;
        job.packet.check(&job.owner.signing, "agent-input")?;
        let decision = authorization.verify(&job, self.floor)?;
        let rev = c[2].parse::<u32>().map_err(|_| Error::Invalid)?;
        if let Some(witness) = &mut self.witness {
            witness.confirm(&c[0], &a.set, rev, &c[9], history)?;
        }
        if !history && rev > self.revision && (self.decision.is_none() || rev - self.revision > 1) {
            return Ok(json!({"missing":self.revision+u32::from(self.decision.is_some())}));
        }
        self.link(rev, &c[9], &authorization.parents[&a.set], decision)?;
        if history {
            ensure(previous.is_none() && candidate.is_none())?;
            return Ok(json!({"advanced":rev}));
        }
        if a.mode == "redistribute" {
            ensure(previous.is_none() && candidate.is_none() && job.machine.is_none())?;
            return distribution::dispatch(
                h,
                &job.owner,
                &job.packet,
                delivery,
                &mut self.deliveries,
            );
        }
        ensure(delivery.is_none())?;
        let prior = previous.as_ref().map(Packet::digest).transpose()?;
        if let Some(packet) = &previous {
            packet.check(&h.0.public(), "agent-result")?;
        }
        if prior != self.result {
            ensure(prior == self.replaces)?;
            let cached = self.pending.as_ref().ok_or(Error::Stale)?;
            let issued = cached["response"]["result"]["context"][4]
                .as_str()
                .ok_or(Error::Invalid)?
                .parse::<u64>()
                .map_err(|_| Error::Invalid)?;
            // Retry only within the original renewal window. After that the
            // server can no longer accept the undelivered response.
            if issued + 6 * DAY > time {
                return Ok(cached.clone());
            }
        }
        self.pending = None;
        self.replaces = None;
        let candidate_key = candidate
            .as_ref()
            .map(|packet| packet.digest())
            .transpose()?;
        if let Some(key) = &candidate_key
            && self.previews.contains(key)
        {
            let machine = job.machine.as_ref().ok_or(Error::Denied)?;
            ensure(machine.pin()? == c[5])?;
            candidate
                .as_ref()
                .ok_or(Error::Denied)?
                .check(&machine.signing, "agent-candidate")?;
            let (last, output) = self.last_preview.as_ref().ok_or(Error::Stale)?;
            ensure(key == last)?;
            return Ok(output.clone());
        }
        let outcome = Request::Run {
            job,
            expected: a.expected,
            client: a.client,
            set: a.set,
            environment: a.environment,
            id: a.id,
            mode: a.mode,
            grant: uuid()?,
            previous,
            candidate,
        }
        .execute(h)?;
        if outcome["current"] == false {
            self.replaces = prior;
            self.result = Some(outcome["receipt"].as_str().ok_or(Error::Invalid)?.into());
            self.pending = Some(outcome.clone());
            self.previews.clear();
            self.last_preview = None;
        } else if let Some(key) = candidate_key {
            ensure(self.previews.len() < 2048)?;
            self.previews.insert(key.clone());
            self.last_preview = Some((key, outcome.clone()));
        } else {
            self.last_preview = None;
        }
        Ok(outcome)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    state: State,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    AgentInit {
        assignment: Assignment,
        revision: u32,
        head: String,
        floor: [u32; 2],
        organization: Option<String>,
        witness: Option<Guard>,
    },
    AgentCheck {
        assignment: Assignment,
        task: Box<Task>,
        history: bool,
    },
}

// Called only with the exclusive vault directory lock. No network request can
// choose the checkpoint name or initialize a missing or damaged checkpoint.
pub(crate) fn process(
    h: &Holder,
    dir: &std::path::Path,
    label: &str,
    data: &[u8],
) -> Result<Value> {
    use crate::scenario::vault::{read, save};
    let op: Operation = crate::wire::parse(data)?;
    let a = match &op {
        Operation::AgentInit { assignment, .. } | Operation::AgentCheck { assignment, .. } => {
            assignment
        }
    };
    ensure(
        a.id.len() == 36
            && a.id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            && matches!(
                a.mode.as_str(),
                "validate" | "refresh" | "rotate" | "redistribute"
            ),
    )?;
    let name = format!("agent-{label}-{}.json", a.id);
    let binding = fingerprint(&(VERSION, "agent-assignment", pin(h)?, a))?;
    let (state, result, replace) = match op {
        Operation::AgentInit {
            revision,
            head,
            floor,
            organization,
            witness,
            ..
        } => {
            ensure(
                revision > 0
                    && decode(&head)?.len() == 32
                    && floor[1] <= floor[0]
                    && floor[0] <= 12
                    && (floor[1] == 0 || organization.is_some())
                    && organization.as_ref().is_none_or(|org| org.len() == 36),
            )?;
            if let Some(guard) = &witness {
                guard.validate(&pin(h)?)?;
            }
            let state = State {
                witness,
                assignment: binding,
                revision,
                head,
                floor,
                organization,
                decision: None,
                result: None,
                pending: None,
                replaces: None,
                previews: BTreeSet::new(),
                last_preview: None,
                deliveries: BTreeMap::new(),
            };
            (state, json!({"checkpoint":revision}), false)
        }
        Operation::AgentCheck {
            assignment,
            task,
            history,
        } => {
            let Checkpoint {
                mut state,
                signature,
            } = read(&dir.join(&name))?;
            check_both(
                &h.0.public(),
                &(VERSION, "agent-checkpoint", &state),
                &signature,
            )?;
            ensure(state.assignment == binding)?;
            let before = fingerprint(&state)?;
            let pulse = if !history && task.delivery.is_none() {
                Some((
                    task.job.owner.encryption.clone(),
                    task.job.packet.context.clone(),
                    task.job.packet.digest()?,
                ))
            } else {
                None
            };
            let mut result = state.process(h, assignment, *task, history)?;
            // Only a verified head can produce a check-in. Never sign a
            // catch-up step or add a new heartbeat to the stored retry packet.
            if let Some((recipient, c, digest)) = pulse
                && result.get("missing").is_none()
            {
                let mut scope = c[..4].to_vec();
                scope.extend([c[8].clone(), digest, c[9].clone(), now()?.to_string()]);
                let packet = Packet::seal(h, &recipient, "agent-heartbeat", scope, &())?;
                result["heartbeat_digest"] = json!(packet.digest()?);
                result["heartbeat"] = json!(packet);
            }
            if fingerprint(&state)? == before {
                return Ok(result);
            }
            (state, result, true)
        }
    };
    let signature = h.0.sign(&(VERSION, "agent-checkpoint", &state))?;
    save(dir, &name, &Checkpoint { state, signature }, replace)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    #[test]
    fn thresholds_count_people_and_internal_relationships_per_environment() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let contact = || Contact {
            signing: owner.0.public(),
            encryption: owner.1.public(),
        };
        let mut c = vec!["-".to_owned(); 15];
        c[0] = "project".into();
        c[1] = "set".into();
        c[3] = "prod".into();
        c[8] = "binding".into();
        c[9] = "revision".into();
        let job = Job {
            owner: contact(),
            agent: contact(),
            machine: None,
            packet: Packet::seal(&owner, &owner.1.public(), "agent-input", c, &())?,
        };
        let parents = BTreeMap::from([("set".to_owned(), "parent".to_owned())]);
        let updates = BTreeMap::from([
            ("set".to_owned(), "revision".to_owned()),
            ("agent/binding".into(), job.packet.digest()?),
        ]);
        let batch = (
            VERSION, "batch-v2", "project", "set", "edit", "all", &parents, &updates,
        );
        let digest = fingerprint(&batch)?;
        let signature = owner.0.sign(&batch)?;
        let commitment = encode([7; 32]);
        let release = owner.0.sign(&(
            VERSION,
            "agent-release",
            &digest,
            "id",
            "stamp",
            &commitment,
        ))?;
        let mut proof = Proof {
            target: "set".into(),
            source: "edit".into(),
            scope: "all".into(),
            parents,
            updates,
            signature,
            policy: Policy {
                id: "id".into(),
                stamp: "stamp".into(),
                commitment,
                org: "customer".into(),
                rules: BTreeMap::from([("prod".into(), [2, 1])]),
                roster: BTreeMap::new(),
                signature: release.clone(),
            },
            votes: BTreeMap::new(),
            release: Some(release),
        };
        for (person, org) in [("a", "customer"), ("b", "partner")] {
            let reviewer = DualAuthor::new()?;
            let receipt = fingerprint(&person)?;
            proof.policy.roster.insert(
                person.into(),
                [
                    "prod".into(),
                    person.into(),
                    org.into(),
                    fingerprint(&reviewer.public())?,
                    receipt.clone(),
                ],
            );
            proof.votes.insert(
                person.into(),
                Vote {
                    signing: reviewer.public(),
                    signature: reviewer.sign(&(VERSION, "change-vote", &receipt, "approve"))?,
                },
            );
        }
        let sign = |p: &mut Policy| -> Result<()> {
            p.signature = owner.0.sign(&(
                VERSION,
                "agent-policy",
                &digest,
                &p.id,
                &p.stamp,
                &p.commitment,
                &p.org,
                fingerprint(&(&p.rules, &p.roster))?,
            ))?;
            Ok(())
        };
        sign(&mut proof.policy)?;
        proof.verify(&job, [2, 1])?;
        assert!(proof.verify(&job, [3, 1]).is_err());
        assert!(proof.verify(&job, [2, 2]).is_err());
        let release = proof.release.take();
        assert!(proof.verify(&job, [0, 0]).is_err());
        proof.release = release;
        for (field, changed) in [(1, "b"), (2, "partner"), (4, "different-note")] {
            let original = std::mem::replace(
                &mut proof.policy.roster.get_mut("a").unwrap()[field],
                changed.into(),
            );
            sign(&mut proof.policy)?;
            assert!(proof.verify(&job, [0, 0]).is_err());
            proof.policy.roster.get_mut("a").unwrap()[field] = original;
        }
        sign(&mut proof.policy)?;
        proof.verify(&job, [0, 0])?;
        proof.policy.rules.insert("test".into(), [1, 0]);
        sign(&mut proof.policy)?;
        assert!(proof.verify(&job, [0, 0]).is_err());
        Ok(())
    }

    #[test]
    fn anchor_chain_rejects_gaps_rollbacks_and_equivocation() -> Result<()> {
        let mut state = State {
            witness: None,
            assignment: "pinned".into(),
            revision: 4,
            head: "a".into(),
            floor: [1, 0],
            organization: None,
            decision: None,
            result: None,
            pending: None,
            replaces: None,
            previews: BTreeSet::new(),
            last_preview: None,
            deliveries: BTreeMap::new(),
        };
        assert!(state.link(5, "b", "a", "second".into()).is_err());
        assert!(state.link(4, "other", "-", "first".into()).is_err());
        state.link(4, "a", "-", "first".into())?;
        state.link(4, "a", "-", "first".into())?;
        assert!(state.link(4, "a", "-", "other".into()).is_err());
        assert!(state.link(5, "b", "fork", "second".into()).is_err());
        assert!(state.link(6, "b", "a", "second".into()).is_err());
        state.link(5, "b", "a", "second".into())?;
        assert!(state.link(4, "a", "-", "first".into()).is_err());
        Ok(())
    }
}
