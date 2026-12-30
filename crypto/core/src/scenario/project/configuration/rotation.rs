//! Private owner and Agent checkpoints. Only routing IDs and the workflow stage are public.
use super::super::Contact;
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Instruction {
    pub(super) operation: String,
    pub(super) id: String,
    at: Option<u64>,
}
impl Instruction {
    pub(super) fn validate(&self, time: u64, expires: u64) -> Result<()> {
        ensure(
            crate::scenario::uuid(&self.id)
                && match self.operation.as_str() {
                    "schedule" => self.at.is_some_and(|t| t > time && t < expires),
                    "reconcile" | "recover" | "emergency" | "cancel" => self.at.is_none(),
                    _ => false,
                },
        )
    }
}

fn purpose(delegated: bool) -> &'static str {
    if delegated {
        "agent-rotation"
    } else {
        "secret-rotation"
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Report {
        owner: Contact,
        expected: String,
        scope: Vec<String>,
        ack: String,
        status: Value,
    },
    Receive {
        owner: Contact,
        expected: String,
        scope: Vec<String>,
        packet: Packet,
        expires: u64,
    },
    Plan {
        head: Head,
        peers: Vec<Head>,
        environment: String,
        entry: String,
        current: String,
        candidate: Option<String>,
    },
    Seal {
        #[serde(default)]
        delegated: bool,
        context: Vec<String>,
        state: Value,
    },
    Open {
        #[serde(default)]
        delegated: bool,
        packet: Packet,
        receipt: String,
    },
}

impl Request {
    pub(super) fn execute(self, h: &Holder) -> Result<Value> {
        match self {
            Self::Report {
                owner,
                expected,
                mut scope,
                ack,
                status,
            } => {
                ensure(
                    scope.len() == 8
                        && owner.pin()? == expected
                        && (ack == "-" || crate::scenario::uuid(&ack)),
                )?;
                scope.extend([crate::scenario::unix_seconds()?.to_string(), ack]);
                let packet = Packet::seal(h, &owner.encryption, "rotation-report", scope, &status)?;
                Ok(json!({"receipt":packet.digest()?,"packet":packet}))
            }
            Self::Receive {
                owner,
                expected,
                scope,
                packet,
                expires,
            } => {
                ensure(scope.len() == 8 && owner.pin()? == expected)?;
                packet.check(&owner.signing, "rotation-request")?;
                let c = &packet.context;
                ensure(c.len() == 10 && c[..8] == scope)?;
                let time = crate::scenario::unix_seconds()?;
                let issued = c[8].parse::<u64>().map_err(|_| Error::Invalid)?;
                ensure(
                    issued <= time + 60 && issued >= time.saturating_sub(300) && time < expires,
                )?;
                let command: Instruction = packet.open(h, "rotation-request")?;
                command.validate(time, expires)?;
                ensure(c[9] == command.id)?;
                Ok(json!(command))
            }
            Self::Plan {
                head,
                peers,
                environment,
                entry,
                current,
                candidate,
            } => references::Graph::open(h, head, peers)?.rotation(
                &environment,
                &entry,
                &current,
                candidate.as_deref(),
            ),
            Self::Seal {
                context,
                state,
                delegated,
            } => {
                ensure(context.len() == 10 && context[3] == pin(h)? && state.is_object())?;
                let packet = Packet::seal(h, &h.1.public(), purpose(delegated), context, &state)?;
                Ok(json!({"receipt":packet.digest()?,"packet":packet}))
            }
            Self::Open {
                packet,
                receipt,
                delegated,
            } => {
                ensure(
                    packet.context.len() == 10
                        && packet.context[3] == pin(h)?
                        && packet.digest()? == receipt,
                )?;
                packet.check(&h.0.public(), purpose(delegated))?;
                let state: Value = packet.open(h, purpose(delegated))?;
                Ok(json!({"context":packet.context,"state":state}))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    #[test]
    fn delegated_and_owner_journals_are_distinct() -> Result<()> {
        let h = Holder(DualAuthor::new()?, Device::new()?);
        let mut context = vec!["id".to_string(); 10];
        context[3] = pin(&h)?;
        for delegated in [false, true] {
            let saved = Request::Seal {
                delegated,
                context: context.clone(),
                state: json!({"phase":"scheduled"}),
            }
            .execute(&h)?;
            let open = |delegated| {
                Request::Open {
                    delegated,
                    packet: serde_json::from_value(saved["packet"].clone()).unwrap(),
                    receipt: saved["receipt"].as_str().unwrap().into(),
                }
                .execute(&h)
            };
            assert!(open(!delegated).is_err());
            assert_eq!(open(delegated)?["state"]["phase"], "scheduled");
        }
        Ok(())
    }

    #[test]
    fn encrypted_checkpoints_bind_phase_owner_and_parent() -> Result<()> {
        let h = Holder(DualAuthor::new()?, Device::new()?);
        let other = Holder(DualAuthor::new()?, Device::new()?);
        let mut context = vec!["id".to_string(); 10];
        context[3] = pin(&h)?;
        let state = json!({"private":"rotation-fixture"});
        let saved = Request::Seal {
            delegated: false,
            context,
            state: state.clone(),
        }
        .execute(&h)?;
        assert!(!saved.to_string().contains("rotation-fixture"));
        let packet: Packet = serde_json::from_value(saved["packet"].clone()).unwrap();
        let open = |packet: Packet| Request::Open {
            delegated: false,
            packet,
            receipt: saved["receipt"].as_str().unwrap().into(),
        };
        assert_eq!(open(packet.clone()).execute(&h)?["state"], state);
        assert!(open(packet.clone()).execute(&other).is_err());
        for i in [6, 7] {
            let mut altered = packet.clone();
            altered.context[i] = "different".into();
            let receipt = altered.digest()?;
            assert!(
                Request::Open {
                    delegated: false,
                    packet: altered,
                    receipt
                }
                .execute(&h)
                .is_err()
            );
        }
        Ok(())
    }
}
