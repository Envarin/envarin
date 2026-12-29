//! Commit messages are encrypted to the owner and explicitly designated
//! reviewers. A publication decision cannot be reused as a provisioning proof.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reviewer {
    access: Access,
    mandate: Signatures,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Note {
    revisions: BTreeMap<String, String>,
    requirements: BTreeMap<String, BTreeMap<String, u32>>,
    salt: String,
    message: String,
}

impl Note {
    fn valid(&self) -> Result<()> {
        ensure(!self.message.trim().is_empty() && self.message.len() <= 1024)
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Nominate {
        access: Box<Access>,
    },
    Write {
        id: String,
        project: String,
        set: String,
        scope: String,
        digest: String,
        stamp: String,
        revisions: BTreeMap<String, String>,
        requirements: BTreeMap<String, BTreeMap<String, u32>>,
        message: String,
        reviewers: Vec<Reviewer>,
    },
    Inspect {
        id: String,
        packet: Packet,
        access: Option<Box<Access>>,
        decision: Option<String>,
        expected: Option<String>,
    },
}

impl Request {
    pub(super) fn execute(self, h: &Holder, root: &PublicKeys) -> Result<Value> {
        match self {
            Self::Nominate { access } => {
                access.validate(h, root, true)?;
                Ok(json!({"signature":h.0.sign(&(VERSION,"change-reviewer",&access.expected))?}))
            }
            Self::Write {
                id,
                project,
                set,
                scope,
                digest,
                stamp,
                revisions,
                requirements,
                message,
                reviewers,
            } => {
                ensure(revisions.contains_key(&set) && !requirements.is_empty())?;
                let note = Note {
                    revisions,
                    requirements,
                    salt: encode(*random::<32>()?),
                    message,
                };
                note.valid()?;
                let context = vec![id, project, set, scope, digest, stamp, fingerprint(&note)?];
                let seal = |key: &str, recipient: &str| {
                    let mut c = context.clone();
                    c.push(recipient.to_owned());
                    Packet::seal(h, key, "change-note", c, &note)
                };
                let mut packets = BTreeMap::new();
                packets.insert("owner".to_string(), seal(&h.1.public(), "owner")?);
                for reviewer in reviewers {
                    let access = reviewer.access;
                    access.validate(h, root, true)?;
                    let b = &access.record.binding;
                    ensure(b[0] == context[1] && (context[3] == "all" || context[3] == b[1]))?;
                    check_both(
                        &h.0.public(),
                        &(VERSION, "change-reviewer", &access.expected),
                        &reviewer.mandate,
                    )?;
                    let packet = seal(&access.record.recipient.encryption, &access.expected)?;
                    ensure(packets.insert(b[3].clone(), packet).is_none())?;
                }
                Ok(json!({"id":context[0],"notes":packets}))
            }
            Self::Inspect {
                id,
                packet,
                access,
                decision,
                expected,
            } => {
                let c = &packet.context;
                ensure(c.len() == 8 && c[0] == id)?;
                if let Some(a) = &access {
                    a.validate(h, root, false)?;
                    let b = &a.record.binding;
                    ensure(c[1] == b[0] && (c[3] == "all" || c[3] == b[1]) && c[7] == a.expected)?;
                    packet.check(&a.record.owner.signing, "change-note")?;
                } else {
                    ensure(c[7] == "owner" && decision.is_none())?;
                    packet.check(&h.0.public(), "change-note")?;
                }
                let note: Note = packet.open(h, "change-note")?;
                note.valid()?;
                ensure(fingerprint(&note)? == c[6])?;
                let receipt = packet.digest()?;
                if let Some(vote) = decision {
                    ensure(
                        matches!(vote.as_str(), "approve" | "reject")
                            && expected.as_ref() == Some(&receipt),
                    )?;
                    return Ok(
                        json!({"signature":h.0.sign(&(VERSION,"change-vote",&receipt,&vote))?}),
                    );
                }
                Ok(
                    json!({"change":id,"set":c[2],"scope":c[3],"batch":c[4],"policy":c[5],"message":note.message,"revisions":note.revisions,"requirements":note.requirements,"receipt":receipt}),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    fn write(message: &str) -> Request {
        Request::Write {
            id: "change".into(),
            project: "project".into(),
            set: "set".into(),
            scope: "all".into(),
            digest: "batch".into(),
            stamp: "policy".into(),
            revisions: BTreeMap::from([("set".into(), "2".into())]),
            requirements: BTreeMap::from([(
                "env".into(),
                BTreeMap::from([("approvals".into(), 1)]),
            )]),
            message: message.into(),
            reviewers: vec![],
        }
    }

    #[test]
    fn encrypted_notes_require_text_and_bind_change_and_owner() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let other = Holder(DualAuthor::new()?, Device::new()?);
        let root = DualAuthor::new()?.public();
        assert!(write(" \n\t").execute(&owner, &root).is_err());
        assert!(write(&"a".repeat(1025)).execute(&owner, &root).is_err());
        let sealed = write("private reason").execute(&owner, &root)?;
        let second = write("private reason").execute(&owner, &root)?;
        assert!(!sealed.to_string().contains("private reason"));
        let packet: Packet = serde_json::from_value(sealed["notes"]["owner"].clone()).unwrap();
        assert_ne!(second["notes"]["owner"]["context"][6], packet.context[6]);
        let open = |id: &str, packet: Packet| Request::Inspect {
            id: id.into(),
            packet,
            access: None,
            decision: None,
            expected: None,
        };
        assert_eq!(
            open("change", packet.clone()).execute(&owner, &root)?["message"],
            "private reason"
        );
        assert!(
            open("other", packet.clone())
                .execute(&owner, &root)
                .is_err()
        );
        assert!(
            open("change", packet.clone())
                .execute(&other, &root)
                .is_err()
        );
        let mut changed = packet.clone();
        changed.context[4] = "different-batch".into();
        assert!(open("change", changed).execute(&owner, &root).is_err());
        assert!(
            Request::Inspect {
                id: "change".into(),
                packet,
                access: None,
                decision: Some("approve".into()),
                expected: None
            }
            .execute(&owner, &root)
            .is_err()
        );
        Ok(())
    }
}
