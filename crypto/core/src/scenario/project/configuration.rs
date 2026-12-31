//! Owner revisions and least-privilege recipient views are independently
//! encrypted. A replacement proposal only contains a newly supplied value.
mod agent;
#[cfg(unix)]
pub(crate) use agent::trust::process as agent_request;
mod ci;
mod comparison;
mod deployment;
mod distribution;
mod fleet;
mod governance;
mod inventory;
mod references;
mod rotation;
mod schema;
use super::{Holder, Record, VERSION as PROJECT};
use crate::scenario::{PublicKeys, Signatures, check_both};
use crate::{Error, Result, primitives::*};
pub use schema::schema_diff;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const VERSION: &str = "envarin.poc/config-v1";
const MAX: usize = 48 * 1024;

fn uuid() -> Result<String> {
    let mut random = random::<16>()?;
    random[6] = random[6] & 15 | 64;
    random[8] = random[8] & 63 | 128;
    let s = format!("{:032x}", u128::from_be_bytes(*random));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}

fn ensure(valid: bool) -> Result<()> {
    if valid { Ok(()) } else { Err(Error::Denied) }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    context: Vec<String>,
    envelope: Envelope,
    signature: Signatures,
}

fn chacha_revision(purpose: &str, context: &[String]) -> bool {
    purpose == "revision" && context.get(5).is_some_and(|s| s.ends_with(":cc1"))
}

impl Packet {
    fn seal<T: Serialize>(
        holder: &Holder,
        recipient: &str,
        purpose: &str,
        context: Vec<String>,
        plain: &T,
    ) -> Result<Self> {
        let raw = Zeroizing::new(bytes(plain)?);
        if raw.len() > MAX {
            return Err(Error::Invalid);
        }
        let envelope = crate::primitives::wrap_suite(
            recipient,
            &(VERSION, purpose, &context),
            &raw,
            chacha_revision(purpose, &context),
        )?;
        let signature = holder.0.sign(&(
            VERSION,
            purpose,
            &context,
            &envelope.encapsulation,
            &envelope.ciphertext,
        ))?;
        Ok(Self {
            context,
            envelope,
            signature,
        })
    }
    fn check(&self, keys: &PublicKeys, purpose: &str) -> Result<()> {
        check_both(
            keys,
            &(
                VERSION,
                purpose,
                &self.context,
                &self.envelope.encapsulation,
                &self.envelope.ciphertext,
            ),
            &self.signature,
        )
    }
    fn open<T: serde::de::DeserializeOwned>(&self, holder: &Holder, purpose: &str) -> Result<T> {
        let plain = holder.1.open_suite(
            &self.envelope,
            &(VERSION, purpose, &self.context),
            chacha_revision(purpose, &self.context),
        )?;
        crate::wire::parse(&plain)
    }
    fn digest(&self) -> Result<String> {
        fingerprint(&(
            &self.context,
            &self.envelope.encapsulation,
            &self.envelope.ciphertext,
        ))
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Config,
    Secret,
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Secret => "secret",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Declaration {
    Inherit,
    Exclude,
    Override(String),
}
#[derive(Serialize, Deserialize)]
struct Entry {
    kind: Kind,
    name: String,
    base: Option<String>,
    environments: BTreeMap<String, Declaration>,
}
#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    agents: BTreeMap<String, agent::Binding>,
    #[serde(default)]
    schemas: schema::Layers,
    title: String,
    // Previous clients must fail closed instead of silently omitting imports.
    #[serde(
        rename = "local",
        alias = "entries",
        alias = "validated",
        alias = "delegated"
    )]
    entries: BTreeMap<String, Entry>,
    #[serde(default)]
    links: BTreeMap<String, references::Link>,
    #[serde(default)]
    defaults: BTreeMap<String, references::Mode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportItem {
    name: String,
    kind: Kind,
    value: String,
    entry: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Edit {
    Import {
        environment: String,
        entries: Vec<ImportItem>,
    },
    Rekey {
        migrate: bool,
    },
    Add {
        kind: Kind,
        name: String,
        environment: String,
        value: String,
    },
    Replace {
        entry: String,
        environment: String,
        value: String,
    },
    Inherit {
        entry: String,
        environment: String,
    },
    Exclude {
        entry: String,
        environment: String,
    },
    Rename {
        entry: String,
        name: String,
    },
    Delete {
        entry: String,
    },
}

// Do not let older clients silently discard validation on an edit or release.
impl Serialize for Document {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let typed = !self.schemas.is_empty();
        let delegated = !self.agents.is_empty();
        let mut doc =
            s.serialize_struct("Document", 4 + usize::from(typed) + usize::from(delegated))?;
        doc.serialize_field("title", &self.title)?;
        doc.serialize_field(
            if delegated {
                "delegated"
            } else if typed {
                "validated"
            } else {
                "local"
            },
            &self.entries,
        )?;
        doc.serialize_field("links", &self.links)?;
        doc.serialize_field("defaults", &self.defaults)?;
        if typed {
            doc.serialize_field("schemas", &self.schemas)?;
        }
        if delegated {
            doc.serialize_field("agents", &self.agents)?;
        }
        doc.end()
    }
}

impl Document {
    fn validate(&self) -> Result<()> {
        ensure(
            !self.title.trim().is_empty() && self.title.len() <= 128 && self.entries.len() <= 256,
        )?;
        let mut names = std::collections::BTreeSet::new();
        for entry in self.entries.values() {
            ensure(names.insert(&entry.name) && references::valid_name(&entry.name))?;
        }
        Ok(())
    }
    fn entry(&mut self, id: &str) -> Result<&mut Entry> {
        self.entries.get_mut(id).ok_or(Error::Invalid)
    }
    fn edit(&mut self, change: Edit) -> Result<()> {
        match change {
            Edit::Import {
                environment,
                entries,
            } => {
                ensure(!environment.is_empty() && (1..=256).contains(&entries.len()))?;
                let mut names = std::collections::BTreeSet::new();
                let referenced = self.import_conflicts(&environment);
                for item in &entries {
                    ensure(
                        names.insert(&item.name)
                            && references::valid_name(&item.name)
                            && !item.value.contains('\0')
                            && !referenced.contains(item.name.as_str()),
                    )?;
                    match &item.entry {
                        Some(id) => ensure(
                            self.entries
                                .get(id)
                                .is_some_and(|e| e.name == item.name && e.kind == item.kind),
                        )?,
                        None => ensure(!self.entries.values().any(|e| e.name == item.name))?,
                    }
                }
                ensure(
                    self.entries.len() + entries.iter().filter(|e| e.entry.is_none()).count()
                        <= 256,
                )?;
                for item in entries {
                    self.edit(match item.entry {
                        Some(entry) => Edit::Replace {
                            entry,
                            environment: environment.clone(),
                            value: item.value,
                        },
                        None => Edit::Add {
                            name: item.name,
                            kind: item.kind,
                            environment: environment.clone(),
                            value: item.value,
                        },
                    })?;
                }
            }
            Edit::Add {
                kind,
                name,
                environment,
                value,
            } => {
                let mut entry = Entry {
                    kind,
                    name,
                    base: None,
                    environments: BTreeMap::new(),
                };
                if environment == "base" {
                    entry.base = Some(value);
                } else {
                    entry
                        .environments
                        .insert(environment, Declaration::Override(value));
                }
                let id = format!("{:032x}", u128::from_le_bytes(*random()?));
                ensure(self.entries.insert(id, entry).is_none())?;
            }
            Edit::Replace {
                entry,
                environment,
                value,
            } => {
                let e = self.entry(&entry)?;
                if environment == "base" {
                    e.base = Some(value);
                } else {
                    e.environments
                        .insert(environment, Declaration::Override(value));
                }
            }
            Edit::Inherit { entry, environment } => {
                let e = self.entry(&entry)?;
                ensure(environment != "base" && e.base.is_some())?;
                e.environments.insert(environment, Declaration::Inherit);
            }
            Edit::Exclude { entry, environment } => {
                ensure(environment != "base")?;
                self.entry(&entry)?
                    .environments
                    .insert(environment, Declaration::Exclude);
            }
            Edit::Rename { entry, name } => self.entry(&entry)?.name = name,
            Edit::Rekey { .. } => {}
            Edit::Delete { entry } => ensure(self.entries.remove(&entry).is_some())?,
        }
        self.validate()
    }
    fn view(&self, env: &str, rights: Option<&str>) -> Value {
        let mut entries = Vec::new();
        for (id, e) in &self.entries {
            let permits =
                |permission: &str| rights.is_none_or(|r| r.split(',').any(|p| p == permission));
            let read = permits(&format!("{}.read", e.kind.name()));
            if !(read || e.kind == Kind::Secret && permits("secret.name")) {
                continue;
            }
            let (origin, value) = if env == "base" {
                ("base", e.base.as_ref())
            } else {
                match e.environments.get(env) {
                    Some(Declaration::Override(v)) => ("override", Some(v)),
                    Some(Declaration::Exclude) => ("excluded", None),
                    Some(Declaration::Inherit) => ("inherited", e.base.as_ref()),
                    None if e.kind == Kind::Config && e.base.is_some() => ("base", e.base.as_ref()),
                    None => ("unset", None),
                }
            };
            // Only the owner sees declarations that are absent in the effective view.
            if rights.is_some() && value.is_none() {
                continue;
            }
            let mut item = json!({"id":id,"kind":e.kind,"name":e.name,"origin":origin});
            if read && let Some(v) = value {
                item["value"] = json!(v);
            }
            entries.push(item);
        }
        self.append_imports(env, rights, &mut entries);
        if rights.is_some() {
            json!({"entries":entries})
        } else {
            json!({"title":self.title,"entries":entries})
        }
    }
}

fn display(mut view: Value, reveal: bool) -> Result<Value> {
    for row in view["entries"].as_array_mut().ok_or(Error::Invalid)? {
        row.as_object_mut()
            .ok_or(Error::Invalid)?
            .remove("equality");
        if row["kind"] == "secret"
            && !reveal
            && let Some(obj) = row.as_object_mut()
            && obj.remove("value").is_some()
        {
            obj.insert("redacted".into(), json!(true));
        }
    }
    Ok(view)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    project: String,
    set: String,
    revision: u32,
    packet: Packet,
}
impl Head {
    fn open(&self, h: &Holder) -> Result<Document> {
        let c = &self.packet.context;
        ensure(
            c.len() == 6
                && c[0] == self.project
                && c[1] == self.set
                && c[2] == self.revision.to_string()
                && c[3] == pin(h)?,
        )?;
        self.packet.check(&h.0.public(), "revision")?;
        self.packet.open(h, "revision")
    }
    fn next(&self, h: &Holder, doc: &Document, source: &str, migrate: bool) -> Result<Value> {
        let reason = if migrate || chacha_revision("revision", &self.packet.context) {
            format!("{source}:cc1")
        } else {
            source.to_owned()
        };
        let version = self.revision.checked_add(1).ok_or(Error::Invalid)?;
        revision(
            h,
            &self.project,
            &self.set,
            version,
            &self.packet.digest()?,
            &reason,
            doc,
        )
    }
}
fn pin(h: &Holder) -> Result<String> {
    fingerprint(&(h.0.public(), h.1.public()))
}
// This key exists only in the sealed revision. It never follows the document
// into a later edit, rollback, delegated projection or serialized comparison.
#[derive(Serialize)]
struct RevisionBody<'a> {
    #[serde(flatten)]
    document: &'a Document,
    comparison_key: String,
}
fn revision(
    h: &Holder,
    project: &str,
    set: &str,
    version: u32,
    parent: &str,
    source: &str,
    doc: &Document,
) -> Result<Value> {
    doc.validate()?;
    let context = vec![
        project.into(),
        set.into(),
        version.to_string(),
        pin(h)?,
        parent.into(),
        source.into(),
    ];
    Ok(json!(Packet::seal(
        h,
        &h.1.public(),
        "revision",
        context,
        &RevisionBody {
            document: doc,
            comparison_key: encode(*random::<32>()?)
        }
    )?))
}

// Bind every projected view and proposal to the separately checked project code.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    record: Record,
    expected: String,
}
impl Access {
    fn validate(&self, h: &Holder, root: &PublicKeys, owner: bool) -> Result<()> {
        let r = &self.record;
        let b = &r.binding;
        ensure(
            b[2] == r.owner.pin()?
                && b[10] == r.recipient.pin()?
                && b[2] != b[10]
                && b[11] == "consume"
                && b[12] == "1"
                && fingerprint(&(PROJECT, "verify", b))? == self.expected,
        )?;
        if owner {
            ensure(b[2] == pin(h)?)?;
        } else {
            ensure(b[10] == pin(h)? && b[8] == fingerprint(root)?)?;
        }
        let key = &r.owner.signing;
        check_both(
            key,
            &(PROJECT, "verify", &self.expected),
            r.verification.as_ref().ok_or(Error::Denied)?,
        )?;
        check_both(
            key,
            &(PROJECT, "approve", &self.expected),
            r.approval.as_ref().ok_or(Error::Denied)?,
        )?;
        let grant = r.grant.as_ref().ok_or(Error::Denied)?;
        check_both(
            key,
            &(PROJECT, "provision", &self.expected, &grant.envelope),
            &grant.signature,
        )
    }
    fn check_view(&self, packet: &distribution::Delivered, set: &str) -> Result<()> {
        let c = &packet.context;
        let b = &self.record.binding;
        ensure(
            c.len() >= 7 && c[0] == b[0] && c[1] == set && c[3] == b[3] && c[4] == self.expected,
        )?;
        packet.verify(&self.record.owner, Some(&b[1]))
    }
}

fn rights_valid(rights: &str) -> bool {
    let mut previous = "";
    for item in rights.split(',') {
        if item <= previous
            || !matches!(
                item,
                "config.read"
                    | "config.write"
                    | "delivery.read"
                    | "deployment.confirm"
                    | "export"
                    | "history.read"
                    | "secret.compare"
                    | "secret.name"
                    | "secret.read"
                    | "secret.write"
            )
        {
            return false;
        }
        previous = item;
    }
    let has = |right| rights.split(',').any(|p| p == right);
    (!has("deployment.confirm") || has("export"))
        && (!has("delivery.read") || has("config.read"))
        && (!has("history.read") || has("delivery.read"))
        && (!has("secret.compare") || (has("secret.name") && !has("secret.read")))
        && (!has("export") || (has("config.read") && has("secret.read")))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    entry: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    CompareShared {
        set: String,
        left: Box<comparison::Side>,
        right: Box<comparison::Side>,
    },
    OwnerExport {
        head: Head,
        environment: String,
    },
    RevisionInfo {
        head: Head,
    },
    Compare {
        left: Head,
        right: Box<Head>,
        from: String,
        to: String,
    },
    Distribution {
        request: Box<distribution::Request>,
    },
    Rotation {
        request: Box<rotation::Request>,
    },
    Inventory {
        project: String,
        heads: Vec<Head>,
        environments: Vec<String>,
    },
    Agent {
        request: Box<agent::Request>,
    },
    Ci {
        request: Box<ci::Request>,
    },
    SchemaView {
        head: Head,
        environment: String,
    },
    Schema {
        head: Head,
        peers: Vec<Head>,
        layer: String,
        contract: Option<Value>,
    },
    Readiness {
        candidate: Option<Value>,
        head: Head,
        environment: String,
    },
    Governance {
        request: Box<governance::Request>,
    },
    Restore {
        head: Head,
        peers: Vec<Head>,
        snapshot: Box<Head>,
    },
    Deploy {
        request: Box<deployment::Deployment>,
    },
    ConfirmDeployment {
        access: Box<Access>,
        set: String,
        revision: u32,
        view: distribution::Delivered,
        receipt: String,
        format: String,
    },
    Export {
        access: Box<Access>,
        set: String,
        revision: u32,
        view: distribution::Delivered,
    },
    New {
        project: String,
        set: String,
        title: String,
    },
    ReferenceGraph {
        head: Head,
        peers: Vec<Head>,
        environment: String,
    },
    ReferenceEntries {
        head: Head,
        environment: String,
    },
    References {
        head: Head,
        peers: Vec<Head>,
        environment: String,
    },
    Reference {
        head: Head,
        peers: Vec<Head>,
        change: references::Change,
    },
    Edit {
        head: Head,
        peers: Vec<Head>,
        change: Edit,
    },
    Show {
        head: Head,
        environment: String,
        reveal: bool,
    },
    Share {
        head: Head,
        access: Box<Access>,
        rights: String,
        grant: String,
    },
    Read {
        access: Box<Access>,
        set: String,
        view: distribution::Delivered,
        reveal: bool,
    },
    Propose {
        access: Box<Access>,
        set: String,
        view: distribution::Delivered,
        kind: Kind,
        proposal: String,
        entry: String,
        value: String,
    },
    Review {
        head: Head,
        peers: Vec<Head>,
        access: Box<Access>,
        view: distribution::Delivered,
        proposal: Packet,
        id: String,
        apply: bool,
        reveal: bool,
    },
}
pub(super) fn execute(operation: &Value, h: &Holder, root: &PublicKeys) -> Result<Value> {
    let command: Command = serde_json::from_value(operation.clone()).map_err(|_| Error::Invalid)?;
    command.execute(h, root)
}
impl Command {
    fn execute(self, h: &Holder, root: &PublicKeys) -> Result<Value> {
        match self {
            Self::RevisionInfo { head } => comparison::info(h, &head),
            Self::Compare {
                left,
                right,
                from,
                to,
            } => comparison::compare(h, &left, &right, &from, &to),
            Self::Distribution { request } => request.execute(h, root),
            Self::Rotation { request } => request.execute(h),
            Self::Inventory {
                project,
                heads,
                environments,
            } => inventory::inspect(h, &project, heads, environments),
            Self::Agent { request } => request.execute(h),
            Self::Ci { request } => request.execute(h),
            Self::SchemaView { head, environment } => {
                ensure(
                    !environment.is_empty()
                        && !matches!(environment.as_str(), "base" | "repository" | "project"),
                )?;
                let doc = head.open(h)?;
                doc.validate()?;
                doc.schema_view(&environment)
            }
            Self::Schema {
                head,
                peers,
                layer,
                contract,
            } => references::Graph::open(h, head, peers)?.schema(h, layer, contract),
            Self::Readiness {
                head,
                environment,
                candidate,
            } => {
                ensure(
                    !environment.is_empty()
                        && !matches!(environment.as_str(), "base" | "repository" | "project"),
                )?;
                let mut doc = head.open(h)?;
                doc.validate()?;
                let preview = candidate.is_some();
                if let Some(contract) = candidate {
                    doc.schemas.insert(
                        "repository".into(),
                        schema::Installed {
                            revision: 0,
                            contract,
                        },
                    );
                }
                let mut report = doc.readiness(&environment);
                report["preview"] = json!(preview);
                report["revision"] = json!(head.revision);
                Ok(report)
            }
            Self::Governance { request } => request.execute(h, root),
            Self::Restore {
                head,
                peers,
                snapshot,
            } => references::Graph::open(h, head, peers)?.restore(h, *snapshot),
            Self::Deploy { request } => request.execute(h),
            Self::OwnerExport { head, environment } => {
                Ok(json!({"values":deployment::resolve(&head,h,&environment)?.0}))
            }
            Self::CompareShared { set, left, right } => {
                comparison::shared(h, root, &set, *left, *right)
            }
            Self::ConfirmDeployment {
                access,
                set,
                revision,
                view,
                receipt,
                format,
            } => {
                access.validate(h, root, false)?;
                access.check_view(&view, &set)?;
                let c = &view.context;
                ensure(
                    c[2] == revision.to_string()
                        && rights_valid(&c[5])
                        && c[5].split(',').any(|r| r == "deployment.confirm")
                        && crate::scenario::uuid(&receipt)
                        && matches!(
                            format.as_str(),
                            "dotenv" | "shell" | "docker" | "pod" | "ansible" | "json"
                        ),
                )?;
                let data: Value = view.open(h, "view")?;
                ensure(data.get("incomplete").is_none())?;
                // This states what the operator deployed. It is separate from signed workload checks.
                Ok(
                    json!({"signature":h.0.sign(&(VERSION,"deployment-confirmation",&c[0],&set,
                    &access.record.binding[1],&c[2],&c[3],&c[6],&receipt,&format,&c[4]))?}),
                )
            }
            Self::Export {
                access,
                set,
                revision,
                view,
            } => {
                access.validate(h, root, false)?;
                access.check_view(&view, &set)?;
                ensure(
                    view.context[2] == revision.to_string()
                        && rights_valid(&view.context[5])
                        && view.context[5].split(',').any(|r| r == "export"),
                )?;
                let data: Value = view.open(h, "view")?;
                ensure(data.get("incomplete").is_none())?;
                Ok(json!({"values":deployment::values(&data)?}))
            }
            Self::New {
                project,
                set,
                title,
            } => revision(
                h,
                &project,
                &set,
                1,
                "initial",
                "edit",
                &Document {
                    title,
                    agents: BTreeMap::new(),
                    schemas: BTreeMap::new(),
                    defaults: BTreeMap::new(),
                    links: BTreeMap::new(),
                    entries: BTreeMap::new(),
                },
            ),
            Self::ReferenceGraph {
                head,
                peers,
                environment,
            } => references::Graph::open(h, head, peers)?.describe(&environment),
            Self::ReferenceEntries { head, environment } => {
                head.open(h)?.reference_entries(&environment)
            }
            Self::References {
                head,
                peers,
                environment,
            } => references::Graph::open(h, head, peers)?.list(&environment),
            Self::Reference {
                head,
                peers,
                change,
            } => references::Graph::open(h, head, peers)?.update(h, change),
            Self::Edit {
                head,
                peers,
                change,
            } => references::Graph::open(h, head, peers)?.edit(h, change, "edit"),
            Self::Show {
                head,
                environment,
                reveal,
            } => {
                let doc = head.open(h)?;
                let mut data = doc.view(&environment, None);
                let conflicts = doc.import_conflicts(&environment);
                if !conflicts.is_empty() {
                    data["import_conflicts"] = json!(conflicts);
                }
                display(data, reveal)
            }
            Self::Share {
                head,
                access,
                rights,
                grant,
            } => {
                access.validate(h, root, true)?;
                let b = &access.record.binding;
                ensure(
                    head.project == b[0]
                        && rights_valid(&rights)
                        && !rights.contains("secret.compare"),
                )?;
                let doc = head.open(h)?;
                let view = if rights.split(',').any(|r| r == "export") {
                    doc.ready_view(&b[1])?.0
                } else {
                    doc.view(&b[1], Some(&rights))
                };
                let context = vec![
                    head.project,
                    head.set,
                    head.revision.to_string(),
                    b[3].clone(),
                    access.expected,
                    rights,
                    grant,
                ];
                Ok(json!(Packet::seal(
                    h,
                    &access.record.recipient.encryption,
                    "view",
                    context,
                    &view
                )?))
            }
            Self::Read {
                access,
                set,
                view,
                reveal,
            } => {
                access.validate(h, root, false)?;
                access.check_view(&view, &set)?;
                ensure(
                    view.context[5]
                        .split(',')
                        .any(|r| r.ends_with(".read") || r == "secret.name"),
                )?;
                display(view.open(h, "view")?, reveal)
            }
            Self::Propose {
                access,
                set,
                view,
                kind,
                proposal,
                entry,
                value,
            } => {
                access.validate(h, root, false)?;
                access.check_view(&view, &set)?;
                ensure(
                    view.context[5]
                        .split(',')
                        .any(|r| r == format!("{}.write", kind.name())),
                )?;
                let mut context = view.context[..7].to_vec();
                context.extend([kind.name().into(), proposal]);
                Ok(json!(Packet::seal(
                    h,
                    &access.record.owner.encryption,
                    "proposal",
                    context,
                    &Replacement { entry, value }
                )?))
            }
            Self::Review {
                head,
                peers,
                access,
                view,
                proposal,
                id,
                apply,
                reveal,
            } => {
                access.validate(h, root, true)?;
                access.check_view(&view, &head.set)?;
                let c = &proposal.context;
                ensure(
                    c.len() == 9
                        && c[..7] == view.context[..7]
                        && c[0] == head.project
                        && c[2] == head.revision.to_string()
                        && c[8] == id,
                )?;
                proposal.check(&access.record.recipient.signing, "proposal")?;
                let change: Replacement = proposal.open(h, "proposal")?;
                let mut doc = head.open(h)?;
                ensure(!change.value.contains('\0'))?;
                let effective = doc.view(&access.record.binding[1], None);
                let before = effective["entries"]
                    .as_array()
                    .ok_or(Error::Invalid)?
                    .iter()
                    .find(|row| row["id"] == change.entry && row.get("reference").is_none())
                    .ok_or(Error::Invalid)?;
                let e = doc.entry(&change.entry)?;
                ensure(
                    c[7] == e.kind.name()
                        && c[5]
                            .split(',')
                            .any(|r| r == format!("{}.write", e.kind.name())),
                )?;
                if !apply {
                    let mut result = json!({"name":e.name,"kind":e.kind,"entry":change.entry,"environment":access.record.binding[1]});
                    result["origin"] = before["origin"].clone();
                    result["changed"] =
                        json!(before["value"].as_str() != Some(change.value.as_str()));
                    if e.kind == Kind::Config {
                        result["current"] = before["value"].clone();
                    }
                    if reveal || e.kind == Kind::Config {
                        result["proposed"] = json!(change.value);
                    }
                    return Ok(result);
                }
                references::Graph::open(h, head, peers)?.edit(
                    h,
                    Edit::Replace {
                        entry: change.entry,
                        environment: access.record.binding[1].clone(),
                        value: change.value,
                    },
                    &id,
                )
            }
        }
    }
}

mod continuity;
mod succession;
pub(in crate::scenario) use continuity::{for_holder, run as continuity};
pub(in crate::scenario) use succession::prepare as succession;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    fn sample() -> Document {
        let entry = |name: &str, kind| Entry {
            name: name.into(),
            kind,
            base: Some(format!("base-{name}")),
            environments: BTreeMap::new(),
        };
        Document {
            title: "owner only".into(),
            agents: BTreeMap::new(),
            schemas: BTreeMap::new(),
            defaults: BTreeMap::new(),
            links: BTreeMap::new(),
            entries: BTreeMap::from([
                ("a".into(), entry("HOST", Kind::Config)),
                ("b".into(), entry("TOKEN", Kind::Secret)),
            ]),
        }
    }

    #[test]
    fn import_checks_all_rows_before_replacing_any_values() -> Result<()> {
        let mut doc = sample();
        for row in [
            json!({"name":"TOKEN","kind":"config","entry":"b","value":"bad"}),
            json!({"name":"HOST","kind":"config","entry":"a","value":"duplicate"}),
            json!({"name":"TOKEN","kind":"secret","value":"no replacement id"}),
            json!({"name":"INVALID KEY","kind":"secret","value":"invalid"}),
            json!({"name":"OTHER","kind":"secret","value":"\0"}),
        ] {
            let change = serde_json::from_value(json!({"action":"import","environment":"prod",
                "entries":[{"name":"HOST","entry":"a","kind":"config","value":"new"},row]}))
            .unwrap();
            assert!(doc.edit(change).is_err());
            assert!(doc.entries["a"].environments.is_empty());
            assert_eq!(doc.entries.len(), 2);
        }
        assert!(!rights_valid("config.read,history.read"));
        assert!(rights_valid("config.read,delivery.read,history.read"));
        assert!(!rights_valid("config.read,deployment.confirm,secret.read"));
        assert!(rights_valid(
            "config.read,deployment.confirm,export,secret.read"
        ));
        assert!(!rights_valid("delivery.read"));
        assert!(rights_valid("config.read,delivery.read"));
        assert!(!rights_valid("secret.compare"));
        assert!(!rights_valid("secret.compare,secret.name,secret.read"));
        assert!(rights_valid("secret.compare,secret.name"));
        Ok(())
    }

    #[test]
    fn comparisons_verify_scope_and_keep_values_inside_the_engine() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let stranger = Holder(DualAuthor::new()?, Device::new()?);
        let env = "33333333-3333-4333-8333-333333333333";
        let mut doc = sample();
        let first = Head {
            project: "p".into(),
            set: "s".into(),
            revision: 1,
            packet: serde_json::from_value(revision(&owner, "p", "s", 1, "initial", "edit", &doc)?)
                .unwrap(),
        };
        let initial = comparison::compare(&owner, &first, &first, "base", env)?;
        assert_eq!(initial["rows"][0]["status"], "same");
        assert_eq!(initial["rows"][1]["status"], "removed");
        doc.edit(Edit::Replace {
            entry: "b".into(),
            environment: "base".into(),
            value: "secret-marker".into(),
        })?;
        doc.edit(Edit::Replace {
            entry: "a".into(),
            environment: env.into(),
            value: "base-HOST".into(),
        })?;
        let mut second = Head {
            project: "p".into(),
            set: "s".into(),
            revision: 2,
            packet: serde_json::from_value(first.next(&owner, &doc, "edit", false)?).unwrap(),
        };
        assert_eq!(
            comparison::info(&owner, &second)?["parent"],
            first.packet.digest()?
        );
        let diff = comparison::compare(&owner, &first, &second, "all", "all")?;
        assert_eq!(diff["impact"]["base"][0]["status"], "changed");
        assert_eq!(diff["impact"][env][0]["status"], "source");
        for marker in [
            "base-HOST",
            "base-TOKEN",
            "secret-marker",
            "value",
            "ciphertext",
        ] {
            assert!(!diff.to_string().contains(marker));
        }
        assert!(comparison::compare(&stranger, &first, &second, "base", "base").is_err());
        second.set = "other".into();
        assert!(comparison::compare(&owner, &first, &second, "base", "base").is_err());
        second.set = "s".into();
        second.packet.context[4] = "forged".into();
        assert!(comparison::info(&owner, &second).is_err());
        assert!(comparison::compare(&owner, &first, &second, "base", env).is_err());
        Ok(())
    }

    #[test]
    fn inventory_checks_the_holder_and_returns_only_scoped_metadata() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let other = Holder(DualAuthor::new()?, Device::new()?);
        let project = "11111111-1111-4111-8111-111111111111";
        let set = "22222222-2222-4222-8222-222222222222";
        let env = "33333333-3333-4333-8333-333333333333";
        let test = "44444444-4444-4444-8444-444444444444";
        let mut doc = sample();
        doc.entries.remove("a");
        doc.edit(Edit::Inherit {
            entry: "b".into(),
            environment: env.into(),
        })?;
        let packet = revision(&owner, project, set, 1, "initial", "edit:cc1", &doc)?;
        let head = || Head {
            project: project.into(),
            set: set.into(),
            revision: 1,
            packet: serde_json::from_value(packet.clone()).unwrap(),
        };
        let environments = vec![env.to_string(), test.to_string()];
        let result = inventory::inspect(&owner, project, vec![head()], environments.clone())?;
        assert_eq!(result["sets"][set]["environments"], json!([env]));
        assert_eq!(result["sets"][set]["suite"], "chacha20");
        for marker in [
            "TOKEN",
            "owner only",
            "ciphertext",
            "signature",
            "encapsulation",
        ] {
            assert!(!result.to_string().contains(marker));
        }
        assert!(
            inventory::inspect(&owner, project, vec![head(), head()], environments.clone())
                .is_err()
        );
        assert!(inventory::inspect(&other, project, vec![head()], environments.clone()).is_err());
        assert!(inventory::inspect(&owner, env, vec![head()], environments.clone()).is_err());
        let mut tampered = head();
        tampered.packet.context[5] = "edit".into();
        assert!(inventory::inspect(&owner, project, vec![tampered], environments).is_err());
        Ok(())
    }

    #[test]
    fn rekey_keeps_history_and_authenticates_the_suite() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, Device::new()?);
        let doc = sample();
        let initial = revision(&owner, "project", "set", 1, "initial", "edit", &doc)?;
        let head = Head {
            project: "project".into(),
            set: "set".into(),
            revision: 1,
            packet: serde_json::from_value(initial).unwrap(),
        };
        let mut current = Head {
            project: head.project.clone(),
            set: head.set.clone(),
            revision: 2,
            packet: serde_json::from_value(head.next(&owner, &doc, "edit", true)?).unwrap(),
        };
        assert_eq!(current.packet.context[5], "edit:cc1");
        assert_ne!(
            head.packet.envelope.encapsulation,
            current.packet.envelope.encapsulation
        );
        assert_eq!(bytes(&head.open(&owner)?)?, bytes(&current.open(&owner)?)?);
        let next = current.next(&owner, &doc, "resolve", false)?;
        assert_eq!(next["context"][5], "resolve:cc1");
        assert!(
            owner
                .1
                .open(
                    &current.packet.envelope,
                    &(VERSION, "revision", &current.packet.context)
                )
                .is_err()
        );
        current.packet.context[5] = "edit".into();
        assert!(current.open(&owner).is_err());
        Ok(())
    }

    #[test]
    fn projections_omit_ungranted_fields_before_encryption() -> Result<()> {
        let mut doc = sample();
        let rights = Some("config.read,secret.read");
        assert_eq!(
            doc.view("prod", rights),
            json!({"entries":[
                {"id":"a","kind":"config","name":"HOST","origin":"base","value":"base-HOST"}
            ]})
        );
        doc.edit(Edit::Inherit {
            entry: "b".into(),
            environment: "prod".into(),
        })?;
        doc.edit(Edit::Exclude {
            entry: "a".into(),
            environment: "prod".into(),
        })?;
        assert_eq!(
            doc.view("prod", Some("config.read,secret.name")),
            json!({"entries":[
                {"id":"b","kind":"secret","name":"TOKEN","origin":"inherited"}
            ]})
        );
        assert_eq!(
            doc.view("prod", Some("config.write,secret.write")),
            json!({"entries":[]})
        );
        assert_eq!(
            doc.view("prod", rights)["entries"][0]["value"],
            "base-TOKEN"
        );
        doc.edit(Edit::Replace {
            entry: "b".into(),
            environment: "prod".into(),
            value: String::new(),
        })?;
        assert_eq!(doc.view("prod", rights)["entries"][0]["value"], "");
        assert_eq!(doc.view("dev", Some("secret.read")), json!({"entries":[]}));
        assert_eq!(doc.view("base", None)["entries"][1]["value"], "base-TOKEN");
        Ok(())
    }

    #[test]
    fn ambiguous_entries_and_invalid_permissions_are_rejected() {
        for name in ["TOKEN", "1PORT", "BAD NAME", "", "PORT=20"] {
            assert!(
                sample()
                    .edit(Edit::Rename {
                        entry: "a".into(),
                        name: name.into()
                    })
                    .is_err()
            );
        }
        let mut doc = sample();
        doc.entry("a").unwrap().base = None;
        assert!(
            doc.edit(Edit::Inherit {
                entry: "a".into(),
                environment: "test".into()
            })
            .is_err()
        );
        assert!(
            doc.edit(Edit::Exclude {
                entry: "b".into(),
                environment: "base".into()
            })
            .is_err()
        );
        for rights in [
            "",
            "secret.*",
            "config.read,",
            "secret.write,secret.write",
            "secret.read,config.read",
        ] {
            assert!(!rights_valid(rights));
        }
        assert!(rights_valid("config.read,secret.name,secret.write"));
    }

    #[test]
    fn packets_bind_author_recipient_context_purpose_and_ciphertext() -> Result<()> {
        let author = Holder(DualAuthor::new()?, Device::new()?);
        let reader = Holder(DualAuthor::new()?, Device::new()?);
        let view = sample().view("prod", Some("config.read"));
        let packet = Packet::seal(
            &author,
            &reader.1.public(),
            "view",
            vec!["revision-1".into()],
            &view,
        )?;
        let signer = author.0.public();
        packet.check(&signer, "view")?;
        assert_eq!(packet.open::<Value>(&reader, "view")?, view);
        assert!(packet.open::<Value>(&author, "view").is_err());
        assert!(packet.check(&reader.0.public(), "view").is_err());
        assert!(packet.check(&signer, "proposal").is_err());
        assert!(packet.open::<Value>(&reader, "proposal").is_err());
        let mut changed = packet.clone();
        changed.context[0] = "revision-2".into();
        assert!(changed.check(&signer, "view").is_err());
        assert!(changed.open::<Value>(&reader, "view").is_err());
        let mut changed = packet.clone();
        changed.envelope.ciphertext = encode([0; 32]);
        assert!(changed.check(&signer, "view").is_err());
        assert_ne!(changed.digest()?, packet.digest()?);
        assert!(
            Packet::seal(
                &author,
                &reader.1.public(),
                "view",
                vec![],
                &"X".repeat(MAX)
            )
            .is_err()
        );
        Ok(())
    }
}
