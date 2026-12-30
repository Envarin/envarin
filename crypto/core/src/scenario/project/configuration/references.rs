//! References and materialized inputs stay inside owner ciphertext. Resolve
//! one environment at a time, before signing an atomic group of revisions.
use super::*;
use std::collections::BTreeSet;

type Documents = BTreeMap<String, Document>;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    Live,
    Pinned,
    Inherit,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Selection {
    Set {
        prefix: String,
        secrets: BTreeSet<String>,
    },
    Entry {
        entry: String,
        kind: Kind,
        alias: Option<String>,
    },
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Input {
    name: String,
    kind: Kind,
    value: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Link {
    environment: String,
    source: String,
    mode: Mode,
    selection: Selection,
    revision: u32,
    inputs: BTreeMap<String, Input>,
    // Missing = follow, None = excluded, Some("") = explicitly empty.
    overrides: BTreeMap<String, Option<String>>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Link {
        environment: String,
        source: String,
        mode: Mode,
        selection: Selection,
        snapshot: Option<Box<Head>>,
    },
    Mode {
        reference: String,
        mode: Mode,
    },
    Pin {
        reference: String,
        snapshot: Box<Head>,
    },
    Remove {
        reference: String,
    },
    Default {
        environment: String,
        mode: Mode,
    },
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn active<'a>(
    links: &'a BTreeMap<String, Link>,
    env: &'a str,
) -> impl Iterator<Item = (&'a String, &'a Link)> {
    links
        .iter()
        .filter(move |(_, link)| link.environment == env)
}

impl Document {
    // A base import could silently shadow a linked input in any environment.
    // Always use the explicit reference editor to resolve such collisions.
    pub(super) fn import_conflicts(&self, env: &str) -> BTreeSet<&str> {
        self.links
            .values()
            .filter(|link| env == "base" || link.environment == env)
            .flat_map(|link| link.inputs.values().map(|input| input.name.as_str()))
            .collect()
    }

    // The source picker needs identities and kinds, never the selected values.
    pub(super) fn reference_entries(&self, env: &str) -> Result<Value> {
        ensure(!env.is_empty() && env != "base")?;
        let view = self.view(env, Some("config.read,secret.read"));
        let mut entries: Vec<Value> = view["entries"]
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .map(|r| json!({"id":r["id"],"name":r["name"],"kind":r["kind"]}))
            .collect();
        entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(json!({"entries": entries}))
    }

    pub(super) fn reference_environments(&self) -> impl Iterator<Item = &str> {
        self.links.values().map(|link| link.environment.as_str())
    }

    pub(super) fn has_reference(&self, env: &str) -> bool {
        active(&self.links, env).next().is_some()
    }

    pub(super) fn edit_import(&mut self, change: &Edit) -> Result<bool> {
        let (id, env, replacement) = match change {
            Edit::Replace {
                entry,
                environment,
                value,
            } => (entry, environment, Some(Some(value.clone()))),
            Edit::Exclude { entry, environment } => (entry, environment, Some(None)),
            Edit::Inherit { entry, environment } => (entry, environment, None),
            _ => return Ok(false),
        };
        if self.entries.contains_key(id) {
            return Ok(false);
        }
        let link = self
            .links
            .values_mut()
            .find(|r| r.environment == *env && r.inputs.contains_key(id))
            .ok_or(Error::Invalid)?;
        if let Some(v) = replacement {
            link.overrides.insert(id.clone(), v);
        } else {
            link.overrides.remove(id);
        }
        Ok(true)
    }

    pub(super) fn append_imports(&self, env: &str, rights: Option<&str>, rows: &mut Vec<Value>) {
        for (reference, link) in active(&self.links, env) {
            for (id, input) in &link.inputs {
                // A local declaration wins even if the viewer cannot read it.
                if self.entries.values().any(|e| {
                    e.name == input.name
                        && (e.environments.contains_key(env)
                            || e.kind == Kind::Config && e.base.is_some())
                }) {
                    continue;
                }
                let permits =
                    |permission: &str| rights.is_none_or(|r| r.split(',').any(|p| p == permission));
                let read = permits(&format!("{}.read", input.kind.name()));
                if !(read || input.kind == Kind::Secret && permits("secret.name")) {
                    continue;
                }
                let (origin, value) = match link.overrides.get(id) {
                    Some(Some(value)) => ("override", Some(value)),
                    Some(None) => ("excluded", None),
                    None => ("reference", Some(&input.value)),
                };
                if value.is_none() && rights.is_some() {
                    continue;
                }
                if rights.is_none() && value.is_some() {
                    rows.retain(|row| row["name"] != input.name || row["origin"] != "unset");
                }
                let mut row = json!({"id":id,"kind":input.kind,"name":input.name,"origin":origin});
                if read && let Some(v) = value {
                    row["value"] = json!(v);
                }
                if rights.is_none() {
                    row["source"] = json!(link.source);
                    row["source_revision"] = json!(link.revision);
                    row["reference"] = json!(reference);
                }
                rows.push(row);
            }
        }
    }

    fn validate_links(&self, env: &str) -> Result<()> {
        let mut names = BTreeSet::new();
        for (_, link) in active(&self.links, env) {
            for (id, input) in &link.inputs {
                ensure(!self.entries.contains_key(id) && valid_name(&input.name))?;
                // Never let an alias bridge the configuration/secret boundary.
                ensure(
                    !self
                        .entries
                        .values()
                        .any(|e| e.name == input.name && e.kind != input.kind),
                )?;
                if !matches!(link.overrides.get(id), Some(None)) {
                    ensure(names.insert(&input.name))?;
                }
            }
        }
        ensure(self.links.len() <= 64 && names.len() + self.entries.len() <= 256)
    }
}

impl Link {
    fn pin(
        &mut self,
        h: &Holder,
        reference: &str,
        snapshot: &Head,
        heads: &BTreeMap<String, Head>,
    ) -> Result<()> {
        let current = heads.get(&self.source).ok_or(Error::Denied)?;
        ensure(
            snapshot.set == self.source
                && snapshot.project == current.project
                && snapshot.revision > 0
                && snapshot.revision <= current.revision,
        )?;
        self.inputs = self.select(reference, &snapshot.open(h)?)?;
        self.mode = Mode::Pinned;
        self.revision = snapshot.revision;
        Ok(())
    }

    fn select(&self, reference: &str, source: &Document) -> Result<BTreeMap<String, Input>> {
        let mut inputs = BTreeMap::new();
        let mut selected = BTreeSet::new();
        let view = source.view(&self.environment, Some("config.read,secret.read"));
        for row in view["entries"].as_array().ok_or(Error::Invalid)? {
            let text = |field: &str| row[field].as_str().ok_or(Error::Invalid);
            let id = text("id")?;
            let kind = if text("kind")? == "secret" {
                Kind::Secret
            } else {
                Kind::Config
            };
            let name = match &self.selection {
                Selection::Set { prefix, secrets } => {
                    if kind == Kind::Secret {
                        if !secrets.contains(id) {
                            continue;
                        }
                        selected.insert(id.to_owned());
                    }
                    format!("{prefix}{}", text("name")?)
                }
                Selection::Entry {
                    entry,
                    kind: expected,
                    alias,
                } => {
                    if id != entry {
                        continue;
                    }
                    ensure(*expected == kind)?;
                    alias.clone().unwrap_or(text("name")?.to_owned())
                }
            };
            ensure(valid_name(&name))?;
            let opaque = fingerprint(&(VERSION, "import", reference, id))?;
            let input = Input {
                name,
                kind,
                value: text("value")?.to_owned(),
            };
            ensure(inputs.insert(opaque, input).is_none())?;
        }
        match &self.selection {
            Selection::Set { secrets, .. } => ensure(&selected == secrets)?,
            Selection::Entry { .. } => ensure(inputs.len() == 1)?,
        }
        ensure(self.overrides.keys().all(|id| inputs.contains_key(id)))?;
        Ok(inputs)
    }
}

fn default_mode(docs: &Documents, env: &str) -> Result<Mode> {
    let mut defaults = docs.values().filter_map(|doc| doc.defaults.get(env));
    let mode = defaults.next().copied().unwrap_or(Mode::Pinned);
    ensure(mode != Mode::Inherit && defaults.next().is_none())?;
    Ok(mode)
}

fn apply_change(graph: &mut Graph, h: &Holder, change: Change) -> Result<()> {
    let docs = &mut graph.docs;
    let target = &graph.target;
    let doc = docs.get_mut(target).ok_or(Error::Invalid)?;
    match change {
        Change::Link {
            environment,
            source,
            mode,
            selection,
            snapshot,
        } => {
            ensure(environment != "base" && !environment.is_empty() && source != *target)?;
            if let Selection::Set { prefix, .. } = &selection {
                ensure(prefix.is_empty() || valid_name(prefix))?;
            }
            let id = format!("{:032x}", u128::from_le_bytes(*random()?));
            let mut link = Link {
                environment,
                source,
                mode,
                selection,
                revision: 0,
                inputs: BTreeMap::new(),
                overrides: BTreeMap::new(),
            };
            if let Some(snapshot) = snapshot {
                ensure(mode == Mode::Pinned)?;
                link.pin(h, &id, &snapshot, &graph.heads)?;
            }
            ensure(doc.links.insert(id, link).is_none())?;
        }
        Change::Mode { reference, mode } => {
            let link = doc.links.get_mut(&reference).ok_or(Error::Invalid)?;
            link.mode = mode;
            link.revision = 0;
        }
        Change::Pin {
            reference,
            snapshot,
        } => {
            let link = doc.links.get_mut(&reference).ok_or(Error::Invalid)?;
            link.pin(h, &reference, &snapshot, &graph.heads)?;
        }
        Change::Remove { reference } => ensure(doc.links.remove(&reference).is_some())?,
        Change::Default { environment, mode } => {
            ensure(environment != "base" && !environment.is_empty() && mode != Mode::Inherit)?;
            for other in docs.values_mut() {
                other.defaults.remove(&environment);
            }
            docs.get_mut(target)
                .ok_or(Error::Invalid)?
                .defaults
                .insert(environment, mode);
        }
    }
    Ok(())
}

// Resolve in dependency order. A frozen edge still participates in cycle checks.
// Unchanged selections retain their provenance, avoiding churn on sibling edits.
fn resolve(docs: &mut Documents) -> Result<()> {
    let environments: BTreeSet<_> = docs
        .values()
        .flat_map(|doc| doc.links.values().map(|link| link.environment.clone()))
        .collect();
    for env in environments {
        let default = default_mode(docs, &env)?;
        let mut remaining: BTreeSet<_> = docs.keys().cloned().collect();
        while !remaining.is_empty() {
            let next = remaining
                .iter()
                .find(|id| {
                    active(&docs[*id].links, &env)
                        .all(|(_, link)| !remaining.contains(&link.source))
                })
                .cloned()
                .ok_or(Error::Denied)?;
            let mut replacements = Vec::new();
            for (id, link) in active(&docs[&next].links, &env) {
                let source = docs.get(&link.source).ok_or(Error::Denied)?;
                let live =
                    link.mode == Mode::Live || link.mode == Mode::Inherit && default == Mode::Live;
                if !live && link.revision != 0 {
                    continue;
                }
                let inputs = link.select(id, source)?;
                // No change to a hidden value alone should invalidate a release.
                // Removing the override resolves the latest source on that edit.
                if link.revision == 0
                    || link.inputs.len() != inputs.len()
                    || inputs.iter().any(|(key, value)| {
                        let Some(old) = link.inputs.get(key) else {
                            return true;
                        };
                        old.name != value.name
                            || old.kind != value.kind
                            || (old.value != value.value && !link.overrides.contains_key(key))
                    })
                {
                    replacements.push((id.clone(), inputs));
                }
            }
            let consumer = docs.get_mut(&next).ok_or(Error::Invalid)?;
            for (id, inputs) in replacements {
                let link = consumer.links.get_mut(&id).ok_or(Error::Invalid)?;
                link.revision = 0;
                link.inputs = inputs;
            }
            consumer.validate_links(&env)?;
            remaining.remove(&next);
        }
    }
    Ok(())
}

// Trace entry provenance instead of guessing relationships from equal plaintext.
// A pinned or overridden consumer can retain an old credential indefinitely.
fn consumers(
    docs: &Documents,
    source: &str,
    entry: &str,
    env: &str,
    value: &str,
) -> Result<BTreeSet<String>> {
    let default = default_mode(docs, env)?;
    let mut pending = vec![(source.to_owned(), entry.to_owned())];
    let mut affected = BTreeSet::new();
    let mut seen = BTreeSet::new();
    while let Some((set, key)) = pending.pop() {
        ensure(seen.insert((set.clone(), key.clone())))?;
        affected.insert(set.clone());
        for (consumer, doc) in docs {
            for (id, link) in active(&doc.links, env).filter(|(_, l)| l.source == set) {
                let imported = fingerprint(&(VERSION, "import", id, &key))?;
                if let Some(input) = link.inputs.get(&imported) {
                    ensure(
                        (link.mode == Mode::Live
                            || link.mode == Mode::Inherit && default == Mode::Live)
                            && !link.overrides.contains_key(&imported)
                            && input.kind == Kind::Secret
                            && input.value == value,
                    )?;
                    pending.push((consumer.clone(), imported));
                }
            }
        }
    }
    Ok(affected)
}

pub(super) struct Graph {
    heads: BTreeMap<String, Head>,
    docs: Documents,
    before: BTreeMap<String, String>,
    target: String,
}
impl Graph {
    pub(super) fn open(h: &Holder, head: Head, peers: Vec<Head>) -> Result<Self> {
        ensure(peers.len() < 64)?;
        let mut heads = BTreeMap::new();
        let mut docs = Documents::new();
        let mut before = BTreeMap::new();
        let target = head.set.clone();
        let project = head.project.clone();
        for item in peers.into_iter().chain([head]) {
            ensure(item.project == project)?;
            let doc = item.open(h)?;
            doc.validate()?;
            before.insert(item.set.clone(), fingerprint(&doc)?);
            docs.insert(item.set.clone(), doc);
            ensure(heads.insert(item.set.clone(), item).is_none())?;
        }
        Ok(Self {
            heads,
            docs,
            before,
            target,
        })
    }
    pub(super) fn rotation(
        &self,
        env: &str,
        entry: &str,
        current: &str,
        candidate: Option<&str>,
    ) -> Result<Value> {
        ensure(
            !env.is_empty()
                && env != "base"
                && !current.is_empty()
                && candidate.is_none_or(|v| !v.is_empty() && v != current),
        )?;
        let source = self.docs[&self.target]
            .entries
            .get(entry)
            .ok_or(Error::Denied)?;
        let Some(Declaration::Override(value)) = source.environments.get(env) else {
            return Err(Error::Denied);
        };
        let replaced = candidate == Some(value.as_str());
        ensure(source.kind == Kind::Secret && (replaced || value == current))?;
        let affected = consumers(&self.docs, &self.target, entry, env, value)?;
        let mut heads = BTreeMap::new();
        for set in affected {
            let head = &self.heads[&set];
            heads.insert(
                set,
                json!({"revision":head.revision,"digest":head.packet.digest()?}),
            );
        }
        let mut graph = BTreeMap::new();
        for (id, head) in &self.heads {
            graph.insert(id, head.packet.digest()?);
        }
        Ok(json!({"replaced":replaced,"heads":heads,"graph":graph}))
    }
    pub(super) fn describe(&self, env: &str) -> Result<Value> {
        let default = default_mode(&self.docs, env)?;
        let mut sets = BTreeMap::new();
        for (set, doc) in &self.docs {
            let mut links = Vec::new();
            for (id, link) in active(&doc.links, env) {
                let source = self.heads.get(&link.source).ok_or(Error::Denied)?;
                ensure(link.revision > 0 && link.revision <= source.revision)?;
                let inputs: Vec<_> = link
                    .inputs
                    .iter()
                    .map(|(key, input)| {
                        let state = match link.overrides.get(key) {
                            None => "reference",
                            Some(None) => "excluded",
                            Some(Some(_)) => "override",
                        };
                        json!({"id":key,"name":input.name,"kind":input.kind,"origin":state})
                    })
                    .collect();
                links.push(json!({"id":id,"source":link.source,"selection":link.selection,
                    "mode":link.mode,"effective":if link.mode==Mode::Inherit {default} else {link.mode},
                    "revision":link.revision,"inputs":inputs}));
            }
            let head = &self.heads[set];
            sets.insert(
                set,
                json!({"title":doc.title,"revision":head.revision,
                "entries":doc.reference_entries(env)?["entries"],"references":links}),
            );
        }
        Ok(json!({"default":default,"sets":sets}))
    }

    pub(super) fn list(&self, env: &str) -> Result<Value> {
        let default = default_mode(&self.docs, env)?;
        let doc = &self.docs[&self.target];
        let mut links = Vec::new();
        for (id, r) in active(&doc.links, env) {
            let source = self.heads.get(&r.source).ok_or(Error::Denied)?;
            links.push(json!({"id":id,"source":r.source,"selection":r.selection,"mode":r.mode,
                "effective":if r.mode==Mode::Inherit{default}else{r.mode},"revision":r.revision,"head":source.revision}));
        }
        Ok(
            json!({"default":default,"references":links,"revision":self.heads[&self.target].revision}),
        )
    }

    pub(super) fn update(mut self, h: &Holder, change: Change) -> Result<Value> {
        let scope = match &change {
            Change::Link { environment, .. } | Change::Default { environment, .. } => {
                environment.clone()
            }
            Change::Mode { reference, .. }
            | Change::Pin { reference, .. }
            | Change::Remove { reference } => self.docs[&self.target]
                .links
                .get(reference)
                .ok_or(Error::Invalid)?
                .environment
                .clone(),
        };
        apply_change(&mut self, h, change)?;
        self.finish(h, "edit", &scope)
    }

    pub(super) fn edit(mut self, h: &Holder, change: Edit, source: &str) -> Result<Value> {
        let migrate = matches!(change, Edit::Rekey { migrate: true });
        let scope = match &change {
            Edit::Import { environment, .. }
            | Edit::Add { environment, .. }
            | Edit::Replace { environment, .. }
            | Edit::Inherit { environment, .. }
            | Edit::Exclude { environment, .. }
                if environment != "base" =>
            {
                environment.clone()
            }
            _ => "all".into(),
        };
        let doc = self.docs.get_mut(&self.target).ok_or(Error::Invalid)?;
        if !doc.edit_import(&change)? {
            doc.edit(change)?;
        }
        self.publish(h, source, &scope, migrate)
    }

    pub(super) fn restore(mut self, h: &Holder, snapshot: Head) -> Result<Value> {
        let current = &self.heads[&self.target];
        ensure(
            snapshot.project == current.project
                && snapshot.set == self.target
                && snapshot.revision < current.revision,
        )?;
        let mut doc = snapshot.open(h)?;
        let target = self.docs.get_mut(&self.target).ok_or(Error::Invalid)?;
        doc.defaults = std::mem::take(&mut target.defaults);
        doc.schemas = std::mem::take(&mut target.schemas);
        doc.agents = std::mem::take(&mut target.agents);
        *target = doc;
        self.finish(h, "edit", "all")
    }

    pub(super) fn schema(
        mut self,
        h: &Holder,
        layer: String,
        contract: Option<Value>,
    ) -> Result<Value> {
        let global = matches!(layer.as_str(), "repository" | "project");
        ensure(
            global
                || (layer.len() == 36 && layer.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')),
        )?;
        let doc = self.docs.get_mut(&self.target).ok_or(Error::Invalid)?;
        if let Some(contract) = contract {
            let revision = self.heads[&self.target]
                .revision
                .checked_add(1)
                .ok_or(Error::Invalid)?;
            doc.schemas
                .insert(layer.clone(), schema::Installed { revision, contract });
        } else {
            ensure(doc.schemas.remove(&layer).is_some())?;
        }
        self.finish(h, "edit", if global { "all" } else { &layer })
    }

    pub(super) fn bind(
        mut self,
        h: &Holder,
        id: String,
        binding: Option<agent::Binding>,
    ) -> Result<Value> {
        let doc = self.docs.get_mut(&self.target).ok_or(Error::Invalid)?;
        let env = if let Some(b) = binding {
            ensure(!doc.agents.values().any(|other| b.conflicts(other)))?;
            let env = b.environment.clone();
            ensure(doc.agents.insert(id, b).is_none())?;
            env
        } else {
            doc.agents.remove(&id).ok_or(Error::Invalid)?.environment
        };
        self.finish(h, "edit", &env)
    }
    fn finish(self, h: &Holder, source: &str, scope: &str) -> Result<Value> {
        self.publish(h, source, scope, false)
    }
    fn publish(mut self, h: &Holder, source: &str, scope: &str, migrate: bool) -> Result<Value> {
        let mut previous = BTreeMap::new();
        let mut changed = BTreeSet::from([self.target.clone()]);
        for (id, head) in &self.heads {
            previous.insert(id.clone(), head.packet.digest()?);
        }
        resolve(&mut self.docs)?;
        for (id, doc) in &self.docs {
            if *id != self.target && fingerprint(doc)? != self.before[id] {
                changed.insert(id.clone());
            }
        }
        let mut updates = BTreeMap::new();
        let mut digests = BTreeMap::new();
        let mut jobs = BTreeMap::new();
        for id in &changed {
            let doc = self.docs.get_mut(id).ok_or(Error::Invalid)?;
            for link in doc.links.values_mut().filter(|r| r.revision == 0) {
                let old = self.heads.get(&link.source).ok_or(Error::Invalid)?.revision;
                link.revision = old
                    .checked_add(u32::from(changed.contains(&link.source)))
                    .ok_or(Error::Invalid)?;
            }
            if !doc.schemas.is_empty() {
                let envs = std::iter::once("base")
                    .chain(
                        doc.schemas
                            .keys()
                            .map(String::as_str)
                            .filter(|k| !matches!(*k, "repository" | "project")),
                    )
                    .chain(doc.links.values().map(|l| l.environment.as_str()))
                    .chain(
                        doc.entries
                            .values()
                            .flat_map(|e| e.environments.keys().map(String::as_str)),
                    )
                    .collect();
                if let Some(mut issue) = doc.publication_error(envs) {
                    issue["set"] = json!(id);
                    return Ok(issue);
                }
            }
            let reason = if id == &self.target {
                source
            } else {
                "resolve"
            };
            let packet = self.heads[id].next(h, doc, reason, migrate && id == &self.target)?;
            let signed: Packet =
                serde_json::from_value(packet.clone()).map_err(|_| Error::Invalid)?;
            doc.jobs(h, &signed, &mut jobs, &mut digests)?;
            digests.insert(id.clone(), signed.digest()?);
            updates.insert(id.clone(), packet);
        }
        let manifest = (
            VERSION,
            "batch-v2",
            &self.heads[&self.target].project,
            &self.target,
            source,
            scope,
            &previous,
            &digests,
        );
        let signature = h.0.sign(&manifest)?;
        let mut batch = json!({"previous":previous,"updates":updates,"signature":signature,"scope":scope,"digest":fingerprint(&manifest)?});
        if !jobs.is_empty() {
            batch["agents"] = json!(jobs);
        }
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    fn document() -> Document {
        Document {
            title: "set".into(),
            entries: BTreeMap::new(),
            links: BTreeMap::new(),
            agents: BTreeMap::new(),
            schemas: BTreeMap::new(),
            defaults: BTreeMap::new(),
        }
    }
    fn entry(name: &str, kind: Kind) -> Entry {
        Entry {
            kind,
            name: name.into(),
            base: Some("base".into()),
            environments: BTreeMap::from([("prod".into(), Declaration::Inherit)]),
        }
    }
    fn include(source: &str, secrets: &[&str]) -> Link {
        Link {
            environment: "prod".into(),
            source: source.into(),
            mode: Mode::Live,
            revision: 0,
            selection: Selection::Set {
                prefix: String::new(),
                secrets: secrets.iter().map(|s| s.to_string()).collect(),
            },
            inputs: BTreeMap::new(),
            overrides: BTreeMap::new(),
        }
    }

    #[test]
    fn rotation_follows_secret_provenance_and_rejects_pins() -> Result<()> {
        let mut source = document();
        source
            .entries
            .insert("one".into(), entry("TOKEN", Kind::Secret));
        let mut client = document();
        client
            .links
            .insert("link".into(), include("source", &["one"]));
        let imported = fingerprint(&(VERSION, "import", "link", "one"))?;
        let mut nested = document();
        nested
            .links
            .insert("second".into(), include("client", &[&imported]));
        let mut docs = Documents::from([
            ("source".into(), source),
            ("client".into(), client),
            ("nested".into(), nested),
        ]);
        resolve(&mut docs)?;
        assert_eq!(consumers(&docs, "source", "one", "prod", "base")?.len(), 3);
        assert_eq!(consumers(&docs, "source", "one", "test", "base")?.len(), 1);
        assert!(consumers(&docs, "source", "one", "prod", "different").is_err());
        docs.get_mut("nested")
            .unwrap()
            .links
            .get_mut("second")
            .unwrap()
            .mode = Mode::Pinned;
        assert!(consumers(&docs, "source", "one", "prod", "base").is_err());
        Ok(())
    }

    #[test]
    fn selected_secrets_require_explicit_permission_at_each_hop() -> Result<()> {
        let mut source = document();
        source
            .entries
            .insert("one".into(), entry("TOKEN", Kind::Secret));
        source
            .entries
            .insert("two".into(), entry("OTHER", Kind::Secret));
        let mut consumer = document();
        consumer
            .links
            .insert("link".into(), include("source", &["one"]));
        let mut leaf = document();
        leaf.links.insert("next".into(), include("consumer", &[]));
        let mut docs = Documents::from([
            ("source".into(), source),
            ("consumer".into(), consumer),
            ("leaf".into(), leaf),
        ]);
        resolve(&mut docs)?;
        let consumer = &docs["consumer"];
        assert!(consumer.import_conflicts("base").contains("TOKEN"));
        assert!(consumer.import_conflicts("prod").contains("TOKEN"));
        assert!(consumer.import_conflicts("test").is_empty());
        assert_eq!(
            consumer.view("prod", Some("config.read,secret.write")),
            json!({"entries":[]})
        );
        let masked = consumer.view("prod", Some("secret.name"));
        let row = &masked["entries"][0];
        assert_eq!(row["name"], "TOKEN");
        for key in ["value", "source", "reference", "source_revision"] {
            assert!(row.get(key).is_none());
        }
        assert_eq!(
            consumer.view("prod", Some("secret.read"))["entries"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            consumer.view("test", Some("secret.read")),
            json!({"entries":[]})
        );
        assert_eq!(
            docs["leaf"].view("prod", Some("secret.read")),
            json!({"entries":[]})
        );
        docs.get_mut("source").unwrap().entries.remove("one");
        assert!(resolve(&mut docs).is_err());
        Ok(())
    }

    #[test]
    fn reject_cycles_conflicts_and_missing_sources() {
        let mut a = document();
        a.entries
            .insert("entry".into(), entry("HOST", Kind::Config));
        let mut b = document();
        b.links.insert("id".into(), include("a", &[]));
        let mut docs = Documents::from([("a".into(), a), ("b".into(), b)]);
        docs.get_mut("a")
            .unwrap()
            .links
            .insert("cycle".into(), include("b", &[]));
        assert!(resolve(&mut docs).is_err());
        docs.get_mut("a").unwrap().links.clear();
        docs.get_mut("b")
            .unwrap()
            .links
            .insert("conflict".into(), include("a", &[]));
        assert!(resolve(&mut docs).is_err());
        docs.get_mut("b").unwrap().links.remove("conflict");
        docs.remove("a");
        assert!(resolve(&mut docs).is_err());
    }

    #[test]
    fn overrides_mask_live_changes_until_inheritance_resumes() -> Result<()> {
        let mut a = document();
        a.entries.insert("id".into(), entry("HOST", Kind::Config));
        let mut b = document();
        b.links.insert("link".into(), include("a", &[]));
        let mut docs = Documents::from([("a".into(), a), ("b".into(), b)]);
        resolve(&mut docs)?;
        let link = docs.get_mut("b").unwrap().links.get_mut("link").unwrap();
        let id = link.inputs.keys().next().unwrap().clone();
        link.revision = 1;
        link.overrides.insert(id.clone(), Some(String::new()));
        let before = fingerprint(&docs["b"])?;
        docs.get_mut("a").unwrap().entry("id")?.base = Some("changed".into());
        resolve(&mut docs)?;
        assert_eq!(fingerprint(&docs["b"])?, before);
        docs.get_mut("b").unwrap().edit_import(&Edit::Inherit {
            entry: id,
            environment: "prod".into(),
        })?;
        resolve(&mut docs)?;
        assert_eq!(
            docs["b"].view("prod", None)["entries"][0]["value"],
            "changed"
        );
        docs.get_mut("b")
            .unwrap()
            .entries
            .insert("other".into(), entry("HOST", Kind::Secret));
        assert!(resolve(&mut docs).is_err());
        Ok(())
    }

    #[test]
    fn peer_revisions_must_belong_to_same_owner_device_and_project() -> Result<()> {
        let holder = Holder(DualAuthor::new()?, Device::new()?);
        let other = Holder(DualAuthor::new()?, Device::new()?);
        let make = |h: &Holder, project: &str, set: &str| Head {
            set: set.into(),
            project: project.into(),
            revision: 1,
            packet: serde_json::from_value(
                revision(h, project, set, 1, "initial", "edit", &document()).unwrap(),
            )
            .unwrap(),
        };
        for peer in [
            make(&holder, "other", "b"),
            make(&other, "p", "b"),
            make(&holder, "p", "a"),
        ] {
            assert!(Graph::open(&holder, make(&holder, "p", "a"), vec![peer]).is_err());
        }
        Ok(())
    }
}
