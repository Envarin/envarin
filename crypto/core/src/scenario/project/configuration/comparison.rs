//! Owner and recipient comparison. Equality is evaluated here and never represented by
//! a reusable value fingerprint or by plaintext in the portable response.
use super::*;
use std::collections::BTreeSet;

pub(super) fn info(h: &Holder, head: &Head) -> Result<Value> {
    let document = head.open(h)?;
    document.validate()?;
    let context = &head.packet.context;
    ensure(head.revision > 0 && (head.revision == 1) == (context[4] == "initial"))?;
    Ok(
        json!({"title":document.title,"digest":head.packet.digest()?,"parent":context[4],"source":context[5]}),
    )
}

fn effective(doc: &Document, env: &str) -> Result<BTreeMap<String, Value>> {
    let mut view = doc.view(env, None);
    let mut result = BTreeMap::new();
    for row in view["entries"]
        .as_array_mut()
        .ok_or(Error::Invalid)?
        .drain(..)
    {
        if row.get("value").is_some() {
            let name = row["name"].as_str().ok_or(Error::Invalid)?.to_owned();
            ensure(result.insert(name, row).is_none())?;
        }
    }
    Ok(result)
}

fn description(row: &Value) -> Value {
    json!({"kind":row["kind"],"origin":row["origin"],"source":row["source"],"revision":row["source_revision"]})
}

fn rows(
    left: &Document,
    right: &Document,
    from: &str,
    to: &str,
    changes_only: bool,
) -> Result<Vec<Value>> {
    let a = effective(left, from)?;
    let b = effective(right, to)?;
    let mut result = Vec::new();
    for name in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let before = a.get(name);
        let after = b.get(name);
        let status = match (before, after) {
            (None, Some(_)) => "added",
            (Some(_), None) => "removed",
            (Some(x), Some(y)) if x["kind"] != y["kind"] => "type",
            (Some(x), Some(y)) if x["value"] != y["value"] => "changed",
            (Some(x), Some(y)) if x != y => "source",
            _ if changes_only => continue,
            _ => "same",
        };
        result.push(json!({"name":name,"status":status,"before":before.map(description),"after":after.map(description)}));
    }
    Ok(result)
}

fn different<T: Serialize>(a: &T, b: &T) -> Result<bool> {
    Ok(Zeroizing::new(bytes(a)?) != Zeroizing::new(bytes(b)?))
}

pub(super) fn compare(
    h: &Holder,
    left: &Head,
    right: &Head,
    from: &str,
    to: &str,
) -> Result<Value> {
    ensure(
        left.set == right.set
            && left.project == right.project
            && left.revision > 0
            && right.revision > 0,
    )?;
    let a = left.open(h)?;
    let b = right.open(h)?;
    a.validate()?;
    b.validate()?;
    let mut result = json!({
        "title":b.title,
        "metadata":{
            "title":a.title!=b.title,
            "references":different(&a.links,&b.links)?,
            "defaults":a.defaults!=b.defaults,
            "schemas":different(&a.schemas,&b.schemas)?,
            "agents":different(&a.agents,&b.agents)?,
            "declarations":different(&a.entries,&b.entries)?,
        }
    });
    if from == "all" && to == "all" {
        // Use the signed documents themselves, including environments missing
        // from the server directory, when previewing a whole-set restore.
        let mut scopes = BTreeSet::from(["base"]);
        for doc in [&a, &b] {
            for entry in doc.entries.values() {
                scopes.extend(entry.environments.keys().map(String::as_str));
            }
            scopes.extend(doc.reference_environments());
        }
        let mut impact = BTreeMap::new();
        for env in scopes {
            let changes = rows(&a, &b, env, env, true)?;
            if !changes.is_empty() {
                impact.insert(env, changes);
            }
        }
        result["impact"] = json!(impact);
    } else {
        ensure(
            [from, to]
                .iter()
                .all(|env| *env == "base" || crate::scenario::uuid(env)),
        )?;
        result["rows"] = json!(rows(&a, &b, from, to, false)?);
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Side {
    access: Access,
    view: distribution::Delivered,
}

impl Side {
    fn open(&self, h: &Holder, root: &PublicKeys, set: &str) -> Result<BTreeMap<String, Value>> {
        self.access.validate(h, root, false)?;
        self.access.check_view(&self.view, set)?;
        let rights = &self.view.context[5];
        ensure(
            rights_valid(rights)
                && rights
                    .split(',')
                    .any(|r| r.ends_with(".read") || r == "secret.name"),
        )?;
        let mut data: Value = self.view.open(h, "view")?;
        ensure(data.get("incomplete").is_none())?;
        let mut rows = BTreeMap::new();
        for row in data["entries"]
            .as_array_mut()
            .ok_or(Error::Invalid)?
            .drain(..)
        {
            let permits = |r| rights.split(',').any(|s| s == r);
            if row["kind"] == "secret" {
                ensure(
                    (permits("secret.name") || permits("secret.read"))
                        && permits("secret.read") == row["value"].is_string()
                        && permits("secret.compare") == row["equality"].is_string(),
                )?;
            } else {
                ensure(
                    row["kind"] == "config" && permits("config.read") && row["value"].is_string(),
                )?;
            }
            let name = row["name"].as_str().ok_or(Error::Invalid)?.to_owned();
            ensure(rows.insert(name, row).is_none())?;
        }
        Ok(rows)
    }
}

pub(super) fn shared(
    h: &Holder,
    root: &PublicKeys,
    set: &str,
    left: Side,
    right: Side,
) -> Result<Value> {
    let a = left.open(h, root, set)?;
    let b = right.open(h, root, set)?;
    let x = &left.access.record.binding;
    let y = &right.access.record.binding;
    ensure(
        [0, 2, 7, 9, 10].iter().all(|&i: &usize| x[i] == y[i])
            && x[1] != y[1]
            && left.view.context[2] == right.view.context[2],
    )?;
    let mut rows = Vec::new();
    for name in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let before = a.get(name);
        let after = b.get(name);
        let ordinary = |row: &Value| (row["kind"] == "config").then(|| row["value"].clone());
        let status = match (before, after) {
            (Some(l), Some(r)) if l["kind"] != r["kind"] => "type",
            (Some(l), Some(r)) => {
                let field = if l["value"].is_string() && r["value"].is_string() {
                    "value"
                } else if l["equality"].is_string() && r["equality"].is_string() {
                    "equality"
                } else {
                    "unknown"
                };
                if field == "unknown" {
                    "unknown"
                } else if l[field] != r[field] {
                    "changed"
                } else if l["origin"] != r["origin"] {
                    "source"
                } else {
                    "same"
                }
            }
            _ => "unknown",
        };
        rows.push(json!({"name":name,"status":status,"before":before.map(description),"after":after.map(description),
            "left":before.and_then(ordinary),"right":after.and_then(ordinary)}));
    }
    Ok(json!({"rows":rows}))
}
