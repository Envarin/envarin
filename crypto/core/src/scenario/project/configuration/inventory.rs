//! Verify the current encrypted heads locally. Return only set-level
//! routing metadata, never entry identifiers, schema contents or plaintext.
use super::*;
use crate::scenario;
use std::collections::BTreeSet;

pub(super) fn inspect(
    h: &Holder,
    project: &str,
    heads: Vec<Head>,
    environments: Vec<String>,
) -> Result<Value> {
    ensure(scenario::uuid(project) && heads.len() <= 64 && environments.len() <= 256)?;
    let mut ids = BTreeSet::new();
    ensure(
        environments
            .iter()
            .all(|env| scenario::uuid(env) && ids.insert(env)),
    )?;
    let mut sets = BTreeMap::new();
    for head in heads {
        ensure(
            head.project == project
                && scenario::uuid(&head.set)
                && head.revision > 0
                && !sets.contains_key(&head.set),
        )?;
        let doc = head.open(h)?;
        doc.validate()?;
        let reason = &head.packet.context[5];
        let source = reason.strip_suffix(":cc1").unwrap_or(reason);
        ensure(matches!(source, "edit" | "resolve") || scenario::uuid(source))?;
        let suite = if chacha_revision("revision", &head.packet.context) {
            "chacha20"
        } else {
            "aes256"
        };
        let applies: Vec<_> = environments
            .iter()
            .filter(|env| {
                doc.entries
                    .values()
                    .any(|e| match e.environments.get(*env) {
                        Some(Declaration::Override(_)) => true,
                        Some(Declaration::Inherit) => e.base.is_some(),
                        Some(Declaration::Exclude) => false,
                        None => e.kind == Kind::Config && e.base.is_some(),
                    })
                    || doc.has_reference(env)
                    || doc.schemas.contains_key(*env)
                    || doc.agents.values().any(|a| a.environment == **env)
            })
            .collect();
        sets.insert(
            head.set,
            json!({"revision":head.revision,"digest":head.packet.digest()?,
            "suite":suite,"environments":applies}),
        );
    }
    Ok(json!({"owner":pin(h)?,"sets":sets}))
}
