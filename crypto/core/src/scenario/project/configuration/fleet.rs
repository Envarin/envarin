//! Verify the owner's original inventory and definitions before preparing a
//! bounded set of exact workload transitions. No signing key leaves the vault.
use super::*;

const DOMAIN: &str = "fleet-v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Signed {
    fields: Vec<String>,
    proof: Signatures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    original: Signed,
    current: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inputs {
    group: Signed,
    baseline: Signed,
    devices: Vec<Device>,
    governance: Option<Vec<String>>,
}

fn sign(h: &Holder, domain: &str, fields: Vec<String>) -> Result<Signed> {
    ensure(fields.iter().all(|s| !s.is_empty() && s.len() <= 1024))?;
    let proof = h.0.sign(&(VERSION, domain, &fields))?;
    Ok(Signed { fields, proof })
}

fn verify(h: &Holder, domain: &str, doc: &Signed) -> Result<()> {
    check_both(&h.0.public(), &(VERSION, domain, &doc.fields), &doc.proof)
}

pub(super) fn prepare(
    h: &Holder,
    mut fields: Vec<String>,
    inputs: Option<Inputs>,
) -> Result<Value> {
    ensure((6..=37).contains(&fields.len()))?;
    let mut stages = Vec::new();
    let mut governance = None;
    if let Some(inputs) = inputs {
        ensure(fields.len() == 12 && fields[3] == "rollout")?;
        verify(h, DOMAIN, &inputs.group)?;
        verify(h, DOMAIN, &inputs.baseline)?;
        let g = inputs.group.fields;
        let b = inputs.baseline.fields;
        ensure(
            (1..=32).contains(&inputs.devices.len())
                && g.len() == 5 + inputs.devices.len()
                && b.len() == 8
                && g[..2] == fields[..2]
                && b[..2] == fields[..2]
                && g[2] == fields[4]
                && b[2] == fields[5]
                && g[3] == "group"
                && b[3] == "baseline",
        )?;
        for (target, device) in g[5..].iter().zip(inputs.devices) {
            verify(h, "workload-trust", &device.original)?;
            let original = device.original.fields;
            let mut f = device.current;
            ensure(
                f.len() == 15
                    && original.len() == 15
                    && f[..2] == fields[..2]
                    && &f[2] == target
                    && f[..3] == original[..3]
                    && f[5..10] == original[5..10]
                    && f[11..] == original[11..]
                    && f[14] != "-"
                    && f[9..11] == b[5..7],
            )?;
            f[4] = f[3].clone();
            f[3] = uuid()?;
            f.extend([b[7].clone(), fields[10].clone(), fields[11].clone()]);
            fields.push(fingerprint(&f)?);
            stages.push(sign(h, "workload-trust", f)?);
        }
        governance = inputs.governance;
        if let Some(policy) = &governance {
            ensure(
                (8..=38).contains(&policy.len())
                    && policy[0] == "envarin.fleet/policy-v1"
                    && policy[1..3] == fields[..2]
                    && policy[3] == fingerprint(&(h.0.public(), h.1.public()))?,
            )?;
            fields.push(fingerprint(policy)?);
        }
    } else {
        ensure(matches!(
            fields[3].as_str(),
            "group" | "baseline" | "pause" | "resume" | "cancel"
        ))?;
    }
    let mut doc = serde_json::to_value(sign(h, DOMAIN, fields)?).map_err(|_| Error::Invalid)?;
    if !stages.is_empty() {
        doc["stages"] = json!(stages);
    }
    if let Some(policy) = governance {
        doc["governance"] = json!(policy);
    }
    Ok(doc)
}

pub(super) fn export(
    h: &Holder,
    project: String,
    environment: String,
    target: String,
    stage: Signed,
) -> Result<Value> {
    verify(h, "workload-trust", &stage)?;
    ensure(stage.fields.len() == 18 && stage.fields[..3] == [project, environment, target])?;
    Ok(json!({"fields":stage.fields,"proof":stage.proof,
       "owner":{"signing":h.0.public(),"encryption":h.1.public()}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::DualAuthor;

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn rollout_binds_inventory_definition_scope_and_each_stage() -> Result<()> {
        let owner = Holder(DualAuthor::new()?, crate::primitives::Device::new()?);
        let plan = words("p e r rollout g b 1 1 60 600 1800000000 1800003600");
        let inputs = || -> Result<Inputs> {
            let current =
                words("p e target prior initial ci subject pin ak 7 old 45 ci 300 verifier");
            Ok(Inputs {
                governance: None,
                group: sign(&owner, DOMAIN, words("p e g group test target"))?,
                baseline: sign(&owner, DOMAIN, words("p e b baseline release 7 old new"))?,
                devices: vec![Device {
                    original: sign(&owner, "workload-trust", current.clone())?,
                    current,
                }],
            })
        };
        let mut governed = inputs()?;
        let mut policy = words("envarin.fleet/policy-v1 p e pin controller 1 id admin");
        governed.governance = Some(policy.clone());
        assert!(prepare(&owner, plan.clone(), Some(governed)).is_err());
        policy[3] = fingerprint(&(owner.0.public(), owner.1.public()))?;
        let mut governed = inputs()?;
        governed.governance = Some(policy.clone());
        let signed = prepare(&owner, plan.clone(), Some(governed))?;
        assert_eq!(signed["fields"][13], fingerprint(&policy)?);
        assert_eq!(signed["governance"], json!(policy));
        let approved = prepare(&owner, plan.clone(), Some(inputs()?))?;
        let stage: Signed = serde_json::from_value(approved["stages"][0].clone()).unwrap();
        assert_eq!(stage.fields[4], "prior");
        assert_eq!(stage.fields[15..], words("new 1800000000 1800003600"));
        assert_eq!(approved["fields"][12], fingerprint(&stage.fields)?);
        assert!(export(&owner, "p".into(), "e".into(), "other".into(), stage).is_err());
        let mut bad = inputs()?;
        bad.baseline.fields[7] = "tampered".into();
        assert!(prepare(&owner, plan.clone(), Some(bad)).is_err());
        let mut bad = inputs()?;
        bad.group.fields[5] = "other".into();
        assert!(prepare(&owner, plan.clone(), Some(bad)).is_err());
        for i in [0, 1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14] {
            let mut bad = inputs()?;
            bad.devices[0].current[i] = "other".into();
            assert!(prepare(&owner, plan.clone(), Some(bad)).is_err());
        }
        Ok(())
    }
}
