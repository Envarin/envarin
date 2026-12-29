//! Domain-separated signatures for customer incident records and observations.
//! The caller verifies the policy and the independently trusted signer pin.
use super::*;

const DOMAIN: &str = "envarin.poc/incidents-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    signing: PublicKeys,
    encryption: String,
    signature: Signatures,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    purpose: String,
    digest: String,
    pin: String,
    proof: Option<Proof>,
}

impl Request {
    fn message(&self) -> Result<(&str, &str, &str, &str)> {
        if !matches!(
            self.purpose.as_str(),
            "record" | "observation" | "rotation-gate-v1"
        ) || !audit::hex(&self.digest)
        {
            return Err(Error::Denied);
        }
        Ok((DOMAIN, &self.purpose, &self.digest, &self.pin))
    }
}

pub(super) fn sign(h: &project::Holder, input: &[u8]) -> Result<Value> {
    let r: Request = crate::wire::parse(input)?;
    let signing = h.0.public();
    let encryption = h.1.public();
    if r.op != "incident_sign"
        || r.proof.is_some()
        || fingerprint(&(&signing, &encryption))? != r.pin
    {
        return Err(Error::Denied);
    }
    let signature = h.0.sign(&r.message()?)?;
    Ok(json!(Proof {
        signing,
        encryption,
        signature
    }))
}

pub fn verify(input: &[u8]) -> Result<Value> {
    let r: Request = crate::wire::parse(input)?;
    let p = r.proof.as_ref().ok_or(Error::Invalid)?;
    if r.op != "verify" || fingerprint(&(&p.signing, &p.encryption))? != r.pin {
        return Err(Error::Denied);
    }
    check_both(&p.signing, &r.message()?, &p.signature)?;
    Ok(json!(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incident_signatures_bind_purpose_actor_and_digest() -> Result<()> {
        let h = project::Holder(DualAuthor::new()?, Device::new()?);
        let mut r = json!({"op":"incident_sign","purpose":"record","digest":"a".repeat(64),
            "pin":fingerprint(&(h.0.public(),h.1.public()))?});
        r["proof"] = sign(&h, &bytes(&r)?)?;
        r["op"] = json!("verify");
        verify(&bytes(&r)?)?;
        for (k, v) in [
            ("purpose", "observation".to_string()),
            ("purpose", "rotation-gate-v1".to_string()),
            ("pin", "other".into()),
            ("digest", "b".repeat(64)),
        ] {
            let mut changed = r.clone();
            changed[k] = json!(v);
            assert!(verify(&bytes(&changed)?).is_err());
        }
        Ok(())
    }
}
