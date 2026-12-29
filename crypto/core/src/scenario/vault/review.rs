//! Only the project device can authorize an exact access review snapshot.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

const DOMAIN: &str = "envarin.poc/access-review-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    env: String,
    category: String,
    target: String,
    action: String,
    stamp: String,
    mode: String,
    period: String,
    grace: String,
    reason: String,
    id: String,
}

fn seconds(value: &str, min: u32) -> bool {
    value
        .parse::<u32>()
        .is_ok_and(|n| (min..=315_360_000).contains(&n) && n.to_string() == value)
}

pub(super) fn sign(holder: &project::Holder, input: &[u8]) -> Result<Value> {
    let r: Request = crate::wire::parse(input)?;
    let schedule = r.action == "schedule";
    let target = match r.category.as_str() {
        "organization" => audit::uuid(&r.target),
        "user" | "service" => audit::hex(&r.target),
        _ => return Err(Error::Denied),
    };
    let allowed = if schedule {
        r.target == "-"
            && matches!(r.mode.as_str(), "advisory" | "mandatory" | "enforced")
            && seconds(&r.period, 1)
            && seconds(&r.grace, 0)
    } else {
        target
            && matches!(r.action.as_str(), "confirm" | "suspend" | "reinstate")
            && r.mode == "-"
            && r.period == "-"
            && r.grace == "-"
    };
    if r.op != "access_review"
        || !allowed
        || !audit::hex(&r.stamp)
        || ![&r.env, &r.id, &r.reason]
            .into_iter()
            .all(|v| audit::uuid(v))
    {
        return Err(Error::Denied);
    }
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs();
    let fields = [
        DOMAIN.to_owned(),
        r.env,
        r.category,
        r.target,
        r.action,
        r.stamp,
        r.mode,
        r.period,
        r.grace,
        r.reason,
        r.id,
        issued.to_string(),
    ];
    let signature = holder.0.sign(&fields)?;
    Ok(json!({"fields": fields, "signature": signature}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_bind_review_scope_and_snapshot() -> Result<()> {
        let h = project::Holder(DualAuthor::new()?, Device::new()?);
        let id = "12345678-1000-4000-8000-000000000001";
        let mut req = json!({"op":"access_review","env":id,"id":id,"reason":id,
            "category":"user","target":"a".repeat(64),"action":"confirm","stamp":"b".repeat(64),
            "mode":"-","period":"-","grace":"-"});
        let signed = sign(&h, req.to_string().as_bytes())?;
        let sig: Signatures = crate::wire::parse(signed["signature"].to_string().as_bytes())?;
        let key = h.0.public();
        check_both(&key, &signed["fields"], &sig)?;
        for index in 0..12 {
            let mut fields = signed["fields"].clone();
            fields[index] = json!("changed");
            assert!(check_both(&key, &fields, &sig).is_err());
        }
        req["action"] = json!("automatic");
        assert!(sign(&h, req.to_string().as_bytes()).is_err());
        req["action"] = json!("schedule");
        req["target"] = json!("-");
        req["mode"] = json!("enforced");
        req["grace"] = json!("0");
        for bad in ["0", "01", "-1", "315360001"] {
            req["period"] = json!(bad);
            assert!(sign(&h, req.to_string().as_bytes()).is_err());
        }
        req["period"] = json!("86400");
        sign(&h, req.to_string().as_bytes())?;
        Ok(())
    }
}
