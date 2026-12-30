//! Portable owner review. A signed export attests to the exact snapshot the
//! device reviewed. Only the separate customer receipt witnesses a prefix.
use super::*;

const FORMAT: &str = "envarin.poc/audit-package-v1";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::scenario) enum Request {
    Append {
        reset: bool,
        chunk: String,
    },
    Archive {
        project: String,
        pin: String,
    },
    Inspect {
        project: String,
        head: Head,
        previous: Option<Head>,
        receipt: Option<String>,
        pin: Option<String>,
        export: bool,
    },
    Open {
        project: String,
        pin: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    project: String,
    head: Head,
    exported: u64,
    sha256: String,
    witness: Option<Receipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    body: Manifest,
    signing: PublicKeys,
    encryption: String,
    signature: Signatures,
}

fn digest(rows: &[u8]) -> String {
    Sha256::digest(rows)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn coverage(
    receipt: &Receipt,
    project: &str,
    owner: &str,
    pin: &str,
    rows: &[u8],
    at: u64,
) -> Result<Value> {
    valid(owner != pin)?;
    receipt.check(project, pin)?;
    let b = &receipt.body;
    valid(
        b.previous.is_some()
            && b.observed <= at
            && b.authority.as_deref().is_none_or(|a| a == owner),
    )?;
    let index = usize::try_from(b.head.height.checked_sub(1).ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    let pulse: [String; 14] = crate::wire::parse(
        rows.split(|c| *c == b'\n')
            .nth(index)
            .ok_or(Error::Invalid)?,
    )?;
    valid(pulse[5] == "witness-pulse" && b.pulse.as_ref() == Some(&pulse[13]))?;
    Ok(
        json!({"height":b.head.height,"observed":b.observed,"reader":pulse[6],"pin":pin,
        "receipt":serde_json::to_string(receipt).map_err(|_|Error::Invalid)?}),
    )
}

pub(in crate::scenario) fn process(
    h: &project::Holder,
    buffer: &mut Vec<u8>,
    request: Request,
) -> Result<Value> {
    if let Request::Append { reset, chunk } = request {
        if reset {
            buffer.clear();
        }
        if !chunk.is_ascii() || buffer.len() + chunk.len() > LIMIT as usize {
            buffer.clear();
            return Err(Error::Invalid);
        }
        buffer.extend_from_slice(chunk.as_bytes());
        return Ok(json!({}));
    }
    let bytes = std::mem::take(buffer);
    let owner = fingerprint(&(h.0.public(), h.1.public()))?;
    let now = now()?;
    let (project, head, previous, receipt, pin, export) = match request {
        Request::Append { .. } => return Err(Error::Invalid),
        Request::Archive { project, pin } => {
            let (r, _) = parse(&bytes, &project, &pin)?;
            let offset = bytes
                .iter()
                .position(|b| *b == b'\n')
                .ok_or(Error::Invalid)?;
            return coverage(&r, &project, &owner, &pin, &bytes[offset + 1..], now);
        }
        Request::Inspect {
            project,
            head,
            previous,
            receipt,
            pin,
            export,
        } => {
            let r = receipt
                .map(|s| crate::wire::parse::<Receipt>(s.as_bytes()))
                .transpose()?;
            (project, head, previous, r, pin, export)
        }
        Request::Open { project, pin } => return open(&bytes, &project, &owner, pin.as_deref()),
    };
    let rows = bytes.as_slice();
    let mut result = inspect(
        &project,
        &owner,
        rows,
        &head,
        previous.as_ref(),
        receipt.as_ref(),
        pin.as_deref(),
        now,
    )?;
    if export {
        let body = Manifest {
            format: FORMAT.into(),
            project,
            head,
            exported: now,
            sha256: digest(rows),
            witness: receipt,
        };
        let signing = h.0.public();
        let encryption = h.1.public();
        let signature = h.0.sign(&(FORMAT, &body, &signing, &encryption))?;
        let header = serde_json::to_string(&Package {
            body,
            signing,
            encryption,
            signature,
        })
        .map_err(|_| Error::Invalid)?;
        valid(header.len() + 1 + rows.len() <= LIMIT as usize)?;
        result["header"] = Value::String(header);
    }
    Ok(result)
}

fn open(bytes: &[u8], project: &str, owner: &str, pin: Option<&str>) -> Result<Value> {
    let now = now()?;
    let i = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(Error::Invalid)?;
    valid(i <= 65536)?;
    let p: Package = crate::wire::parse(&bytes[..i])?;
    let rows = &bytes[i + 1..];
    valid(
        serde_json::to_vec(&p).map_err(|_| Error::Invalid)? == bytes[..i]
            && p.body.format == FORMAT
            && p.body.project == project
            && p.body.exported <= now
            && fingerprint(&(&p.signing, &p.encryption))? == owner
            && p.body.sha256 == digest(rows),
    )?;
    check_both(
        &p.signing,
        &(FORMAT, &p.body, &p.signing, &p.encryption),
        &p.signature,
    )?;

    inspect(
        project,
        owner,
        rows,
        &p.body.head,
        None,
        p.body.witness.as_ref(),
        pin,
        p.body.exported,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect(
    project: &str,
    owner: &str,
    rows: &[u8],
    head: &Head,
    previous: Option<&Head>,
    receipt: Option<&Receipt>,
    pin: Option<&str>,
    at: u64,
) -> Result<Value> {
    // Never use the service's reported cursor as an independent checkpoint.
    let prefix = receipt.map(|r| &r.body.head);
    let scan = replay(project, rows, prefix, Some(owner))?;
    valid(scan.head == *head)?;
    if let Some(old) = previous
        && old != head
        && Some(old) != prefix
    {
        replay(project, rows, Some(old), Some(owner))?;
    }
    let witness = match (receipt, pin) {
        (Some(r), Some(pin)) => coverage(r, project, owner, pin, rows, at)?,
        (None, None) => Value::Null,
        _ => return Err(Error::Invalid),
    };
    Ok(
        json!({"project":project,"owner":owner,"head":head,"witness":witness,"observed":at,"expired":scan.lifecycle.expired,
        "policies":scan.lifecycle.summary()}),
    )
}

#[cfg(unix)]
pub(super) fn offline(args: &[String]) -> Result<Value> {
    valid(matches!(args.len(), 3 | 4))?;
    let data = load(Path::new(&args[1]))?;
    let report = open(&data, &args[0], &args[2], args.get(3).map(String::as_str))?;
    Ok(
        json!({"status":"verified","head":report["head"],"exported":report["observed"],
        "expired":report["expired"],"witnessed":report["witness"]["height"].as_u64().unwrap_or(0),
        "witness_observed":report["witness"]["observed"]}),
    )
}
