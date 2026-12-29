//! Separate bounded binary pipe for customer-operated recovery. No database
//! credentials or configuration keys are part of the backup device protocol.
use super::*;
mod threshold;

const DOMAIN: &str = "envarin.poc/backup-v1";
const CLEAR_LIMIT: u64 = 32 * 1024 * 1024;
const SEALED_LIMIT: u64 = 45 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    profile: String,
    deployment: String,
    parent: String,
    signing: PublicKeys,
    encryption: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    header: Header,
    wrapped: Envelope,
    content: Content,
    signature: Signatures,
}

impl Package {
    fn seal(h: &project::Holder, deployment: &str, parent: &str, clear: &[u8]) -> Result<Vec<u8>> {
        let header = Header {
            profile: DOMAIN.into(),
            deployment: deployment.into(),
            parent: parent.into(),
            signing: h.0.public(),
            encryption: h.1.public(),
        };
        let (content, key) = Content::seal(&header, clear)?;
        let wrapped = wrap(&header.encryption, &header, &key)?;
        let signature =
            h.0.sign(&(DOMAIN, &header, &wrapped, fingerprint(&content)?))?;
        bytes(&Self {
            header,
            wrapped,
            content,
            signature,
        })
    }

    fn verify(raw: &[u8], deployment: &str, parent: &str, pin: &str) -> Result<Self> {
        // Canonical round trip also rejects duplicate or unknown fields. Only
        // ciphertext can exceed the normal 512 KiB control-message boundary.
        let doc: Self = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        let h = &doc.header;
        if h.profile != DOMAIN
            || h.deployment != deployment
            || h.parent != parent
            || fingerprint(&(&h.signing, &h.encryption))? != pin
            || bytes(&doc)? != raw
        {
            return Err(Error::Invalid);
        }
        check_both(
            &h.signing,
            &(DOMAIN, h, &doc.wrapped, fingerprint(&doc.content)?),
            &doc.signature,
        )?;
        Ok(doc)
    }

    fn open(&self, h: &project::Holder) -> Result<Secret> {
        let key = h.1.open(&self.wrapped, &self.header)?;
        self.content.open(&self.header, &key)
    }
}

fn read_payload(input: &mut impl BufRead, limit: u64) -> Result<Secret> {
    let mut payload = Zeroizing::new(Vec::new());
    io(input.take(limit + 1).read_to_end(&mut payload))?;
    if payload.is_empty() || payload.len() as u64 > limit {
        return Err(Error::Invalid);
    }
    Ok(payload)
}

/// Verify publicly, or unlock the dedicated local member vault for one
/// operation. The password line is consumed before any binary input.
pub fn run(args: &[String], input: &mut impl BufRead, output: &mut impl Write) -> Result<()> {
    let [op, deployment, parent, pin, rest @ ..] = args else {
        return Err(Error::Invalid);
    };
    if !audit::uuid(deployment) || !(parent == "initial" || audit::hex(parent)) {
        return Err(Error::Invalid);
    }
    if matches!(op.as_str(), "v2-verify" | "v2-expire" | "v2-transition") && rest.is_empty() {
        return threshold::run(args, None, input, output);
    }
    if op == "verify" && rest.is_empty() {
        Package::verify(&read_payload(input, SEALED_LIMIT)?, deployment, parent, pin)?;
        return Ok(());
    }
    let [dir, label] = rest else {
        return Err(Error::Invalid);
    };
    let session = Session::open(
        "member",
        &["project".into(), dir.clone(), label.clone()],
        input,
    )?;
    let guard = io(File::open(&session.dir))?;
    guard.try_lock_shared().map_err(|_| Error::Denied)?;
    let h = session.project.ok_or(Error::Denied)?;
    if fingerprint(&directory(&session.dir, session.role)?)? != session.checkpoint
        || fingerprint(&(h.0.public(), h.1.public()))? != *pin
    {
        return Err(Error::Denied);
    }
    if op.starts_with("v2-") {
        return threshold::run(args, Some(&h), input, output);
    }
    match op.as_str() {
        "seal" => io(output.write_all(&Package::seal(
            &h,
            deployment,
            parent,
            &read_payload(input, CLEAR_LIMIT)?,
        )?)),
        "open" => {
            let doc =
                Package::verify(&read_payload(input, SEALED_LIMIT)?, deployment, parent, pin)?;
            io(output.write_all(&doc.open(&h)?))
        }
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_binds_database_recipient_parent_and_both_signatures() -> Result<()> {
        let h = project::Holder(DualAuthor::new()?, Device::new()?);
        let other = project::Holder(DualAuthor::new()?, Device::new()?);
        let pin = fingerprint(&(h.0.public(), h.1.public()))?;
        let data = b"synthetic-database-row";
        let raw = Package::seal(&h, "installation", "initial", data)?;
        assert!(!raw.windows(data.len()).any(|w| w == data));
        let doc = Package::verify(&raw, "installation", "initial", &pin)?;
        assert_eq!(&**doc.open(&h)?, data);
        assert!(doc.open(&other).is_err());
        assert!(Package::verify(&raw, "other", "initial", &pin).is_err());
        assert!(Package::verify(&raw, "installation", "different", &pin).is_err());
        assert!(Package::verify(&raw, "installation", "initial", "wrong").is_err());
        for field in ["ed25519", "ml_dsa_65"] {
            let mut damaged: Package = serde_json::from_slice(&raw).unwrap();
            let signature = if field == "ed25519" {
                &mut damaged.signature.ed25519
            } else {
                &mut damaged.signature.ml_dsa_65
            };
            let mut binary = decode(signature)?;
            binary[0] ^= 1;
            *signature = encode(binary);
            assert!(Package::verify(&bytes(&damaged)?, "installation", "initial", &pin).is_err());
        }
        let mut damaged = doc;
        damaged.wrapped.ciphertext.push('A');
        assert!(Package::verify(&bytes(&damaged)?, "installation", "initial", &pin).is_err());
        Ok(())
    }

    #[test]
    fn backup_pipe_is_bounded_and_fail_closed() {
        assert!(read_payload(&mut &b""[..], 3).is_err());
        assert!(read_payload(&mut &b"1234"[..], 3).is_err());
        assert!(read_payload(&mut &b"123"[..], 3).is_ok());
    }
}
