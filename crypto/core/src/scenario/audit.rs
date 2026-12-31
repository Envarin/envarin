//! Customer-side witness. The API supplies public event fields only. Rebuild
//! every link, including the prefix already retained outside the service.
use super::*;
mod retention;
pub(super) mod review;
#[cfg(unix)]
pub(super) use retention::authorize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const PROFILE: &str = "envarin.poc/audit-v1";
const LIMIT: u64 = 64 * 1024 * 1024;

fn valid(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Invalid) }
}
#[cfg(unix)]
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Denied)
}
use super::unix_seconds as now;
pub(super) fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
pub(super) use super::uuid;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Head {
    height: u64,
    root: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    project: String,
    assignment: String,
    head: Head,
    observed: u64,
    pulse: Option<String>,
    previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    body: Statement,
    signing: PublicKeys,
    encryption: String,
    signature: Signatures,
}

impl Receipt {
    #[cfg(unix)]
    fn issue(h: &project::Holder, body: Statement) -> Result<Self> {
        let signing = h.0.public();
        let encryption = h.1.public();
        let signature =
            h.0.sign(&(PROFILE, "checkpoint", &body, &signing, &encryption))?;
        Ok(Self {
            body,
            signing,
            encryption,
            signature,
        })
    }
    fn check(&self, project: &str, pin: &str) -> Result<()> {
        valid(
            self.body.project == project && fingerprint(&(&self.signing, &self.encryption))? == pin,
        )?;
        check_both(
            &self.signing,
            &(
                PROFILE,
                "checkpoint",
                &self.body,
                &self.signing,
                &self.encryption,
            ),
            &self.signature,
        )
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Default, Serialize)]
struct Recovery {
    covered: bool,
    exercised: bool,
    last_exercise: Option<String>,
    request: Option<String>,
}
impl Recovery {
    fn record(&mut self, action: &str, target: &str) -> Result<()> {
        match action {
            "config-revision" | "recovery-consumed" | "recovery-covered" => {
                self.covered = action == "recovery-covered";
                self.exercised = false;
                self.request = None;
            }
            "recovery-exercise-request" => self.request = Some(target.to_owned()),
            "recovery-replace-request" | "recovery-restore-request" => self.request = None,
            "recovery-exercised" => {
                valid(self.covered && self.request.as_deref() == Some(target))?;
                self.exercised = true;
                self.last_exercise = self.request.take();
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
struct Scan {
    recovery: Recovery,
    lifecycle: retention::History,
    revisions: BTreeMap<(String, u32), String>,
    head: Head,
    sets: BTreeMap<String, (u32, String)>,
    pulse: String,
}

// Frames are fixed-length ASCII tuples. All hashed fields exclude the separator.
#[cfg(test)]
fn scan(project: &str, rows: &[u8], prefix: Option<&Head>) -> Result<Scan> {
    replay(project, rows, prefix, None)
}
fn replay(
    project: &str,
    rows: &[u8],
    prefix: Option<&Head>,
    authority: Option<&str>,
) -> Result<Scan> {
    let mut recovery = Recovery::default();
    let mut lifecycle = retention::History::default();
    let mut head = Head {
        height: 0,
        root: "initial".into(),
    };
    let mut sets = BTreeMap::<String, (u32, String)>::new();
    let mut revisions = BTreeMap::new();
    let mut pulse = String::new();
    valid(uuid(project) && rows.ends_with(b"\n"))?;
    for line in rows[..rows.len() - 1].split(|b| *b == b'\n') {
        valid(line.len() <= 16384)?;
        let fields: Vec<String> = crate::wire::parse(line)?;
        if fields.len() != 14 {
            let root = lifecycle.advance(project, &head, &fields, authority)?;
            head = Head {
                height: head.height + 1,
                root,
            };
            pulse.clear();
            if let Some(old) = prefix
                && head.height == old.height
            {
                valid(head == *old)?;
            }
            continue;
        }
        valid(line.len() <= 2048)?;
        let frame: [String; 14] = fields.try_into().map_err(|_| Error::Invalid)?;
        let [
            stream,
            index,
            parent,
            time,
            actor,
            action,
            target,
            env,
            set,
            version,
            base,
            digest,
            evidence,
            nonce,
        ] = &frame;
        valid(
            frame
                .iter()
                .all(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_graphic() && b != b'|'))
                && stream == project
                && *index == (head.height + 1).to_string()
                && parent == &head.root
                && time.parse::<u64>().is_ok()
                && hex(actor)
                && hex(evidence)
                && uuid(target)
                && (env == "-" || uuid(env))
                && (set == "-" || uuid(set))
                && action
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'.')),
        )?;
        if action == "config-revision" {
            let item = sets.entry(set.clone()).or_insert((0, "initial".into()));
            valid(
                set == target
                    && *base == item.1
                    && *version == (item.0 + 1).to_string()
                    && decode(digest)?.len() == 32,
            )?;
            item.0 += 1;
            item.1 = digest.clone();
            revisions.insert((set.clone(), item.0), digest.clone());
        } else {
            valid(version == "0" && base == "-" && digest == "-")?;
        }
        valid(if action == "witness-pulse" {
            uuid(nonce)
        } else {
            nonce == "-"
        })?;
        pulse.clone_from(nonce);
        let hash = Sha256::digest(format!("{PROFILE}|{}", frame.join("|")).as_bytes());
        head = Head {
            height: head.height + 1,
            root: hash.iter().map(|b| format!("{b:02x}")).collect(),
        };
        recovery.record(action, target)?;
        lifecycle.record(&frame, &head)?;
        if let Some(old) = prefix
            && head.height == old.height
        {
            valid(head == *old)?;
        }
    }
    valid(prefix.is_none_or(|old| old.height > 0 && head.height >= old.height))?;
    lifecycle.complete()?;
    Ok(Scan {
        recovery,
        lifecycle,
        head,
        sets,
        pulse,
        revisions,
    })
}

#[cfg(unix)]
fn load(path: &Path) -> Result<Vec<u8>> {
    let info = io(fs::symlink_metadata(path))?;
    valid(info.is_file() && info.len() <= LIMIT)?;
    let mut data = Vec::new();
    io(io(File::open(path))?.take(LIMIT + 1).read_to_end(&mut data))?;
    valid(data.len() as u64 <= LIMIT)?;
    Ok(data)
}

fn parse(data: &[u8], project: &str, pin: &str) -> Result<(Receipt, Scan)> {
    let split = data
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(Error::Invalid)?;
    let receipt: Receipt = crate::wire::parse(&data[..split])?;
    receipt.check(project, pin)?;
    let history = replay(
        project,
        &data[split + 1..],
        None,
        receipt.body.authority.as_deref(),
    )?;
    valid(
        history.head == receipt.body.head
            && history.pulse != "-"
            && receipt.body.pulse.as_ref() == Some(&history.pulse),
    )?;
    Ok((receipt, history))
}

#[cfg(unix)]
fn save(dir: &Path, path: &Path, receipt: &Receipt, rows: &[u8], replace: bool) -> Result<()> {
    let tmp = dir.join(format!(".audit-{:032x}", u128::from_le_bytes(*random()?)));
    let header = bytes(receipt)?;
    valid((header.len() + 1 + rows.len()) as u64 <= LIMIT)?;
    let mut file = io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp))?;
    let result = (|| {
        io(file.write_all(&header))?;
        io(file.write_all(b"\n"))?;
        io(file.write_all(rows))?;
        io(file.sync_all())?;
        if replace {
            io(fs::rename(&tmp, path))?;
        } else {
            io(fs::hard_link(&tmp, path))?;
        }
        io(io(File::open(dir))?.sync_all())
    })();
    let _ = fs::remove_file(tmp);
    result
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    authority: Option<String>,
    op: String,
    issuer: String,
    api: String,
    client: String,
    project: String,
    head: Head,
    pulse: Option<String>,
}
#[cfg(unix)]
pub(super) fn witness(h: &project::Holder, dir: &Path, label: &str, input: &[u8]) -> Result<Value> {
    let Request {
        mut authority,
        op,
        issuer,
        api,
        client,
        project,
        head,
        pulse,
    } = crate::wire::parse(input)?;
    valid(uuid(&project) && head.height > 0 && hex(&head.root))?;
    let pin = fingerprint(&(h.0.public(), h.1.public()))?;
    if let Some(owner) = &authority {
        valid(owner != &pin && decode(owner)?.len() == 32)?;
    }
    let assignment = fingerprint(&(PROFILE, &issuer, &api, &client, &project, &pin))?;
    let name = format!("audit-{label}-{project}.jsonl");
    let path = dir.join(&name);
    let observed = now()?;
    let mut previous = None;
    let mut rows = Vec::new();
    let mut recovery = None;
    let init = op == "witness_init";
    if init {
        valid(pulse.is_none())?;
    } else {
        let nonce = pulse.as_ref().ok_or(Error::Invalid)?;
        valid(op == "witness_scan" && uuid(nonce))?;
        let data = load(&path)?;
        let old: Receipt = if data.iter().filter(|b| **b == b'\n').count() == 1 {
            let init: Receipt = crate::wire::parse(&data)?;
            init.check(&project, &pin)?;
            valid(init.body.pulse.is_none() && init.body.previous.is_none())?;
            init
        } else {
            parse(&data, &project, &pin)?.0
        };
        valid(
            old.body.assignment == assignment
                && old.body.observed <= observed
                && head.height > old.body.head.height,
        )?;
        if let Some(owner) = &old.body.authority {
            valid(authority.as_ref().is_none_or(|a| a == owner))?;
            authority = Some(owner.clone());
        }
        previous = Some(fingerprint(&old)?);
        rows = load(&dir.join(format!(".feed-{nonce}")))?;
        let verified = replay(&project, &rows, Some(&old.body.head), authority.as_deref())?;
        valid(verified.head == head && verified.pulse == *nonce)?;
        recovery = Some(verified.recovery);
    }
    let receipt = Receipt::issue(
        h,
        Statement {
            project,
            assignment,
            head,
            observed,
            pulse,
            previous,
            authority,
        },
    )?;
    save(dir, &path, &receipt, &rows, !init)?;
    Ok(
        json!({"status":if init {"initialized"}else{"witnessed"},"archive":name,"recovery":recovery,
        "pin":pin,"head":receipt.body.head,"observed":observed,"receipt":fingerprint(&receipt)?}),
    )
}

#[cfg(unix)]
fn age(receipt: &Receipt) -> Result<u64> {
    now()?
        .checked_sub(receipt.body.observed)
        .ok_or(Error::Invalid)
}

#[cfg(unix)]
fn verify(args: &[String]) -> Result<Value> {
    valid(matches!(args.len(), 4 | 6 | 7))?;
    let (project, file, pin) = (&args[0], &args[1], &args[2]);
    let limit = args[3].parse::<u64>().map_err(|_| Error::Invalid)?;
    valid(limit > 0)?;
    let data = load(Path::new(file))?;
    let (receipt, history) = parse(&data, project, pin)?;
    if args.len() >= 6 {
        let other = load(Path::new(&args[4]))?;
        // An independently retained first line suffices as a signed anchor.
        // Never accept the initial, unobserved bootstrap statement as one.
        let old = if other.strip_suffix(b"\n").unwrap_or(&other).contains(&b'\n') {
            let (old, archive) = parse(&other, project, &args[5])?;
            if args.len() == 7 {
                history.lifecycle.check_archive(&args[6], &old, &archive)?;
            }
            old
        } else {
            valid(args.len() == 6)?;
            let detached: Receipt = crate::wire::parse(&other)?;
            detached.check(project, &args[5])?;
            valid(
                detached.body.pulse.as_deref().is_some_and(uuid) && detached.body.head.height > 0,
            )?;
            detached
        };
        // The second archive is a required prefix. A shorter first archive
        // is a rollback even if both signatures are valid.
        let split = data
            .iter()
            .position(|b| *b == b'\n')
            .ok_or(Error::Invalid)?;
        replay(
            project,
            &data[split + 1..],
            Some(&old.body.head),
            receipt.body.authority.as_deref(),
        )?;
    }
    let elapsed = age(&receipt)?;
    Ok(
        json!({"status":if elapsed>limit {"overdue"}else{"verified"},"head":history.head,
        "recovery":history.recovery,"verifiedSegment":args.get(6),"authorizedExpirations":history.lifecycle.expired,"segments":history.lifecycle.segments,
        "coverage":if history.lifecycle.expired==0 {"full"} else {"commitments-only-for-expired"},
        "owner":receipt.body.authority,"ageSeconds":elapsed,"observed":receipt.body.observed,"receipt":fingerprint(&receipt)?}),
    )
}

#[cfg(unix)]
pub fn verify_command(args: &[String]) -> (Value, i32) {
    outcome(verify(args))
}

#[cfg(unix)]
pub fn package_command(args: &[String]) -> (Value, i32) {
    outcome(review::offline(args))
}

#[cfg(unix)]
fn outcome(result: Result<Value>) -> (Value, i32) {
    match result {
        Ok(v) if v["status"] == "verified" => (v, 0),
        Ok(v) => (v, 3),
        Err(Error::Denied) => (json!({"status":"unavailable"}), 1),
        Err(_) => (json!({"status":"integrity-failure"}), 2),
    }
}

/// Optional independent second view for validation and CI refresh. The path
/// and key pin are local policy, never selected by a server response.
#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Guard {
    archive: String,
    pin: String,
    max_age: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    require_recovery: bool,
    #[serde(default)]
    previous: Option<Head>,
}
#[cfg(unix)]
impl Guard {
    pub(crate) fn validate(&self, local: &str) -> Result<()> {
        valid(
            self.previous.is_none()
                && self.pin != local
                && decode(&self.pin)?.len() == 32
                && self.max_age > 0
                && Path::new(&self.archive).is_absolute(),
        )
    }
    pub(crate) fn confirm(
        &mut self,
        project: &str,
        set: &str,
        revision: u32,
        digest: &str,
        history: bool,
    ) -> Result<()> {
        let data = load(Path::new(&self.archive))?;
        let (receipt, view) = parse(&data, project, &self.pin)?;
        valid(age(&receipt)? <= self.max_age)?;
        valid(!self.require_recovery || view.recovery.covered)?;
        if let Some(prefix) = &self.previous {
            let split = data
                .iter()
                .position(|b| *b == b'\n')
                .ok_or(Error::Invalid)?;
            replay(
                project,
                &data[split + 1..],
                Some(prefix),
                receipt.body.authority.as_deref(),
            )?;
        }
        let current = view.sets.get(set).ok_or(Error::Invalid)?;
        valid(
            (history || revision == current.0)
                && view
                    .revisions
                    .get(&(set.to_owned(), revision))
                    .is_some_and(|d| d == digest),
        )?;
        self.previous = Some(view.head);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROJECT: &str = "12345678-1000-4000-8000-000000000001";
    const PULSE: &str = "12345678-1000-4000-8000-000000000002";
    const OTHER: &str = "12345678-1000-4000-8000-000000000003";

    fn row(height: u64, parent: &str, nonce: &str) -> Result<Vec<u8>> {
        let mut line = bytes(&json!([
            PROJECT,
            height.to_string(),
            parent,
            "1234567890123456",
            "a".repeat(64),
            "witness-pulse",
            PROJECT,
            "-",
            "-",
            "0",
            "-",
            "-",
            "b".repeat(64),
            nonce
        ]))?;
        line.push(b'\n');
        Ok(line)
    }
    #[test]
    fn coverage_requires_a_new_event_after_each_publication() -> Result<()> {
        let mut r = Recovery::default();
        r.record("recovery-covered", PROJECT)?;
        r.record("recovery-exercise-request", PULSE)?;
        assert!(r.record("recovery-exercised", OTHER).is_err());
        r.record("recovery-exercised", PULSE)?;
        assert!(r.covered && r.exercised);
        assert!(r.record("recovery-exercised", PULSE).is_err());
        r.record("config-revision", OTHER)?;
        assert!(!r.covered && !r.exercised);
        r.record("recovery-covered", PROJECT)?;
        assert!(r.covered && !r.exercised);
        r.record("recovery-consumed", PROJECT)?;
        assert!(!r.covered);
        Ok(())
    }
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn independently_signed_forks_stale_evidence_and_truncation() -> Result<()> {
        let dir = Temp(
            std::env::temp_dir().join(format!("audit-{:032x}", u128::from_le_bytes(*random()?))),
        );
        io(fs::create_dir(&dir.0))?;
        let first = row(1, "initial", PULSE)?;
        let head = scan(PROJECT, &first, None)?.head;
        let mut next = first.clone();
        next.extend(row(2, &head.root, OTHER)?);
        let mut fork = first.clone();
        fork.extend(row(2, &head.root, PROJECT)?);
        let issue = |name: &str, data: &[u8], delay: u64| -> Result<(String, String)> {
            let signer = project::Holder(DualAuthor::new()?, Device::new()?);
            let history = scan(PROJECT, data, None)?;
            let receipt = Receipt::issue(
                &signer,
                Statement {
                    project: PROJECT.into(),
                    assignment: "test".into(),
                    head: history.head,
                    observed: now()? - delay,
                    pulse: Some(history.pulse),
                    previous: None,
                    authority: None,
                },
            )?;
            let path = dir.0.join(name);
            save(&dir.0, &path, &receipt, data, false)?;
            Ok((
                path.to_string_lossy().into_owned(),
                fingerprint(&(signer.0.public(), signer.1.public()))?,
            ))
        };
        let digest = encode([7u8; 32]);
        let mut projection = bytes(&json!([
            PROJECT,
            "1",
            "initial",
            "1234567890123456",
            "a".repeat(64),
            "config-revision",
            OTHER,
            "-",
            OTHER,
            "1",
            "initial",
            digest,
            "b".repeat(64),
            "-"
        ]))?;
        projection.push(b'\n');
        let parent = scan(PROJECT, &projection, None)?.head.root;
        let mut missing = projection.clone();
        missing.extend(row(2, &parent, PULSE)?);
        let (archive, pin) = issue("missing", &missing, 0)?;
        let mut guard = Guard {
            archive,
            pin,
            max_age: 60,
            previous: None,
            require_recovery: true,
        };
        assert!(guard.confirm(PROJECT, OTHER, 1, &digest, false).is_err());
        assert!(guard.previous.is_none());
        guard.require_recovery = false;
        guard.confirm(PROJECT, OTHER, 1, &digest, false)?;
        projection.extend(bytes(&json!([
            PROJECT,
            "2",
            parent,
            "1234567890123457",
            "a".repeat(64),
            "recovery-covered",
            PROJECT,
            "-",
            "-",
            "0",
            "-",
            "-",
            "b".repeat(64),
            "-"
        ]))?);
        projection.push(b'\n');
        let parent = scan(PROJECT, &projection, None)?.head.root;
        projection.extend(row(3, &parent, PULSE)?);
        let (archive, pin) = issue("covered", &projection, 0)?;
        let mut guard = Guard {
            archive,
            pin,
            max_age: 60,
            previous: None,
            require_recovery: true,
        };
        guard.confirm(PROJECT, OTHER, 1, &digest, false)?;
        assert!(guard.confirm(PROJECT, OTHER, 1, "wrong", false).is_err());

        let (old, key) = issue("old", &first, 500)?;
        let (current, pin) = issue("new", &next, 0)?;
        let (different, second) = issue("different", &fork, 0)?;
        let mut args = vec![PROJECT.into(), old.clone(), key.clone(), "60".into()];
        assert_eq!(verify_command(&args).1, 3);
        args[1] = current.clone();
        args[2] = pin.clone();
        args.extend([old, key]);
        assert_eq!(verify_command(&args).1, 0);
        let original = load(Path::new(&args[4]))?;
        let header = original.split(|b| *b == b'\n').next().unwrap();
        io(fs::write(&args[4], header))?;
        assert_eq!(verify_command(&args).1, 0);
        args[4] = different;
        args[5] = second;
        assert_eq!(verify_command(&args).1, 2);
        let data = load(Path::new(&current))?;
        assert!(parse(&data, OTHER, &pin).is_err());
        assert!(parse(&data[..data.len() - 1], PROJECT, &pin).is_err());
        assert!(scan(PROJECT, &first, Some(&scan(PROJECT, &next, None)?.head)).is_err());
        Ok(())
    }

    #[test]
    fn malformed_fields_and_reordered_rows_cannot_advance_a_prefix() -> Result<()> {
        let first = row(1, "initial", PULSE)?;
        let root = scan(PROJECT, &first, None)?.head;
        for bad in [
            row(3, &root.root, OTHER)?,
            row(2, "wrong", OTHER)?,
            row(2, &root.root, "a|b")?,
            first.clone(),
        ] {
            let mut rows = first.clone();
            rows.extend(bad);
            assert!(scan(PROJECT, &rows, Some(&root)).is_err());
        }
        assert!(scan(PROJECT, &row(1, "initial", OTHER)?, Some(&root)).is_err());
        Ok(())
    }
}
