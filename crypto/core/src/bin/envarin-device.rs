//! Local synthetic participant. The Unix vault can reopen encrypted lab keys.
#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::io::Result<()> {
    use envarin_core::scenario::Participant;
    use std::io::{self, BufRead, Write};
    let mut args = std::env::args().skip(1);
    let kind = args.next().unwrap_or_default();
    #[cfg(unix)]
    if kind == "backup" {
        if envarin_core::scenario::vault::backup::run(
            &args.collect::<Vec<_>>(),
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        )
        .is_err()
        {
            eprintln!("Backup verification or vault operation failed.");
            std::process::exit(2);
        }
        return Ok(());
    }
    #[cfg(unix)]
    if matches!(kind.as_str(), "audit-verify" | "audit-package") {
        use envarin_core::scenario::audit;
        let command = if kind == "audit-package" {
            audit::package_command
        } else {
            audit::verify_command
        };
        let (output, code) = command(&args.collect::<Vec<_>>());
        println!("{output}");
        std::process::exit(code);
    }
    let role = args.next().unwrap_or_default();
    #[cfg(unix)]
    if kind == "save-export" {
        return save_export(std::path::Path::new(&role));
    }
    let mut input = io::stdin().lock();
    let mut peer: Box<Handler> = match kind.as_str() {
        #[cfg(unix)]
        "incident-verify" => Box::new(envarin_core::scenario::vault::incident::verify),
        #[cfg(unix)]
        "schema" => Box::new(envarin_core::scenario::schema_diff),
        #[cfg(unix)]
        "vault" => {
            let mut session = envarin_core::scenario::vault::Session::open(
                &role,
                &args.collect::<Vec<_>>(),
                &mut input,
            );
            Box::new(move |data| {
                session
                    .as_mut()
                    .map_err(|_| envarin_core::Error::Denied)?
                    .request(data)
            })
        }
        "standby" => {
            let mut participant = envarin_core::scenario::standby::Standby::new(&role)
                .map_err(|_| io::Error::other("invalid standby role"))?;
            Box::new(move |input| participant.request(input))
        }
        "quorum" => {
            let mut participant = envarin_core::scenario::quorum::Quorum::new(&role)
                .map_err(|_| io::Error::other("invalid custodian"))?;
            Box::new(move |input| participant.request(input))
        }
        "storage" => {
            // Keyless storage process. It may return any bytes in this test.
            let mut store = std::collections::BTreeMap::new();
            Box::new(move |input| storage(&mut store, input))
        }
        _ => {
            let mut device = Participant::new(&kind, &role)
                .map_err(|_| io::Error::other("invalid participant"))?;
            Box::new(move |input| device.request(input))
        }
    };
    let mut output = io::stdout().lock();
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    loop {
        use io::Read;
        zeroize::Zeroize::zeroize(&mut *buf);
        let size = (&mut input).take(524_289).read_until(b'\n', &mut buf)?;
        if size == 0 || size > 524_288 {
            break;
        }
        let reply = match peer(&buf) {
            Ok(data) => serde_json::json!({"ok":data}),
            Err(_) => serde_json::json!({"rejected":true}),
        };
        writeln!(output, "{reply}")?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
type Handler = dyn FnMut(&[u8]) -> envarin_core::Result<serde_json::Value>;

#[cfg(not(target_arch = "wasm32"))]
fn storage(
    store: &mut std::collections::BTreeMap<String, serde_json::Value>,
    input: &[u8],
) -> envarin_core::Result<serde_json::Value> {
    use envarin_core::Error;
    use serde_json::Value;
    let req: Value = serde_json::from_slice(input).map_err(|_| Error::Invalid)?;
    let key = req["key"].as_str().ok_or(Error::Invalid)?;
    match req["op"].as_str() {
        Some("put") if req["object"].is_object() => {
            store.insert(key.into(), req["object"].clone());
            Ok(Value::Bool(true))
        }
        Some("get") => store.get(key).cloned().ok_or(Error::Invalid),
        _ => Err(Error::Invalid),
    }
}

// Publish a fully rendered export without ever replacing an existing path.
// The private temporary file and destination are on the same filesystem.
#[cfg(unix)]
fn save_export(destination: &std::path::Path) -> std::io::Result<()> {
    use std::{
        fs,
        io::{self, Read, Write},
        os::unix::fs::OpenOptionsExt,
    };
    use zeroize::Zeroizing;
    let mut input = Zeroizing::new(Vec::new());
    io::stdin().take(1024 * 1024).read_to_end(&mut input)?;
    let data = Zeroizing::new(serde_json::from_slice::<String>(&input)?);
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("entropy"))?;
    let tmp = destination.with_file_name(format!(".envarin-{:032x}", u128::from_le_bytes(nonce)));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        fs::hard_link(&tmp, destination)
    })();
    fs::remove_file(tmp)?;
    result
}
