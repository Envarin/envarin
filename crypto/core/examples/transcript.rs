//! Emit one synthetic public transcript. No secret material or live inputs.
use envarin_core::{Peer, Result, dispatch};
use serde_json::{Value, json};
fn request(peer: &Peer, body: Value) -> Result<Value> {
    let reply = dispatch(peer, &body.to_string())?;
    Ok(serde_json::from_str(&reply).expect("engine reply"))
}
fn main() -> Result<()> {
    let sender = Peer::new()?;
    let receiver = Peer::new()?;
    let source = request(&sender, json!({"op":"enroll"}))?;
    let target = request(&receiver, json!({"op":"enroll"}))?;
    let publication = request(
        &sender,
        json!({"op":"publish","pin":target["pin"],"target":target["enrollment"]}),
    )?;
    request(
        &receiver,
        json!({"op":"consume","pin":source["pin"],"source":source["enrollment"],
        "store":publication["store"],"receipt":publication["receipt"]}),
    )?;
    let transcript = json!({"source":source["enrollment"],"target":target["enrollment"],"store":publication["store"],
        "receipt":publication["receipt"]});
    println!("{}", serde_json::to_string_pretty(&transcript).unwrap());
    Ok(())
}
