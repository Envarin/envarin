//! Reject ambiguous map keys before converting JSON to any typed request.
//! serde's maps normally allow a later duplicate to replace an earlier value.
use crate::{Error, Result};
use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;

struct Unique;
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(Unique)
    }
}
impl<'de> Visitor<'de> for Unique {
    type Value = Self;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("integer-only JSON with unique keys")
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self, A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(de::Error::custom("duplicate key"));
            }
            map.next_value::<Unique>()?;
        }
        Ok(self)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self, A::Error> {
        while seq.next_element::<Unique>()?.is_some() {}
        Ok(self)
    }
}
pub(crate) fn parse<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    if input.len() > 512 * 1024 {
        return Err(Error::Invalid);
    }
    serde_json::from_slice::<Unique>(input).map_err(|_| Error::Invalid)?;
    serde_json::from_slice(input).map_err(|_| Error::Invalid)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    #[test]
    fn ambiguous_json_and_unsupported_operations_fail_closed() {
        for invalid in [
            br#"{"directory":{"owner":"a","\u006fwner":"b"}}"#.as_slice(),
            br#"[{"i":1,"i":2}]"#,
            br#"{"n":1.0}"#,
            br#"{"n":-1}"#,
            br#"{}{}"#,
        ] {
            assert!(parse::<Value>(invalid).is_err());
        }
        assert!(parse::<Value>(&vec![b' '; 524289]).is_err());
        let peer = crate::Peer::new().unwrap();
        for input in [
            r#"{"op":"enroll","suite":"unknown"}"#,
            r#"{"op":"enroll","op":"enroll"}"#,
            r#"{"op":"other"}"#,
        ] {
            assert_eq!(crate::dispatch(&peer, input), Err(Error::Invalid));
        }
    }
}
