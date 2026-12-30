//! Ephemeral synthetic data for the desktop/browser workspace. Independent of
//! the grant protocol. A live local caller controls the session, including reveal.
use crate::{
    Error, Result,
    primitives::{Content, Secret},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const DOMAIN: &str = "envarin/local-preview/1";

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Put {
        id: u32,
        name: String,
        value: String,
        secret: bool,
    },
    Get {
        id: u32,
        reveal: bool,
    },
    Same {
        left: u32,
        right: u32,
    },
    Remove {
        id: u32,
    },
}

struct Entry {
    name: (Content, Secret),
    value: (Content, Secret),
    secret: bool,
}
impl Entry {
    fn value(&self, id: u32) -> Result<Secret> {
        self.value
            .0
            .open(&(DOMAIN, id, self.secret, "value"), &self.value.1)
    }
}

#[derive(Default)]
pub(crate) struct Session(BTreeMap<u32, Entry>);

impl Session {
    pub fn call(&mut self, action: Action) -> Result<Value> {
        match action {
            Action::Put {
                id,
                name,
                value,
                secret,
            } => {
                let name = Zeroizing::new(name);
                let value = Zeroizing::new(value);
                if id == 0
                    || name.is_empty()
                    || name.len() > 128
                    || value.len() > 16384
                    || (self.0.len() >= 1024 && !self.0.contains_key(&id))
                {
                    return Err(Error::Invalid);
                }
                let row = Entry {
                    name: Content::seal(&(DOMAIN, id, secret, "name"), name.as_bytes())?,
                    value: Content::seal(&(DOMAIN, id, secret, "value"), value.as_bytes())?,
                    secret,
                };
                self.0.insert(id, row);
                Ok(json!({}))
            }
            Action::Get { id, reveal } => {
                let row = self.0.get(&id).ok_or(Error::Denied)?;
                let clear = row
                    .name
                    .0
                    .open(&(DOMAIN, id, row.secret, "name"), &row.name.1)?;
                let mut result = json!({"name":std::str::from_utf8(&clear).map_err(|_|Error::Invalid)?,"secret":row.secret});
                if !row.secret || reveal {
                    result["value"] =
                        json!(std::str::from_utf8(&row.value(id)?).map_err(|_| Error::Invalid)?);
                }
                Ok(result)
            }
            Action::Same { left, right } => {
                let read = |id| self.0.get(&id).ok_or(Error::Denied)?.value(id);
                let equal = bool::from(read(left)?.ct_eq(&read(right)?));
                Ok(json!({"equal":equal}))
            }
            Action::Remove { id } => {
                self.0.remove(&id).ok_or(Error::Denied)?;
                Ok(json!({}))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    #[test]
    fn masked_isolated_and_bound() -> Result<()> {
        let mut s = Session::default();
        for id in 1..=2 {
            s.call(Put {
                id,
                name: "KEY".into(),
                value: "fixture".into(),
                secret: true,
            })?;
        }
        let masked = Get {
            id: 1,
            reveal: false,
        };
        assert_eq!(s.call(masked)?, json!({"name":"KEY","secret":true}));
        assert_eq!(
            s.call(Get {
                id: 1,
                reveal: true
            })?["value"],
            "fixture"
        );
        assert_eq!(s.call(Same { left: 1, right: 2 })?["equal"], true);
        assert!(
            Session::default()
                .call(Get {
                    id: 1,
                    reveal: true
                })
                .is_err()
        );
        let other = s.0.remove(&2).unwrap();
        s.0.get_mut(&1).unwrap().value = other.value;
        assert!(
            s.call(Get {
                id: 1,
                reveal: true
            })
            .is_err()
        );
        s.call(Remove { id: 1 })?;
        assert!(
            s.call(Get {
                id: 1,
                reveal: false
            })
            .is_err()
        );
        Ok(())
    }
}
