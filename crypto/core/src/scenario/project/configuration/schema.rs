//! Schema files, names, constraints and their revisions stay in the owner document.
//! Only stable issue codes, layer names and one-based rule positions leave this module.
use super::*;
use std::collections::BTreeSet;

pub(super) type Layers = BTreeMap<String, Installed>;

#[derive(Deserialize, Serialize)]
pub(super) struct Installed {
    pub revision: u32,
    pub contract: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Contract {
    schema_version: u32,
    application: String,
    #[serde(default)]
    strict: bool,
    variables: BTreeMap<String, Rule>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Type {
    String,
    Integer,
    Boolean,
    Enum,
    Port,
    Ip,
    Json,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rule {
    #[serde(rename = "type")]
    kind: Option<Type>,
    required: Option<bool>,
    secret: Option<bool>,
    minimum: Option<Bound>,
    maximum: Option<Bound>,
    non_blank: Option<bool>,
    length_unit: Option<String>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    values: Option<BTreeSet<String>>,
    default: Option<Value>,
}

// The wire protocol only accepts unsigned JSON numbers. Negative integer
// bounds and defaults travel as decimal strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum Bound {
    Number(i64),
    Text(String),
}
impl Bound {
    fn number(self) -> Option<i64> {
        match self {
            Self::Number(n) => Some(n),
            Self::Text(s) => s.parse().ok(),
        }
    }
}

type Code = &'static str;
type Check<T> = std::result::Result<T, Code>;

#[derive(Default)]
struct Lengths {
    min: usize,
    max: Option<usize>,
}

// Java String.isBlank uses Character.isWhitespace, which excludes nonbreaking spaces.
fn java_blank(value: &str) -> bool {
    value.chars().all(|c| {
        matches!(c, '\u{9}'..='\u{d}' | '\u{1c}'..=' ' | '\u{1680}' |
        '\u{2000}'..='\u{2006}' | '\u{2008}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
        '\u{205f}' | '\u{3000}')
    })
}

#[derive(Default)]
struct Effective {
    kind: Option<Type>,
    required: bool,
    secret: bool,
    min: Option<i64>,
    max: Option<i64>,
    non_blank: bool,
    scalars: Lengths,
    utf16: Lengths,
    choices: Option<BTreeSet<String>>,
    default: Option<String>,
    // Layer responsible for the effective condition, for value diagnostics.
    sources: BTreeMap<Code, Code>,
}
impl Effective {
    fn merge(&mut self, rule: Rule, layer: Code) -> Check<()> {
        if let Some(kind) = rule.kind {
            if self.kind.is_some_and(|k| k != kind) {
                return Err("type-conflict");
            }
            self.kind = Some(kind);
            self.sources.entry("type").or_insert(layer);
        }
        let kind = self.kind.ok_or("missing-type")?;
        for (field, current, flag) in [
            ("required", &mut self.required, rule.required),
            ("secret", &mut self.secret, rule.secret),
            ("nonBlank", &mut self.non_blank, rule.non_blank),
        ] {
            if flag == Some(false) && *current {
                return Err("downgrade");
            }
            if flag == Some(true) {
                *current = true;
                self.sources.entry(field).or_insert(layer);
            }
        }
        if rule.minimum.is_some() || rule.maximum.is_some() {
            if !matches!(kind, Type::Integer | Type::Port) {
                return Err("invalid-bound");
            }
            if let Some(min) = rule.minimum {
                let n = min.number().ok_or("invalid-bound")?;
                if self.min.is_none_or(|old| n > old) {
                    self.min = Some(n);
                    self.sources.insert("minimum", layer);
                }
            }
            if let Some(max) = rule.maximum {
                let n = max.number().ok_or("invalid-bound")?;
                if self.max.is_none_or(|old| n < old) {
                    self.max = Some(n);
                    self.sources.insert("maximum", layer);
                }
            }
            let (lo, hi) = if kind == Type::Port {
                (1, 65535)
            } else {
                (i64::MIN, i64::MAX)
            };
            if self.min.unwrap_or(lo).max(lo) > self.max.unwrap_or(hi).min(hi) {
                return Err("empty-range");
            }
        }
        if rule.min_length.is_some()
            || rule.max_length.is_some()
            || rule.non_blank.is_some()
            || rule.length_unit.is_some()
        {
            if kind != Type::String {
                return Err("invalid-length");
            }
            let (limits, minimum, maximum) = match rule.length_unit.as_deref() {
                None | Some("scalar") => (&mut self.scalars, "minLength", "maxLength"),
                Some("utf16") => (&mut self.utf16, "minUtf16Length", "maxUtf16Length"),
                _ => return Err("invalid-length"),
            };
            if let Some(n) = rule.min_length
                && n > limits.min
            {
                limits.min = n;
                self.sources.insert(minimum, layer);
            }
            if let Some(n) = rule.max_length
                && limits.max.is_none_or(|old| n < old)
            {
                limits.max = Some(n);
                self.sources.insert(maximum, layer);
            }
            // Each Unicode scalar consumes one or two Java UTF-16 code units.
            let min = self
                .scalars
                .min
                .max(self.utf16.min.div_ceil(2))
                .max(usize::from(self.non_blank));
            if self.scalars.max.is_some_and(|n| n < min)
                || self
                    .utf16
                    .max
                    .is_some_and(|n| n < min || n < self.utf16.min)
            {
                return Err("empty-length");
            }
        }
        if let Some(mut choices) = rule.values {
            if kind != Type::Enum || choices.iter().any(|s| s.contains('\0')) {
                return Err("invalid-enum");
            }
            if let Some(old) = &self.choices {
                choices.retain(|v| old.contains(v));
            }
            if choices.is_empty() {
                return Err("empty-enum");
            }
            if self.choices.as_ref() != Some(&choices) {
                self.choices = Some(choices);
                self.sources.insert("values", layer);
            }
        }
        if kind == Type::Enum && self.choices.is_none() {
            return Err("missing-enum");
        }
        if let Some(value) = rule.default {
            if layer != "repository" {
                return Err("administrative-default");
            }
            self.default = Some(match value {
                Value::String(s) => s,
                Value::Number(_) if matches!(kind, Type::Integer | Type::Port) => value.to_string(),
                Value::Bool(_) if kind == Type::Boolean => value.to_string(),
                _ => return Err("invalid-default"),
            });
        }
        if let Some(value) = &self.default {
            if self.secret {
                return Err("secret-default");
            }
            if value.contains('\0') || self.validate(value).is_err() {
                return Err("invalid-default");
            }
        }
        Ok(())
    }

    fn validate(&self, value: &str) -> Check<()> {
        match self.kind.ok_or("type")? {
            Type::Integer | Type::Port => {
                let n = value.parse::<i64>().map_err(|_| "type")?;
                if self.kind == Some(Type::Port) && !(1..=65535).contains(&n) {
                    return Err("type");
                }
                if self.min.is_some_and(|lo| n < lo) {
                    return Err("minimum");
                }
                if self.max.is_some_and(|hi| n > hi) {
                    return Err("maximum");
                }
            }
            Type::Boolean if !matches!(value, "true" | "false") => return Err("type"),
            Type::Enum
                if !self
                    .choices
                    .as_ref()
                    .is_some_and(|opts| opts.contains(value)) =>
            {
                return Err("values");
            }
            Type::String => {
                let n = value.chars().count();
                if n < self.scalars.min {
                    return Err("minLength");
                }
                if self.scalars.max.is_some_and(|max| n > max) {
                    return Err("maxLength");
                }
                let units = value.encode_utf16().count();
                if units < self.utf16.min {
                    return Err("minUtf16Length");
                }
                if self.utf16.max.is_some_and(|max| units > max) {
                    return Err("maxUtf16Length");
                }
                if self.non_blank && java_blank(value) {
                    return Err("nonBlank");
                }
            }
            Type::Ip if value.parse::<std::net::IpAddr>().is_err() => return Err("type"),
            Type::Json if serde_json::from_str::<Value>(value).is_err() => return Err("type"),
            _ => {}
        }
        Ok(())
    }
}

#[derive(Default)]
struct Policy {
    versions: BTreeMap<Code, u32>,
    rules: BTreeMap<String, Effective>,
    strict: bool,
}

fn issue(layer: Code, index: usize, code: Code) -> Value {
    json!({"layer":layer,"rule":index,"code":code})
}
fn blocked(issue: Value) -> Value {
    json!({"ready":false,"status":"blocked","issues":[issue]})
}
impl Document {
    fn policy(&self, env: &str) -> std::result::Result<Policy, Value> {
        let mut policy = Policy::default();
        let mut app = None;
        for (key, layer) in [
            ("repository", "repository"),
            ("project", "project"),
            (env, "environment"),
        ] {
            let Some(installed) = self.schemas.get(key) else {
                continue;
            };
            let bad = || issue(layer, 0, "invalid-contract");
            let spec: Contract =
                serde_json::from_value(installed.contract.clone()).map_err(|_| bad())?;
            if spec.schema_version != 1
                || spec.application.trim().is_empty()
                || spec.application.len() > 128
                || spec.variables.is_empty() && (!spec.strict || policy.rules.is_empty())
                || spec.variables.len() > 256
                || spec.strict && layer != "environment"
            {
                return Err(bad());
            }
            if app.as_ref().is_some_and(|s| s != &spec.application) {
                return Err(issue(layer, 0, "application-conflict"));
            }
            app = Some(spec.application);
            policy.strict |= spec.strict;
            policy.versions.insert(layer, installed.revision);
            for (i, (name, rule)) in spec.variables.into_iter().enumerate() {
                if !references::valid_name(&name) {
                    return Err(issue(layer, i + 1, "invalid-name"));
                }
                policy
                    .rules
                    .entry(name)
                    .or_default()
                    .merge(rule, layer)
                    .map_err(|code| issue(layer, i + 1, code))?;
            }
            if policy.rules.len() > 256 {
                return Err(bad());
            }
        }
        Ok(policy)
    }

    // Always check the full effective owner view. Project to a recipient only
    // afterwards. Exclusions, unset secrets and explicit empty values win over defaults.
    fn assess(&self, env: &str) -> (Value, Vec<Value>) {
        let policy = match self.policy(env) {
            Ok(p) => p,
            Err(e) => return (blocked(e), vec![]),
        };
        let view = self.view(env, None);
        let Some(rows) = view["entries"].as_array() else {
            return (blocked(issue("deployment", 0, "invalid-view")), vec![]);
        };
        let mut defaults = Vec::new();
        let mut issues = Vec::new();
        for (index, (name, rule)) in policy.rules.iter().enumerate() {
            let row = rows.iter().find(|r| r["name"] == *name);
            let failure = match row {
                Some(r) if rule.secret && r["kind"] != "secret" => Some("secret"),
                Some(r) if r["value"].is_string() => {
                    r["value"].as_str().and_then(|v| rule.validate(v).err())
                }
                None if rule.default.is_some() => {
                    defaults.push(json!({"name":name,"kind":"config","value":rule.default,"origin":"default"}));
                    None
                }
                _ if rule.required => Some("required"),
                _ => None,
            };
            if let Some(code) = failure {
                issues.push(issue(rule.sources[code], index + 1, code));
            }
        }
        let configured = !policy.versions.is_empty();
        let empty = defaults.is_empty() && !rows.iter().any(|r| r["value"].is_string());
        if empty {
            issues.push(issue("deployment", 0, "empty"))
        }
        if rows
            .iter()
            .any(|r| r["value"].as_str().is_some_and(|s| s.contains('\0')))
        {
            issues.push(issue("deployment", 0, "invalid-value"))
        }
        let status = if !issues.is_empty() {
            "blocked"
        } else if configured {
            "validated"
        } else {
            "unconfigured"
        };
        (
            json!({"ready":issues.is_empty(),"status":status,"layers":policy.versions,"strict":policy.strict,"issues":issues}),
            defaults,
        )
    }

    pub(super) fn ready_view(&self, env: &str) -> Result<(Value, String)> {
        let (report, defaults) = self.assess(env);
        ensure(report["ready"] == true)?;
        let mut view = self.view(env, Some("config.read,secret.read"));
        view["entries"]
            .as_array_mut()
            .ok_or(Error::Invalid)?
            .extend(defaults);
        Ok((
            view,
            report["status"].as_str().ok_or(Error::Invalid)?.to_owned(),
        ))
    }

    pub(super) fn readiness(&self, env: &str) -> Value {
        self.assess(env).0
    }

    pub(super) fn publication_error(&self, environments: BTreeSet<&str>) -> Option<Value> {
        if self.schemas.is_empty() {
            return None;
        }
        for env in environments {
            let result = self.readiness(env);
            if result.get("layers").is_none()
                || result["strict"] == true && result["ready"] != true
                || result["issues"]
                    .as_array()?
                    .iter()
                    .any(|e| e["code"] == "secret")
            {
                return Some(result);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn doc(rule: Value) -> Document {
        let mut d = Document {
            title: "app".into(),
            entries: BTreeMap::new(),
            links: BTreeMap::new(),
            defaults: BTreeMap::new(),
            schemas: BTreeMap::new(),
        };
        install(&mut d, "repository", rule);
        d
    }
    fn install(d: &mut Document, layer: &str, rule: Value) {
        d.schemas.insert(layer.into(),Installed{revision:1,contract:json!({"schemaVersion":1,"application":"fixture","variables":{"PRIVATE_KEY":rule}})});
    }
    fn set(d: &mut Document, kind: Kind, value: &str) {
        d.entries.insert(
            "id".into(),
            Entry {
                kind,
                name: "PRIVATE_KEY".into(),
                base: Some(value.into()),
                environments: BTreeMap::new(),
            },
        );
    }
    #[test]
    fn typed_values_and_opaque_errors() {
        for (rule, good, bad) in [
            (
                json!({"type":"integer","minimum":"-5","maximum":200}),
                "-4",
                "-6",
            ),
            (json!({"type":"port"}), "65535", "65536"),
            (json!({"type":"ip"}), "::1", "10.0.0.256"),
            (json!({"type":"boolean"}), "false", "yes"),
            (json!({"type":"json"}), "[1,2]", "[["),
            (json!({"type":"string","maxLength":1}), "ä", "ää"),
            (
                json!({"type":"enum","values":["WARN","ERROR"]}),
                "WARN",
                "warn",
            ),
        ] {
            let mut d = doc(rule);
            set(&mut d, Kind::Config, good);
            assert_eq!(d.readiness("prod")["status"], "validated");
            set(&mut d, Kind::Config, bad);
            let failure = d.readiness("prod");
            assert_eq!(failure["ready"], false);
            assert!(!failure.to_string().contains("PRIVATE_KEY"));
            assert!(!failure.to_string().contains(bad));
            assert!(d.ready_view("prod").is_err());
        }
    }

    #[test]
    fn java_string_constraints_intersect_with_scalar_limits() {
        let mut d = doc(
            json!({"type":"string","nonBlank":true,"lengthUnit":"utf16","minLength":2,"maxLength":2}),
        );
        install(&mut d, "project", json!({"maxLength":1}));
        set(&mut d, Kind::Config, "😀");
        assert_eq!(d.readiness("prod")["ready"], true);
        set(&mut d, Kind::Config, "😀😀");
        assert_eq!(d.readiness("prod")["issues"][0]["layer"], "project");
        install(&mut d, "project", json!({"maxLength":3}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "maxUtf16Length");
        set(&mut d, Kind::Config, "  ");
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "nonBlank");
        install(&mut d, "prod", json!({"minLength":3}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "empty-length");
        install(&mut d, "prod", json!({"nonBlank":false}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "downgrade");
    }

    #[test]
    fn layers_intersect_and_never_relax_a_requirement() {
        let mut d = doc(json!({"type":"integer","minimum":1,"maximum":200,"required":true}));
        install(&mut d, "project", json!({"minimum":5,"maximum":100}));
        install(&mut d, "prod", json!({"minimum":10,"maximum":50}));
        for (s, ready) in [("9", false), ("10", true), ("50", true), ("51", false)] {
            set(&mut d, Kind::Config, s);
            assert_eq!(d.readiness("prod")["ready"], ready);
            assert_eq!(d.readiness("test")["ready"], true);
        }
        install(&mut d, "prod", json!({"maximum":500}));
        set(&mut d, Kind::Config, "101");
        assert_eq!(d.readiness("prod")["issues"][0]["layer"], "project");
        for (rule, code) in [
            (json!({"required":false}), "downgrade"),
            (json!({"minimum":101}), "empty-range"),
            (json!({"type":"string"}), "type-conflict"),
            (json!({"expression":"ignored"}), "invalid-contract"),
            (json!({"default":12}), "administrative-default"),
        ] {
            install(&mut d, "prod", rule);
            assert_eq!(
                d.readiness("prod")["issues"][0],
                issue(
                    "environment",
                    if code == "invalid-contract" { 0 } else { 1 },
                    code
                )
            );
        }
    }
    #[test]
    fn defaults_obey_secrecy_exclusions_and_intersection() {
        let mut d = doc(json!({"type":"enum","values":["A","B"],"default":"A","required":true}));
        assert_eq!(d.ready_view("prod").unwrap().0["entries"][0]["value"], "A");
        install(&mut d, "prod", json!({"values":["B"]}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "invalid-default");
        install(&mut d, "prod", json!({"values":["C"]}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "empty-enum");
        install(&mut d, "prod", json!({"secret":true}));
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "secret-default");
        set(&mut d, Kind::Config, "");
        assert!(d.ready_view("test").is_err());
        d.entries
            .get_mut("id")
            .unwrap()
            .environments
            .insert("test".into(), Declaration::Exclude);
        assert_eq!(d.readiness("test")["issues"][0]["code"], "required");
    }
    #[test]
    fn secret_mismatch_blocks_publication_and_schema_survives_storage() {
        let mut d = doc(json!({"type":"string","secret":true,"required":true}));
        set(&mut d, Kind::Config, "sampleValue");
        let failure = d.publication_error(BTreeSet::from(["prod"])).unwrap();
        assert_eq!(failure["issues"][0]["code"], "secret");
        set(&mut d, Kind::Secret, "sampleValue");
        assert_eq!(d.readiness("prod")["issues"][0]["code"], "required");
        assert!(d.publication_error(BTreeSet::from(["prod"])).is_none());
        let serialized = serde_json::to_value(&d).unwrap();
        assert!(serialized.get("local").is_none());
        let loaded: Document =
            crate::wire::parse(&serde_json::to_vec(&serialized).unwrap()).unwrap();
        assert_eq!(loaded.readiness("prod"), d.readiness("prod"));
    }
}
