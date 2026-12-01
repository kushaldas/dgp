//! Bounded auxiliary schema; built-in identity and security fields are immutable.
use super::*;

/// One explicitly typed value, optionally a bounded array of that type.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attribute {
    pub description: String,
    pub syntax: Syntax,
    #[serde(default)]
    pub multivalue: bool,
    #[serde(default = "default_length")]
    pub max_length: usize,
    #[serde(default = "default_items")]
    pub max_items: usize,
}
fn default_length() -> usize {
    1024
}
fn default_items() -> usize {
    32
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Syntax {
    String,
    Integer,
    Boolean,
    Uuid,
}
/// An auxiliary class applies only to one existing built-in entry kind.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Class {
    pub description: String,
    pub base: Kind,
    pub attributes: BTreeSet<String>,
    #[serde(default)]
    pub required: BTreeSet<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Person,
    Group,
    Service,
}
impl Kind {
    pub fn from_name(name: &str) -> Result<Self, ApiError> {
        match name {
            "person" => Ok(Self::Person),
            "group" => Ok(Self::Group),
            "service" => Ok(Self::Service),
            _ => Err(ApiError::Unavailable),
        }
    }
    pub fn role(self) -> &'static str {
        match self {
            Self::Person => "idm_people_admins",
            Self::Group => "idm_group_admins",
            Self::Service => "idm_service_account_admins",
        }
    }
}
/// A live, transaction-consistent catalog, bounded by the schema writer.
pub(super) struct Catalog {
    pub attributes: BTreeMap<String, Attribute>,
    pub classes: BTreeMap<String, Class>,
}
impl Catalog {
    pub async fn load<C: ConnectionTrait>(db: &C) -> Result<Self, ApiError> {
        let mut result = Self {
            attributes: BTreeMap::new(),
            classes: BTreeMap::new(),
        };
        for row in sql::all(db,"SELECT kind,name,config FROM custom_definition WHERE deleted_at IS NULL AND kind IN ('attribute','class')",vec![]).await? {
            let kind:String=row.try_get("","kind")?; let name:String=row.try_get("","name")?;let config:Value=row.try_get("","config")?;
            if kind=="attribute" {result.attributes.insert(name,decode(config)?);}else{result.classes.insert(name,decode(config)?);}
        }
        Ok(result)
    }
    pub fn validate_definition(
        &mut self,
        kind: &str,
        name: &str,
        value: Value,
    ) -> Result<(), ApiError> {
        match kind {
            "attribute" => {
                let attribute: Attribute = decode(value)?;
                description(&attribute.description)?;
                if !(1..=4096).contains(&attribute.max_length)
                    || !(1..=64).contains(&attribute.max_items)
                {
                    return Err(ApiError::Invalid("invalid attribute bounds"));
                }
                self.attributes.insert(name.into(), attribute);
            }
            "class" => {
                let class: Class = decode(value)?;
                description(&class.description)?;
                if class.attributes.is_empty()
                    || class.attributes.len() > 64
                    || !class.required.is_subset(&class.attributes)
                    || class
                        .attributes
                        .iter()
                        .any(|name| !self.attributes.contains_key(name))
                {
                    return Err(ApiError::Invalid(
                        "class requires registered attributes and consistent required fields",
                    ));
                }
                self.classes.insert(name.into(), class);
            }
            _ => return Err(ApiError::Invalid("unknown schema definition kind")),
        }
        Ok(())
    }
    pub fn validate_entry(
        &self,
        kind: Kind,
        classes: &BTreeSet<String>,
        attributes: &BTreeMap<String, Value>,
    ) -> Result<(), ApiError> {
        if classes.len() > 16
            || attributes.len() > 64
            || serde_json::to_vec(attributes)
                .map_err(|_| ApiError::Unavailable)?
                .len()
                > 16384
        {
            return Err(ApiError::Invalid(
                "extension exceeds class, attribute or size limits",
            ));
        }
        let mut allowed = BTreeSet::new();
        let mut required = BTreeSet::new();
        for name in classes {
            let class = self
                .classes
                .get(name)
                .ok_or(ApiError::Invalid("unknown auxiliary class"))?;
            if class.base != kind {
                return Err(ApiError::Invalid(
                    "auxiliary class does not apply to this entry kind",
                ));
            }
            allowed.extend(class.attributes.iter().cloned());
            required.extend(class.required.iter().cloned());
        }
        if !required.iter().all(|key| attributes.contains_key(key))
            || !attributes.keys().all(|key| allowed.contains(key))
        {
            return Err(ApiError::Invalid(
                "attributes do not satisfy assigned auxiliary classes",
            ));
        }
        for (name, value) in attributes {
            self.attributes
                .get(name)
                .ok_or(ApiError::Invalid("unknown custom attribute"))?
                .validate(value)?;
        }
        Ok(())
    }
}
impl Attribute {
    fn scalar(&self, value: &Value) -> bool {
        match self.syntax {
            Syntax::String => value
                .as_str()
                .is_some_and(|s| s.len() <= self.max_length && !s.chars().any(char::is_control)),
            Syntax::Integer => value.as_i64().is_some(),
            Syntax::Boolean => value.is_boolean(),
            Syntax::Uuid => value.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok()),
        }
    }
    fn validate(&self, value: &Value) -> Result<(), ApiError> {
        let valid = if self.multivalue {
            value.as_array().is_some_and(|items| {
                !items.is_empty()
                    && items.len() <= self.max_items
                    && items.iter().all(|v| self.scalar(v))
                    && (0..items.len()).all(|i| !items[..i].contains(&items[i]))
            })
        } else {
            self.scalar(value)
        };
        if valid {
            Ok(())
        } else {
            Err(ApiError::Invalid(
                "custom attribute value violates its schema",
            ))
        }
    }
}
/// Names cannot collide with built-in JSON fields, classes, roles or credential types.
pub(super) fn name(value: &str) -> Result<(), ApiError> {
    if !(3..=64).contains(&value.len())
        || !value.starts_with("x_")
        || !value.as_bytes()[2].is_ascii_lowercase()
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ApiError::Invalid(
            "custom names must start x_ and contain lowercase ASCII letters, digits or underscores",
        ));
    }
    Ok(())
}
pub(super) fn description(value: &str) -> Result<(), ApiError> {
    if value.len() > 1024 || value.chars().any(|c| c.is_control() && c != '\n') {
        Err(ApiError::Invalid(
            "description must contain at most 1024 printable bytes",
        ))
    } else {
        Ok(())
    }
}
