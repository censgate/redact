use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

const REPEATED: &str = "Repeated field.";

pub(super) fn reason(duplicate_field: bool) -> &'static str {
    if duplicate_field {
        REPEATED
    } else {
        "Invalid YAML syntax or field value."
    }
}

pub(crate) fn position(
    yaml: &str,
    error: &serde_norway::Error,
    message: &str,
) -> (Option<(usize, usize)>, bool) {
    let duplicate = message
        .rsplit_once("duplicate field `")
        .and_then(|(_, tail)| tail.split_once('`'))
        .filter(|(_, suffix)| suffix.is_empty() || suffix.starts_with(" at line "));
    if let Some((field, _)) = duplicate {
        let position = error
            .location()
            .and_then(|location| duplicate_position(yaml, field, &location));
        (position, true)
    } else {
        (
            error
                .location()
                .map(|location| (location.line(), location.column())),
            false,
        )
    }
}

/// Probe the enclosing mapping so Serde marks the repeated key itself.
fn duplicate_position(
    yaml: &str,
    field: &str,
    location: &serde_norway::Location,
) -> Option<(usize, usize)> {
    let tail = yaml.get(location.index()..)?;
    let mut mapping = " ".repeat(location.column() - 1);
    mapping.push_str(tail);
    let error = serde_norway::Deserializer::from_str(&mapping)
        .deserialize_map(RepeatedField(field))
        .err()?;
    let position = error.location()?;
    if !error.to_string().contains(REPEATED) {
        return None;
    }
    Some((location.line() + position.line() - 1, position.column()))
}

struct RepeatedField<'a>(&'a str);

impl<'de> Visitor<'de> for RepeatedField<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a mapping")
    }

    fn visit_map<Access: MapAccess<'de>>(self, mut map: Access) -> Result<(), Access::Error> {
        let mut seen = false;
        while map
            .next_key_seed(FieldKey {
                field: self.0,
                seen: &mut seen,
            })?
            .is_some()
        {
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }
}

struct FieldKey<'a> {
    field: &'a str,
    seen: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for FieldKey<'_> {
    type Value = ();

    fn deserialize<Parser: Deserializer<'de>>(self, parser: Parser) -> Result<(), Parser::Error> {
        parser.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for FieldKey<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a field name")
    }

    fn visit_str<ParseError: Error>(self, value: &str) -> Result<(), ParseError> {
        if value == self.field && std::mem::replace(self.seen, true) {
            return Err(ParseError::custom(REPEATED));
        }
        Ok(())
    }
}
