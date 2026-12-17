//! Serde for a field that tells "absent" from "set to `null`", as
//! `Option<Option<T>>`:
//!
//! - `None`: the field was absent (pair with `default` and
//!   `skip_serializing_if = "Option::is_none"`);
//! - `Some(None)`: the field was `null`;
//! - `Some(Some(value))`: the field had a value.
//!
//! Plain serde reads both absent and `null` as `None`; this module keeps them
//! apart. Use it with `#[serde(default, skip_serializing_if =
//! "Option::is_none", with = "crate::parameters::double_option")]`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) fn serialize<T, S>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
where
    T: Serialize,
    S: Serializer,
{
    match value {
        // Skipped by `skip_serializing_if`; reached only if a caller omits it.
        None => serializer.serialize_unit(),
        Some(None) => serializer.serialize_none(),
        Some(Some(value)) => serializer.serialize_some(value),
    }
}

pub(crate) fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    // Called only when the field is present: absent fields take `default`.
    Option::<T>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    #[derive(Debug, Default, PartialEq, Deserialize, Serialize)]
    struct Holder {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::parameters::double_option"
        )]
        ttl: Option<Option<u32>>,
    }

    #[test]
    fn absent_null_and_value_read_apart() {
        let absent: Holder = serde_json::from_value(json!({})).unwrap();
        assert_eq!(absent.ttl, None);
        let null: Holder = serde_json::from_value(json!({ "ttl": null })).unwrap();
        assert_eq!(null.ttl, Some(None));
        let value: Holder = serde_json::from_value(json!({ "ttl": 300 })).unwrap();
        assert_eq!(value.ttl, Some(Some(300)));
    }

    #[test]
    fn absent_null_and_value_write_back_as_read() {
        for input in [json!({}), json!({ "ttl": null }), json!({ "ttl": 300 })] {
            let holder: Holder = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(serde_json::to_value(&holder).unwrap(), input);
        }
    }

    #[test]
    fn a_wrong_type_is_refused() {
        assert!(serde_json::from_value::<Holder>(json!({ "ttl": "300" })).is_err());
    }
}
