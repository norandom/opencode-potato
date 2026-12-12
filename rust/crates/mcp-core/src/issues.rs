//! Parameter validation that reports issues the way the reference servers do.

use serde_json::{Map, Value, json};

use crate::message::{JsonRpcError, error_code};

/// Signals that a field failed validation; the mismatch is already recorded.
#[derive(Debug)]
pub(crate) struct Invalid;

/// Type mismatches found while validating a method's parameters.
///
/// The reference servers report these as a JSON-RPC internal error whose
/// message is a pretty-printed JSON array of issues. The same array is built
/// here so clients receive the same frames.
#[derive(Debug, Default)]
pub(crate) struct Issues {
    items: Vec<Value>,
}

impl Issues {
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn record(&mut self, path: &[&str], expected: &str, received: &str) {
        let message = format!("Invalid input: expected {expected}, received {received}");
        self.items.push(json!({
            "expected": expected,
            "code": "invalid_type",
            "path": path,
            "message": message,
        }));
    }

    /// Turns the issues into the internal error the reference servers send.
    pub(crate) fn into_error(self) -> JsonRpcError {
        // A `Value` always serializes; the fallback only keeps this infallible.
        let message = serde_json::to_string_pretty(&self.items).unwrap_or_else(|_| "[]".into());
        JsonRpcError::new(error_code::INTERNAL_ERROR, message)
    }
}

impl From<Issues> for JsonRpcError {
    fn from(issues: Issues) -> Self {
        issues.into_error()
    }
}

/// Names the JSON type of `value`, or `undefined` when it is absent.
pub(crate) fn describe(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

/// The parameters of a request, checked field by field.
///
/// Every field is examined even after the first mismatch, because the
/// reference servers report all of a request's problems at once.
pub(crate) struct Fields<'a> {
    object: Option<&'a Map<String, Value>>,
    issues: Issues,
}

impl<'a> Fields<'a> {
    /// Starts checking `params`, which must be an object.
    pub(crate) fn new(params: Option<&'a Value>) -> Self {
        let object = params.and_then(Value::as_object);
        let mut issues = Issues::default();
        if object.is_none() {
            issues.record(&["params"], "object", describe(params));
        }
        Self { object, issues }
    }

    /// Returns the string at `key`.
    pub(crate) fn string(&mut self, key: &str) -> Result<&'a str, Invalid> {
        let value = self.required(key, "string")?;
        value.as_str().ok_or(Invalid)
    }

    /// Returns the object at `key`.
    pub(crate) fn object(&mut self, key: &str) -> Result<&'a Map<String, Value>, Invalid> {
        let value = self.required(key, "object")?;
        value.as_object().ok_or(Invalid)
    }

    /// Returns the record at `key` when the key is present.
    pub(crate) fn record(&mut self, key: &str) -> Result<Option<&'a Value>, Invalid> {
        self.optional(key, "record")
    }

    /// Returns every mismatch recorded so far.
    pub(crate) fn into_issues(self) -> Issues {
        self.issues
    }

    fn required(&mut self, key: &str, expected: &str) -> Result<&'a Value, Invalid> {
        let Some(object) = self.object else {
            return Err(Invalid);
        };
        let value = match object.get(key) {
            Some(value) if has_type(value, expected) => value,
            _ => {
                self.issues
                    .record(&["params", key], expected, describe(object.get(key)));
                return Err(Invalid);
            }
        };
        Ok(value)
    }

    fn optional(&mut self, key: &str, expected: &str) -> Result<Option<&'a Value>, Invalid> {
        let Some(object) = self.object else {
            return Err(Invalid);
        };
        match object.get(key) {
            None => Ok(None),
            Some(value) if has_type(value, expected) => Ok(Some(value)),
            Some(_) => {
                self.issues
                    .record(&["params", key], expected, describe(object.get(key)));
                Err(Invalid)
            }
        }
    }
}

/// Tells whether `value` has the type the reference servers call `expected`.
fn has_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "object" | "record" => value.is_object(),
        // Only the labels above are used; anything else is a programming error.
        _ => false,
    }
}
