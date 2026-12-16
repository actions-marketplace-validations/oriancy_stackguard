use chrono::{DateTime, Utc};
use serde_json::{json, Value};

pub const POLAR_ORGANIZATION_ID: &str = "72a6eaf3-66b1-4f2a-aa01-a299d40b95db";
pub const POLAR_API_BASE: &str = "https://api.polar.sh/v1/customer-portal/license-keys";
pub const POLAR_API_VERSION: &str = "2026-10";

pub struct LicenseValidation {
    pub valid: bool,
    pub status_code: u16,
    pub status: Option<String>,
    pub expires_at: Option<String>,
}

fn is_active_status(status: Option<&str>) -> bool {
    matches!(status, Some("granted" | "active"))
}

pub fn validate_polar_license(license_key: &str, activation_id: Option<&str>) -> LicenseValidation {
    let mut payload = serde_json::Map::new();
    payload.insert("key".to_string(), json!(license_key.trim()));
    payload.insert("organization_id".to_string(), json!(POLAR_ORGANIZATION_ID));
    if let Some(aid) = activation_id
        && !aid.is_empty() {
            payload.insert("activation_id".to_string(), json!(aid));
        }

    let url = format!("{POLAR_API_BASE}/validate");
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let resp = match agent
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Polar-Version", POLAR_API_VERSION)
        .send_json(Value::Object(payload))
    {
        Ok(r) => r,
        Err(_) => {
            return LicenseValidation {
                valid: false,
                status_code: 0,
                status: None,
                expires_at: None,
            };
        }
    };

    let status_code = resp.status().as_u16();
    if !(200..300).contains(&status_code) {
        return LicenseValidation {
            valid: false,
            status_code,
            status: None,
            expires_at: None,
        };
    }

    let data: Value = match resp.into_body().read_json() {
        Ok(v) => v,
        Err(_) => {
            return LicenseValidation {
                valid: false,
                status_code,
                status: None,
                expires_at: None,
            };
        }
    };

    let status = data
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| {
            data.get("license_key")
                .and_then(|lk| lk.get("status"))
                .and_then(Value::as_str)
        })
        .map(ToString::to_string);

    let expires_at = data
        .get("expires_at")
        .and_then(Value::as_str)
        .or_else(|| {
            data.get("license_key")
                .and_then(|lk| lk.get("expires_at"))
                .and_then(Value::as_str)
        })
        .map(ToString::to_string);

    let expired = expires_at
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc) < Utc::now())
        .unwrap_or(false);

    LicenseValidation {
        valid: is_active_status(status.as_deref()) && !expired,
        status_code,
        status,
        expires_at,
    }
}
