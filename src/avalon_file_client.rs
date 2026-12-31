//! avalon-file-client — the brick's governed bytepath to its own avalon drive.
//!
//! Byte-exact port of the reference `avalon-file-client.ts` (the file the TS
//! world today copies verbatim into bedivere AND blaise — the duplication
//! itself is the gap this port closes for the rust lane).
//!
//! Every call rides `internal_fetch`: the HMAC proof-of-possession is
//! automatic because `create_microservice` wired the client config at boot —
//! there is NO unsigned machine traffic in the fabric. The target drive is
//! never chosen here: avalon derives `protected-<service>` from the verified
//! signer (T2 enforcement — the caller cannot even name another brick's
//! drive).
//!
//! The base URL is config (`avalon_base_url` — the peer-endpoint pattern),
//! never env, never hardcoded.

use primebrick_core::{Value, ext_json_parse, ext_json_stringify};

use crate::internal_client::internal_fetch;

#[derive(Debug)]
pub struct AvalonFileError {
    pub message: String,
}

impl std::fmt::Display for AvalonFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for AvalonFileError {}

fn avalon_error(message: impl Into<String>) -> AvalonFileError {
    AvalonFileError {
        message: message.into(),
    }
}

/// The identity of an uploaded object version — same key = new version of
/// the SAME object (avalon ratified versioning: replace + keep history).
#[derive(Debug, Clone)]
pub struct UploadedObject {
    pub object_uuid: String,
    pub version_uuid: String,
}

pub struct AvalonFileClient {
    base_url: String,
}

fn obj_get<'v>(v: &'v Value, key: &str) -> Option<&'v Value> {
    v.as_object().and_then(|o| o.get(key))
}

fn body_preview(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().take(200).collect()
}

fn json_headers() -> Vec<(String, String)> {
    vec![("content-type".to_string(), "application/json".to_string())]
}

fn octet_headers() -> Vec<(String, String)> {
    vec![(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    )]
}

impl AvalonFileClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    /// The upload byte path shared by the machine-drive and user-drive
    /// doors: init mints the single-use ticket, upload_object consumes it
    /// with the raw byte body. One chain, two init endpoints — exactly the
    /// reference shape.
    async fn upload_through(
        &self,
        init_action: &str,
        init_body: String,
        bytes: &[u8],
    ) -> Result<UploadedObject, AvalonFileError> {
        let init = internal_fetch(
            "POST",
            &format!("{}/api/v1/actions/{init_action}", self.base_url),
            &json_headers(),
            Some(init_body.as_bytes()),
        )
        .await
        .map_err(|e| {
            avalon_error(format!(
                "avalon {init_action} transport failure toward {}: {}",
                self.base_url, e
            ))
        })?;
        if !init.ok() {
            return Err(avalon_error(format!(
                "avalon {init_action} failed {}: {}",
                init.status,
                body_preview(&init.body)
            )));
        }
        let init_json = ext_json_parse(&init.text())
            .map_err(|e| avalon_error(format!("avalon {init_action} unparseable response: {e}")))?;
        let ticket = obj_get(&init_json, "ticket")
            .and_then(|t| t.as_str())
            .ok_or_else(|| {
                avalon_error(format!("avalon {init_action} response carries no ticket"))
            })?;

        let put = internal_fetch(
            "PUT",
            &format!(
                "{}/api/v1/actions/upload_object?ticket={}",
                self.base_url,
                url_encode(ticket)
            ),
            &octet_headers(),
            Some(bytes),
        )
        .await
        .map_err(|e| {
            avalon_error(format!(
                "avalon upload_object transport failure toward {}: {}",
                self.base_url, e
            ))
        })?;
        if !put.ok() {
            return Err(avalon_error(format!(
                "avalon upload_object failed {}: {}",
                put.status,
                body_preview(&put.body)
            )));
        }
        let result = ext_json_parse(&put.text())
            .map_err(|e| avalon_error(format!("avalon upload_object unparseable response: {e}")))?;
        let object_uuid = obj_get(&result, "object_uuid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| avalon_error("avalon upload_object response carries no object_uuid"))?;
        let version_uuid = obj_get(&result, "version_uuid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| avalon_error("avalon upload_object response carries no version_uuid"))?;
        Ok(UploadedObject {
            object_uuid: object_uuid.to_string(),
            version_uuid: version_uuid.to_string(),
        })
    }

    /// Upload bytes at key inside the brick's own drive — the machine
    /// ticket chain: machine_upload_init mints the single-use capability,
    /// upload_object consumes it with the raw byte body.
    pub async fn upload_bytes(
        &self,
        key: &str,
        bytes: &[u8],
        mime: &str,
    ) -> Result<UploadedObject, AvalonFileError> {
        let init_body = ext_json_stringify(
            &Value::object(vec![
                ("key".to_string(), Value::string(key)),
                ("mime".to_string(), Value::string(mime)),
                ("size_bytes".to_string(), Value::Number(bytes.len() as f64)),
            ]),
            None,
        );
        self.upload_through("machine_upload_init", init_body, bytes)
            .await
    }

    /// Upload bytes into the PERSONAL drive of a declared user (T4
    /// user-context write). Avalon derives personal-<user_uuid> itself —
    /// the brick never names a namespace — and owner-stamps the object so
    /// the recipient reads it through the ordinary user surface. The write
    /// stays machine-attributed: the brick writes FOR the user, never AS
    /// the user.
    pub async fn upload_bytes_for_user(
        &self,
        user_uuid: &str,
        key: &str,
        bytes: &[u8],
        mime: &str,
    ) -> Result<UploadedObject, AvalonFileError> {
        let init_body = ext_json_stringify(
            &Value::object(vec![
                ("key".to_string(), Value::string(key)),
                ("mime".to_string(), Value::string(mime)),
                ("size_bytes".to_string(), Value::Number(bytes.len() as f64)),
                ("user_uuid".to_string(), Value::string(user_uuid)),
            ]),
            None,
        );
        self.upload_through("machine_user_upload_init", init_body, bytes)
            .await
    }

    /// Download bytes of an object in the brick's own drive. Cross-brick or
    /// foreign objects are existence-hiding 404 at avalon — surfaces here
    /// as an error, never as partial bytes. Scan-unclean objects are denied
    /// by the serving gate, unchanged from the user path.
    pub async fn download_bytes(&self, object_uuid: &str) -> Result<Vec<u8>, AvalonFileError> {
        let init_body = ext_json_stringify(
            &Value::object(vec![(
                "object_uuid".to_string(),
                Value::string(object_uuid),
            )]),
            None,
        );
        let init = internal_fetch(
            "POST",
            &format!("{}/api/v1/actions/machine_download_init", self.base_url),
            &json_headers(),
            Some(init_body.as_bytes()),
        )
        .await
        .map_err(|e| {
            avalon_error(format!(
                "avalon machine_download_init transport failure toward {}: {}",
                self.base_url, e
            ))
        })?;
        if !init.ok() {
            return Err(avalon_error(format!(
                "avalon machine_download_init failed {}: {}",
                init.status,
                body_preview(&init.body)
            )));
        }
        let init_json = ext_json_parse(&init.text()).map_err(|e| {
            avalon_error(format!(
                "avalon machine_download_init unparseable response: {e}"
            ))
        })?;
        let ticket = obj_get(&init_json, "ticket")
            .and_then(|t| t.as_str())
            .ok_or_else(|| {
                avalon_error("avalon machine_download_init response carries no ticket")
            })?;

        let get = internal_fetch(
            "GET",
            &format!(
                "{}/api/v1/actions/download_object?ticket={}",
                self.base_url,
                url_encode(ticket)
            ),
            &[],
            None,
        )
        .await
        .map_err(|e| {
            avalon_error(format!(
                "avalon download_object transport failure toward {}: {}",
                self.base_url, e
            ))
        })?;
        if !get.ok() {
            return Err(avalon_error(format!(
                "avalon download_object failed {}: {}",
                get.status,
                body_preview(&get.body)
            )));
        }
        Ok(get.body)
    }
}

/// Construct the client — the reference factory shape (the brick reads
/// `avalon_base_url` from its config rows and passes it here, never env).
pub fn make_avalon_file_client(base_url: &str) -> AvalonFileClient {
    AvalonFileClient::new(base_url)
}

/// The minimal percent-encoding the ticket query parameter needs — tickets
/// are sha256-hex shaped in practice, but the contract encodes, never
/// assumes (reference: encodeURIComponent).
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
