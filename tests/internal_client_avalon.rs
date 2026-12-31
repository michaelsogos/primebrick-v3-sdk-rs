//! End-to-end proof of the internal client + avalon file client — RS-H6 item 6.
//!
//! The end-user truth being proven: a brick author writes
//! `make_avalon_file_client(&avalon_base_url)` and the byte path works — the
//! upload rides the ticket chain, the request arrives at avalon carrying the
//! fabric proof-of-possession (verified here with the SAME
//! verify_internal_request the real callee runs), and the bytes are
//! byte-exact. The fake avalon is an in-process axum server: no mocks of
//! the client itself, the wire is real TCP on loopback.

use std::sync::{Arc, Mutex, Once};

use axum::{
    Router,
    body::Bytes,
    extract::{Query, Request},
    response::IntoResponse,
    routing::{get, post, put},
};
use primebrick_sdk::avalon_file_client::make_avalon_file_client;
use primebrick_sdk::http_signing::{MessageKeySource, verify_internal_request};
use primebrick_sdk::internal_client::configure_internal_client;

// ── static key material — the vault-window shape, fixed for the process ──

struct StaticKeySource;

impl MessageKeySource for StaticKeySource {
    fn key_for_generation(&self, generation: i64) -> Option<Vec<u8>> {
        if generation == 1 {
            Some(vec![0x42u8; 32])
        } else {
            None
        }
    }
    fn current_key(&self) -> Option<(Vec<u8>, i64)> {
        Some((vec![0x42u8; 32], 1))
    }
}

static BOOT: Once = Once::new();

fn boot_client_once() {
    BOOT.call_once(|| {
        primebrick_sdk::http_signing::set_message_key_source(Arc::new(StaticKeySource));
        configure_internal_client(
            "specbrick",
            Arc::new(|| {
                vec![(
                    "user-agent".to_string(),
                    "primebrick-specbrick/0.0.0 (specbrick) Rust".to_string(),
                )]
            }),
        );
    });
}

// ── the fake avalon — verifies provenance exactly like the real callee ──

#[derive(Default)]
struct Captured {
    uploads: Vec<(String, Vec<u8>, bool)>, // (ticket, bytes, provenance_verified)
    downloads: Vec<(String, bool)>,
    init_bodies: Vec<String>,
}

type Shared = Arc<Mutex<Captured>>;

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

/// The provenance gate — the same verification the real avalon runs at its
/// edge: signature, skew window, key generation. Returns true when the
/// request carries a valid proof-of-possession signed as specbrick.
fn verify_request(method: &str, path: &str, headers: &axum::http::HeaderMap, body: &[u8]) -> bool {
    let headers = headers.clone();
    let get_header = move |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    };
    verify_internal_request(
        method,
        path,
        Some(body),
        get_header,
        |_s, _n| false,
        now_ms(),
    )
    .map(|v| v.service == "specbrick")
    .unwrap_or(false)
}

async fn machine_upload_init(
    axum::extract::State(shared): axum::extract::State<Shared>,
    body: Bytes,
) -> impl IntoResponse {
    shared
        .lock()
        .unwrap()
        .init_bodies
        .push(String::from_utf8_lossy(&body).into_owned());
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"ticket":"spec-ticket-aa55"}"#,
    )
        .into_response()
}

async fn machine_download_init() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"ticket":"spec-ticket-dl99"}"#,
    )
        .into_response()
}

async fn upload_object(
    axum::extract::State(shared): axum::extract::State<Shared>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    req: Request,
) -> impl IntoResponse {
    let method = req.method().as_str().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let verified = verify_request(&method, &path, &headers, &body);
    let ticket = params.get("ticket").cloned().unwrap_or_default();
    shared
        .lock()
        .unwrap()
        .uploads
        .push((ticket.clone(), body.to_vec(), verified));
    if ticket != "spec-ticket-aa55" {
        return (
            axum::http::StatusCode::FORBIDDEN,
            r#"{"error":"unknown ticket"}"#,
        )
            .into_response();
    }
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"object_uuid":"obj-uuid-1","version_uuid":"ver-uuid-1"}"#,
    )
        .into_response()
}

async fn download_object(
    axum::extract::State(shared): axum::extract::State<Shared>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    req: Request,
) -> impl IntoResponse {
    let method = req.method().as_str().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();
    let verified = verify_request(&method, &path, &headers, &[]);
    shared
        .lock()
        .unwrap()
        .downloads
        .push((params.get("ticket").cloned().unwrap_or_default(), verified));
    (
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        Bytes::from_static(b"the-object-bytes\x00\x01\x02"),
    )
        .into_response()
}

async fn spawn_fake_avalon() -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Captured::default()));
    let app = Router::new()
        .route(
            "/api/v1/actions/machine_upload_init",
            post(machine_upload_init),
        )
        .route(
            "/api/v1/actions/machine_user_upload_init",
            post(machine_upload_init),
        )
        .route(
            "/api/v1/actions/machine_download_init",
            post(machine_download_init),
        )
        .route("/api/v1/actions/upload_object", put(upload_object))
        .route("/api/v1/actions/download_object", get(download_object))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("fake avalon serves");
    });
    (format!("http://127.0.0.1:{port}"), shared)
}

// ── the proofs ──

#[tokio::test]
async fn upload_bytes_rides_the_ticket_chain_with_verified_provenance() {
    boot_client_once();
    let (base_url, shared) = spawn_fake_avalon().await;
    let client = make_avalon_file_client(&base_url);

    let payload = b"invoice-pdf-bytes\x00\xff binary-exact";
    let uploaded = client
        .upload_bytes("invoices/2026/0001.pdf", payload, "application/pdf")
        .await
        .expect("the upload completes against the fake avalon");

    assert_eq!(uploaded.object_uuid, "obj-uuid-1");
    assert_eq!(uploaded.version_uuid, "ver-uuid-1");

    let captured = shared.lock().unwrap();
    assert_eq!(captured.uploads.len(), 1, "exactly one upload_object call");
    let (ticket, bytes, verified) = &captured.uploads[0];
    assert_eq!(
        ticket, "spec-ticket-aa55",
        "the ticket minted by init is the capability the upload consumes"
    );
    assert_eq!(
        bytes.as_slice(),
        payload.as_slice(),
        "the object bytes arrive byte-exact — no transformation on the wire"
    );
    assert!(
        *verified,
        "the upload request carries the fabric proof-of-possession — verified \
         server-side with the same verify_internal_request avalon runs"
    );
    assert!(
        captured.init_bodies[0].contains("invoices/2026/0001.pdf"),
        "the init body declares the key — got: {}",
        captured.init_bodies[0]
    );
    assert!(
        captured.init_bodies[0].contains("application/pdf"),
        "the init body declares the mime"
    );
}

#[tokio::test]
async fn download_bytes_verifies_the_fabric_signature_end_to_end() {
    boot_client_once();
    let (base_url, shared) = spawn_fake_avalon().await;
    let client = make_avalon_file_client(&base_url);

    let bytes = client
        .download_bytes("obj-uuid-1")
        .await
        .expect("the download completes");

    assert_eq!(
        bytes,
        b"the-object-bytes\x00\x01\x02".to_vec(),
        "download returns the byte-exact object"
    );
    let captured = shared.lock().unwrap();
    assert_eq!(captured.downloads.len(), 1);
    let (ticket, verified) = &captured.downloads[0];
    assert_eq!(ticket, "spec-ticket-dl99");
    assert!(
        *verified,
        "the fabric proof-of-possession verifies server-side — the SAME \
         verify_internal_request the real avalon edge runs accepts the \
         signed request: service specbrick, correct HMAC, fresh timestamp"
    );
}

#[tokio::test]
async fn upload_bytes_for_user_carries_the_user_context_in_the_init() {
    boot_client_once();
    let (base_url, shared) = spawn_fake_avalon().await;
    let client = make_avalon_file_client(&base_url);

    client
        .upload_bytes_for_user("user-uuid-7", "reports/weekly.csv", b"a,b,c", "text/csv")
        .await
        .expect("the user-context upload completes");

    let captured = shared.lock().unwrap();
    assert!(
        captured.init_bodies[0].contains("user-uuid-7"),
        "the user-context init declares the recipient — the brick writes FOR the user, never AS"
    );
}
