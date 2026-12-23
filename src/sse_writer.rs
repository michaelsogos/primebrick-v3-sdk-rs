//! SSE writer — port of the fabric sse-writer contract measured by
//! golden/route-sse-stream.
//!
//! Exact wire contract: events are `id:`/`event:`/`data:` lines blank-line
//! framed, comments are `: <text>` lines, data is ext-json serialized
//! (bigint-safe, single-line). Sends after close are no-ops; close is
//! idempotent. The router wraps this writer lazily — writeHead(200,
//! SSE_HEADERS) fires on the FIRST send/close, never at construction.

use std::sync::{Arc, Mutex};

use primebrick_core::{Value, ext_json_stringify};

/// The exact SSE header set — written as the response head on the first
/// send/close, never before.
pub const SSE_HEADERS: [(&str, &str); 5] = [
    ("content-type", "text/event-stream; charset=utf-8"),
    ("cache-control", "no-cache, no-transform"),
    ("connection", "keep-alive"),
    ("x-accel-buffering", "no"),
    ("x-content-type-options", "nosniff"),
];

/// Shared streaming state — the response shell is buffered (the measured
/// contract is wire bytes and header exactness, not chunk timing), so the
/// writer accumulates frames and the head firing is recorded here; the
/// dispatch finalizes the real response when the handler returns.
#[derive(Default)]
pub struct SseState {
    pub custom_headers: Vec<(String, String)>,
    pub head_written: bool,
    pub buffer: Vec<u8>,
    pub closed: bool,
}

#[derive(Clone)]
pub struct SseWriter {
    state: Arc<Mutex<SseState>>,
}

impl SseWriter {
    pub fn new(state: Arc<Mutex<SseState>>) -> Self {
        Self { state }
    }

    fn fire_head(state: &mut SseState) {
        if !state.head_written {
            state.head_written = true;
        }
    }

    pub fn send(&self, event: &Value) {
        let mut state = self.state.lock().expect("sse state lock");
        if state.closed {
            return;
        }
        Self::fire_head(&mut state);
        let mut chunk = String::new();
        let obj = event.as_object();
        let id = obj.and_then(|o| o.get("id")).and_then(|v| v.as_str());
        if let Some(id) = id
            && !id.is_empty()
        {
            chunk.push_str(&format!("id: {id}\n"));
        }
        let ev = obj.and_then(|o| o.get("event")).and_then(|v| v.as_str());
        if let Some(ev) = ev
            && !ev.is_empty()
        {
            chunk.push_str(&format!("event: {ev}\n"));
        }
        let data = obj
            .and_then(|o| o.get("data"))
            .cloned()
            .unwrap_or(Value::Null);
        chunk.push_str(&format!("data: {}\n\n", ext_json_stringify(&data, None)));
        state.buffer.extend_from_slice(chunk.as_bytes());
    }

    pub fn comment(&self, text: &str) {
        let mut state = self.state.lock().expect("sse state lock");
        if state.closed {
            return;
        }
        Self::fire_head(&mut state);
        state
            .buffer
            .extend_from_slice(format!(": {text}\n\n").as_bytes());
    }

    pub fn close(&self) {
        let mut state = self.state.lock().expect("sse state lock");
        if state.closed {
            return;
        }
        Self::fire_head(&mut state);
        state.closed = true;
    }

    pub fn closed(&self) -> bool {
        self.state.lock().expect("sse state lock").closed
    }
}
