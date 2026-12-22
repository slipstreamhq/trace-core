# trace-core

Pure-Rust, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero-dependency
W3C Trace Context Level 1 (`traceparent`) core shared across the Glommio and
Slipstream ecosystems (`actor-core`, `glommio-http`, `glommio-http-client`,
`glommio-actors-http`, and `actors-tokio`).

## Capabilities

- **Zero-dependency `#![no_std]` core**: `TraceId`, `SpanId`, `TraceFlags`,
  `TraceContext`, `TraceError`, strict byte-level W3C `traceparent`
  parsing/formatting (including forward-compatible `01..=fe` versions), and
  compact 25-byte binary wire encoding/decoding.
- **Unified thread-local task scoping (`feature = "std"`)**: one shared
  zero-atomic thread-local slot (`current_trace_context`,
  `enter_trace_context`, `with_trace_context`, `WithTraceContext`) safe across
  thread-per-core `io_uring`, Tokio work-stealing, and drop/panic unwinds.
- **HTTP header helpers (`feature = "http"`)**: `extract_traceparent_header`,
  `extract_or_new_trace_context`, and `inject_traceparent_header` over
  `http::HeaderMap`.

## License

Dual-licensed under `Apache-2.0 OR MIT`.
