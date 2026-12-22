//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero-dependency
//! W3C Trace Context Level 1 (`traceparent`) core.
//!
//! Shared across `actor-core`, `glommio-http`, `glommio-http-client`,
//! `glommio-actors-http`, and `actors-tokio` so HTTP ingress, actor mailboxes,
//! cross-shard RPCs, and outbound HTTP clients share one [`TraceContext`] type
//! and one thread-local ambient propagation slot (`feature = "std"`).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

use alloc::string::String;
use core::{fmt, str::FromStr};

#[cfg(feature = "std")]
use core::{
    cell::Cell,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    task::{Context, Poll},
};

/// Standard W3C Trace Context HTTP header name (`traceparent`).
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Fixed byte length of a serialized binary [`TraceContext`] (`16 + 8 + 1` bytes).
pub const TRACE_CONTEXT_WIRE_LEN: usize = 25;

/// Canonical ASCII byte length of a W3C version `00` `traceparent` header.
pub const TRACEPARENT_V0_LEN: usize = 55;

/// Validation error returned when parsing a W3C `traceparent` header or binary [`TraceContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceError {
    /// Input length did not satisfy the W3C `traceparent` or binary wire format.
    InvalidLength,
    /// Delimiters (`-`) or trailing version suffix syntax were invalid.
    InvalidFormat,
    /// Version byte `0xff` is explicitly forbidden by W3C Trace Context Level 1.
    InvalidVersion(u8),
    /// A hex digit was outside lowercase ASCII `0-9` / `a-f`.
    InvalidHex,
    /// All-zero 128-bit `trace-id` is forbidden by W3C Trace Context Level 1.
    InvalidTraceId,
    /// All-zero 64-bit `parent-id` / `span-id` is forbidden by W3C Trace Context Level 1.
    InvalidSpanId,
}

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("invalid traceparent length"),
            Self::InvalidFormat => f.write_str("invalid traceparent delimiter format"),
            Self::InvalidVersion(v) => write!(f, "invalid W3C traceparent version: {v:#04x}"),
            Self::InvalidHex => f.write_str("invalid lowercase hex digit in traceparent"),
            Self::InvalidTraceId => f.write_str("all-zero trace-id is invalid"),
            Self::InvalidSpanId => f.write_str("all-zero parent-id / span-id is invalid"),
        }
    }
}

impl core::error::Error for TraceError {}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn hex_nibble(byte: u8) -> Result<u8, TraceError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(TraceError::InvalidHex),
    }
}

#[inline]
fn decode_hex_byte(hi: u8, lo: u8) -> Result<u8, TraceError> {
    Ok((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

/// Non-zero 128-bit W3C distributed trace identifier (big-endian byte order).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceId([u8; 16]);

impl TraceId {
    /// Constructs a [`TraceId`] from 16 bytes, returning `None` if all bytes are zero.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        let mut or = 0u8;
        let mut i = 0;
        while i < 16 {
            or |= bytes[i];
            i += 1;
        }
        if or == 0 { None } else { Some(Self(bytes)) }
    }

    /// Constructs a [`TraceId`] from a non-zero `u128` (big-endian bytes).
    #[inline]
    pub const fn from_u128(value: u128) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value.to_be_bytes()))
        }
    }

    /// Alias for [`Self::from_u128`] rejecting all-zero IDs per W3C Trace Context §3.2.2.3.
    #[inline]
    pub const fn new(value: u128) -> Option<Self> {
        Self::from_u128(value)
    }

    /// Deterministically derives a non-zero [`TraceId`] from two 64-bit seeds via SplitMix64.
    #[inline]
    pub const fn generate_from_seed(seed_a: u64, seed_b: u64) -> Self {
        let hi = splitmix64(seed_a ^ 0xa076_1d64_78bd_642f);
        let lo = splitmix64(seed_b ^ hi ^ 0xe703_7ed1_a0b4_28db);
        let combined = ((hi as u128) << 64) | (lo as u128);
        if combined == 0 {
            Self(1u128.to_be_bytes())
        } else {
            Self(combined.to_be_bytes())
        }
    }

    /// Returns the raw 16 big-endian bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Returns this identifier as a big-endian `u128`.
    #[inline]
    pub const fn to_u128(self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    /// Alias for [`Self::to_u128`].
    #[inline]
    pub const fn as_u128(self) -> u128 {
        self.to_u128()
    }

    /// Parses a 32-character lowercase hexadecimal [`TraceId`].
    pub fn from_hex(s: &str) -> Result<Self, TraceError> {
        let bytes = s.as_bytes();
        if bytes.len() != 32 {
            return Err(TraceError::InvalidLength);
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = decode_hex_byte(bytes[i * 2], bytes[i * 2 + 1])?;
        }
        Self::from_bytes(out).ok_or(TraceError::InvalidTraceId)
    }

    /// Formats this identifier as 32 lowercase hexadecimal ASCII characters.
    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(32);
        push_hex_bytes(&mut s, &self.0);
        s
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TraceId({})", self.to_hex())
    }
}

impl FromStr for TraceId {
    type Err = TraceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// Non-zero 64-bit W3C span / parent identifier (big-endian byte order).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// Constructs a [`SpanId`] from 8 bytes, returning `None` if all bytes are zero.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 8]) -> Option<Self> {
        let mut or = 0u8;
        let mut i = 0;
        while i < 8 {
            or |= bytes[i];
            i += 1;
        }
        if or == 0 { None } else { Some(Self(bytes)) }
    }

    /// Constructs a [`SpanId`] from a non-zero `u64` (big-endian bytes).
    #[inline]
    pub const fn from_u64(value: u64) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value.to_be_bytes()))
        }
    }

    /// Alias for [`Self::from_u64`] rejecting all-zero IDs per W3C Trace Context §3.2.2.4.
    #[inline]
    pub const fn new(value: u64) -> Option<Self> {
        Self::from_u64(value)
    }

    /// Deterministically derives a non-zero [`SpanId`] from a 64-bit seed via SplitMix64.
    #[inline]
    pub const fn generate_from_seed(seed: u64) -> Self {
        let v = splitmix64(seed ^ 0x8ebc_6af0_9c88_c6e3);
        if v == 0 {
            Self(1u64.to_be_bytes())
        } else {
            Self(v.to_be_bytes())
        }
    }

    /// Returns the raw 8 big-endian bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Returns this identifier as a big-endian `u64`.
    #[inline]
    pub const fn to_u64(self) -> u64 {
        u64::from_be_bytes(self.0)
    }

    /// Alias for [`Self::to_u64`].
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.to_u64()
    }

    /// Parses a 16-character lowercase hexadecimal [`SpanId`].
    pub fn from_hex(s: &str) -> Result<Self, TraceError> {
        let bytes = s.as_bytes();
        if bytes.len() != 16 {
            return Err(TraceError::InvalidLength);
        }
        let mut out = [0u8; 8];
        for i in 0..8 {
            out[i] = decode_hex_byte(bytes[i * 2], bytes[i * 2 + 1])?;
        }
        Self::from_bytes(out).ok_or(TraceError::InvalidSpanId)
    }

    /// Formats this identifier as 16 lowercase hexadecimal ASCII characters.
    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(16);
        push_hex_bytes(&mut s, &self.0);
        s
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpanId({})", self.to_hex())
    }
}

impl FromStr for SpanId {
    type Err = TraceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

/// 8-bit W3C Trace Context flags (`bit 0 = sampled`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TraceFlags(pub u8);

impl TraceFlags {
    /// Unsampled trace (`0x00`).
    pub const NONE: Self = Self(0x00);
    /// Sampled trace (`0x01`).
    pub const SAMPLED: Self = Self(0x01);

    /// Returns `true` if the W3C `sampled` bit (`0x01`) is set.
    #[inline]
    pub const fn is_sampled(self) -> bool {
        (self.0 & 0x01) != 0
    }

    /// Returns a copy with the W3C `sampled` bit updated.
    #[inline]
    pub const fn with_sampled(self, sampled: bool) -> Self {
        if sampled {
            Self(self.0 | 0x01)
        } else {
            Self(self.0 & !0x01)
        }
    }

    /// Returns the raw flags byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

/// Compact 25-byte W3C Trace Context (`traceparent`) carrier propagated across
/// HTTP ingress/egress, local actors, cross-shard RPCs, and remote cluster wire frames.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// Non-zero 128-bit distributed trace identifier.
    pub trace_id: TraceId,
    /// Non-zero 64-bit parent / current span identifier.
    pub parent_id: SpanId,
    /// 8-bit W3C trace flags (bit 0 = sampled).
    pub trace_flags: TraceFlags,
}

impl TraceContext {
    /// Creates a [`TraceContext`] from explicit validated components.
    #[inline]
    pub const fn new(trace_id: TraceId, parent_id: SpanId, trace_flags: TraceFlags) -> Self {
        Self {
            trace_id,
            parent_id,
            trace_flags,
        }
    }

    /// Creates a new sampled root [`TraceContext`] derived deterministically from two seeds.
    #[inline]
    pub const fn new_root(seed_a: u64, seed_b: u64) -> Self {
        let trace_id = TraceId::generate_from_seed(seed_a, seed_b);
        let parent_id = SpanId::generate_from_seed(seed_a.wrapping_mul(31) ^ seed_b);
        Self {
            trace_id,
            parent_id,
            trace_flags: TraceFlags::SAMPLED,
        }
    }

    /// Returns the current / parent [`SpanId`].
    #[inline]
    pub const fn span_id(&self) -> SpanId {
        self.parent_id
    }

    /// Returns the W3C [`TraceFlags`].
    #[inline]
    pub const fn flags(&self) -> TraceFlags {
        self.trace_flags
    }

    /// Derives a child [`TraceContext`] preserving `trace_id` and `trace_flags` with a fresh
    /// non-zero [`SpanId`] seeded by `span_seed`.
    #[inline]
    pub const fn child(self, span_seed: u64) -> Self {
        let mixed = self.parent_id.to_u64() ^ span_seed.wrapping_add(0x517c_c1b7_2722_0a95);
        let mut next_span = SpanId::generate_from_seed(mixed);
        if next_span.to_u64() == self.parent_id.to_u64() {
            next_span = SpanId::generate_from_seed(mixed.wrapping_add(1));
        }
        Self {
            trace_id: self.trace_id,
            parent_id: next_span,
            trace_flags: self.trace_flags,
        }
    }

    /// Derives a child [`TraceContext`] preserving `trace_id` and `trace_flags` with an
    /// explicit [`SpanId`].
    #[inline]
    pub const fn with_span_id(self, span_id: SpanId) -> Self {
        Self {
            trace_id: self.trace_id,
            parent_id: span_id,
            trace_flags: self.trace_flags,
        }
    }

    /// Returns a copy with updated [`TraceFlags`].
    #[inline]
    pub const fn with_flags(mut self, flags: TraceFlags) -> Self {
        self.trace_flags = flags;
        self
    }

    /// Parses a W3C Trace Context Level 1 `traceparent` header string strictly at the byte level.
    ///
    /// Enforces lowercase ASCII hex, rejects version `0xff`, rejects all-zero `trace-id` or
    /// `parent-id`, requires exact length 55 for version `00`, and supports forward-compatible
    /// future versions (`01..=fe`) with an optional `-...` suffix.
    #[inline]
    pub fn parse_traceparent(header: &str) -> Result<Self, TraceError> {
        Self::parse_traceparent_bytes(header.as_bytes())
    }

    /// Parses a raw ASCII W3C `traceparent` byte slice.
    pub fn parse_traceparent_bytes(b: &[u8]) -> Result<Self, TraceError> {
        if b.len() < TRACEPARENT_V0_LEN {
            return Err(TraceError::InvalidLength);
        }
        let version = decode_hex_byte(b[0], b[1])?;
        if version == 0xff {
            return Err(TraceError::InvalidVersion(version));
        }
        if version == 0x00 {
            if b.len() != TRACEPARENT_V0_LEN {
                return Err(TraceError::InvalidLength);
            }
        } else if b.len() > TRACEPARENT_V0_LEN && b[TRACEPARENT_V0_LEN] != b'-' {
            return Err(TraceError::InvalidFormat);
        }

        if b[2] != b'-' || b[35] != b'-' || b[52] != b'-' {
            return Err(TraceError::InvalidFormat);
        }

        let mut trace_bytes = [0u8; 16];
        for i in 0..16 {
            trace_bytes[i] = decode_hex_byte(b[3 + i * 2], b[4 + i * 2])?;
        }
        let trace_id = TraceId::from_bytes(trace_bytes).ok_or(TraceError::InvalidTraceId)?;

        let mut span_bytes = [0u8; 8];
        for i in 0..8 {
            span_bytes[i] = decode_hex_byte(b[36 + i * 2], b[37 + i * 2])?;
        }
        let parent_id = SpanId::from_bytes(span_bytes).ok_or(TraceError::InvalidSpanId)?;

        let flags = decode_hex_byte(b[53], b[54])?;

        Ok(Self {
            trace_id,
            parent_id,
            trace_flags: TraceFlags(flags),
        })
    }

    /// Formats this context as a canonical 55-byte ASCII W3C version `00` `traceparent` byte array.
    pub const fn to_traceparent_bytes(self) -> [u8; TRACEPARENT_V0_LEN] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; TRACEPARENT_V0_LEN];
        out[0] = b'0';
        out[1] = b'0';
        out[2] = b'-';
        let trace = self.trace_id.as_bytes();
        let mut i = 0;
        while i < 16 {
            out[3 + i * 2] = HEX[(trace[i] >> 4) as usize];
            out[4 + i * 2] = HEX[(trace[i] & 0x0f) as usize];
            i += 1;
        }
        out[35] = b'-';
        let span = self.parent_id.as_bytes();
        let mut j = 0;
        while j < 8 {
            out[36 + j * 2] = HEX[(span[j] >> 4) as usize];
            out[37 + j * 2] = HEX[(span[j] & 0x0f) as usize];
            j += 1;
        }
        out[52] = b'-';
        let f = self.trace_flags.as_u8();
        out[53] = HEX[(f >> 4) as usize];
        out[54] = HEX[(f & 0x0f) as usize];
        out
    }

    /// Formats this context as a canonical 55-byte W3C version `00` `traceparent` header.
    pub fn to_traceparent(self) -> String {
        let bytes = self.to_traceparent_bytes();
        String::from_utf8(bytes.to_vec()).expect("ASCII hex traceparent is valid UTF-8")
    }

    /// Serializes this context into its compact 25-byte wire representation.
    #[inline]
    pub const fn to_bytes(self) -> [u8; TRACE_CONTEXT_WIRE_LEN] {
        let t = self.trace_id.as_bytes();
        let p = self.parent_id.as_bytes();
        [
            t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], t[8], t[9], t[10], t[11], t[12], t[13],
            t[14], t[15], p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], self.trace_flags.0,
        ]
    }

    /// Deserializes and validates a 25-byte binary [`TraceContext`].
    pub const fn from_bytes(bytes: &[u8; TRACE_CONTEXT_WIRE_LEN]) -> Result<Self, TraceError> {
        let t = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ];
        let p = [
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ];
        let Some(trace_id) = TraceId::from_bytes(t) else {
            return Err(TraceError::InvalidTraceId);
        };
        let Some(parent_id) = SpanId::from_bytes(p) else {
            return Err(TraceError::InvalidSpanId);
        };
        Ok(Self {
            trace_id,
            parent_id,
            trace_flags: TraceFlags(bytes[24]),
        })
    }

    /// Deserializes a binary [`TraceContext`] from a slice of exact length [`TRACE_CONTEXT_WIRE_LEN`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, TraceError> {
        let arr: &[u8; TRACE_CONTEXT_WIRE_LEN] =
            slice.try_into().map_err(|_| TraceError::InvalidLength)?;
        Self::from_bytes(arr)
    }
}

impl fmt::Display for TraceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_traceparent())
    }
}

impl fmt::Debug for TraceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TraceContext({})", self.to_traceparent())
    }
}

impl FromStr for TraceContext {
    type Err = TraceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_traceparent(s)
    }
}

#[cfg(feature = "std")]
mod ambient {
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    std::thread_local! {
        static HAS_TRACE_CONTEXT: Cell<bool> = const { Cell::new(false) };
        static CURRENT_TRACE_CONTEXT: Cell<Option<TraceContext>> = const { Cell::new(None) };
    }

    static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

    #[inline]
    fn wall_nanos() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15)
    }

    /// Generates a fresh non-zero 64-bit W3C [`SpanId`].
    #[inline]
    pub fn fresh_span_id() -> SpanId {
        let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
        SpanId::generate_from_seed(seq ^ wall_nanos())
    }

    /// Generates a fresh sampled root W3C [`TraceContext`] with non-zero trace and span IDs.
    #[inline]
    pub fn fresh_trace_context() -> TraceContext {
        let seq_a = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let seq_b = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = wall_nanos();
        TraceContext::new_root(seq_a ^ nanos, seq_b ^ nanos.rotate_left(29))
    }

    /// Fast 1-byte check returning `true` when an ambient thread-local [`TraceContext`] is active.
    #[inline]
    pub fn has_ambient_trace() -> bool {
        HAS_TRACE_CONTEXT.with(Cell::get)
    }

    /// Clears any leaked ambient thread-local [`TraceContext`] (cold defensive path).
    #[cold]
    #[inline(never)]
    pub fn clear_ambient_trace() {
        CURRENT_TRACE_CONTEXT.with(|slot| slot.set(None));
        HAS_TRACE_CONTEXT.with(|flag| flag.set(false));
    }

    /// Returns the ambient [`TraceContext`] active on the current thread.
    #[inline]
    pub fn current_trace_context() -> Option<TraceContext> {
        if !HAS_TRACE_CONTEXT.with(Cell::get) {
            return None;
        }
        CURRENT_TRACE_CONTEXT.with(Cell::get)
    }

    /// RAII scope guard restoring the previous thread-local [`TraceContext`] on drop (including unwinds).
    #[derive(Debug)]
    pub struct TraceScopeGuard {
        prev: Option<TraceContext>,
        changed: bool,
    }

    impl Drop for TraceScopeGuard {
        #[inline]
        fn drop(&mut self) {
            if self.changed {
                CURRENT_TRACE_CONTEXT.with(|slot| slot.set(self.prev));
                HAS_TRACE_CONTEXT.with(|flag| flag.set(self.prev.is_some()));
            } else if HAS_TRACE_CONTEXT.with(Cell::get) {
                // Defensive restore in case caller leaked an inner TraceScopeGuard via mem::forget.
                CURRENT_TRACE_CONTEXT.with(|slot| slot.set(None));
                HAS_TRACE_CONTEXT.with(|flag| flag.set(false));
            }
        }
    }

    /// Installs `trace` as the ambient thread-local [`TraceContext`] for the lifetime of the
    /// returned [`TraceScopeGuard`] (synchronous scopes only; for async futures use
    /// [`with_trace_context`]).
    #[inline]
    pub fn enter_trace_context(trace: Option<TraceContext>) -> TraceScopeGuard {
        if trace.is_none() && !HAS_TRACE_CONTEXT.with(Cell::get) {
            return TraceScopeGuard {
                prev: None,
                changed: false,
            };
        }
        let prev = CURRENT_TRACE_CONTEXT.with(|slot| slot.replace(trace));
        HAS_TRACE_CONTEXT.with(|flag| flag.set(trace.is_some()));
        TraceScopeGuard {
            prev,
            changed: true,
        }
    }

    /// Future wrapper binding `trace` to the shared thread-local slot across every `poll`.
    pub struct WithTraceContext<F> {
        trace: Option<TraceContext>,
        inner: F,
    }

    impl<F> WithTraceContext<F> {
        /// Wraps `inner` so every `poll` runs with `trace` installed in the thread-local slot.
        #[inline]
        pub const fn new(trace: Option<TraceContext>, inner: F) -> Self {
            Self { trace, inner }
        }
    }

    impl<F> fmt::Debug for WithTraceContext<F> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WithTraceContext")
                .field("trace", &self.trace)
                .finish_non_exhaustive()
        }
    }

    impl<F: Future + Unpin> Future for WithTraceContext<F> {
        type Output = F::Output;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let _guard = enter_trace_context(self.trace);
            Pin::new(&mut self.inner).poll(cx)
        }
    }

    /// Runs `fut` with `trace` installed as the ambient thread-local [`TraceContext`] across every
    /// poll, restoring the previous thread-local context at every `.await` yield, completion, drop,
    /// or panic unwind (zero heap allocation, zero `unsafe`).
    pub async fn with_trace_context<F: Future>(trace: Option<TraceContext>, fut: F) -> F::Output {
        let mut fut = pin!(fut);
        poll_fn(|cx| {
            let _guard = enter_trace_context(trace);
            fut.as_mut().poll(cx)
        })
        .await
    }
}

#[cfg(feature = "std")]
pub use ambient::{
    TraceScopeGuard, WithTraceContext, clear_ambient_trace, current_trace_context,
    enter_trace_context, fresh_span_id, fresh_trace_context, has_ambient_trace, with_trace_context,
};

/// Returns `None` in pure `#![no_std]` builds without `feature = "std"`.
#[cfg(not(feature = "std"))]
#[inline]
pub fn current_trace_context() -> Option<TraceContext> {
    None
}

#[cfg(feature = "http")]
mod http_bridge {
    use http::{HeaderMap, HeaderName, HeaderValue};

    use super::*;

    /// Extracts and validates an incoming W3C `traceparent` header from `headers`, if present.
    pub fn extract_traceparent_header(headers: &HeaderMap) -> Option<TraceContext> {
        let raw = headers.get(TRACEPARENT_HEADER)?.to_str().ok()?.trim();
        TraceContext::parse_traceparent(raw).ok()
    }

    /// Extracts a W3C `traceparent` header into a child [`TraceContext`] with a fresh span ID,
    /// or generates a fresh sampled root [`TraceContext`] if absent or malformed.
    pub fn extract_or_new_trace_context(headers: &HeaderMap) -> TraceContext {
        if let Some(parent) = extract_traceparent_header(headers) {
            return parent.with_span_id(fresh_span_id());
        }
        fresh_trace_context()
    }

    /// Injects `trace` as a canonical W3C `traceparent` header into `headers`.
    pub fn inject_traceparent_header(headers: &mut HeaderMap, trace: TraceContext) {
        let formatted = trace.to_traceparent();
        if let Ok(val) = HeaderValue::from_str(&formatted) {
            headers.insert(HeaderName::from_static(TRACEPARENT_HEADER), val);
        }
    }
}

#[cfg(feature = "http")]
pub use http_bridge::{
    extract_or_new_trace_context, extract_traceparent_header, inject_traceparent_header,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_format_and_wire_roundtrip_and_rejections() {
        let sample = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tc = TraceContext::parse_traceparent(sample).expect("valid W3C traceparent");
        assert_eq!(tc.to_traceparent(), sample);
        assert_eq!(sample.parse::<TraceContext>(), Ok(tc));
        assert!(tc.flags().is_sampled());
        assert_eq!(tc.span_id(), tc.parent_id);

        let raw = tc.to_bytes();
        assert_eq!(raw.len(), TRACE_CONTEXT_WIRE_LEN);
        assert_eq!(TraceContext::from_bytes(&raw), Ok(tc));
        assert_eq!(TraceContext::from_slice(&raw), Ok(tc));

        // Forward-compatible version 01 with suffix.
        let future = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-extra";
        let parsed_future = TraceContext::parse_traceparent(future).expect("forward-compat v01");
        assert_eq!(parsed_future.trace_id, tc.trace_id);
        assert!(!parsed_future.flags().is_sampled());

        // Spec rejections: version ff, uppercase hex, all-zero trace/span, bad length, UTF-8.
        assert_eq!(
            TraceContext::parse_traceparent(
                "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            ),
            Err(TraceError::InvalidVersion(0xff))
        );
        assert_eq!(
            TraceContext::parse_traceparent(
                "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
            ),
            Err(TraceError::InvalidHex)
        );
        assert_eq!(
            TraceContext::parse_traceparent(
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
            ),
            Err(TraceError::InvalidTraceId)
        );
        assert_eq!(
            TraceContext::parse_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
            ),
            Err(TraceError::InvalidSpanId)
        );
        assert!(TraceContext::parse_traceparent("00-🦀-00f067aa0ba902b7-01").is_err());
        assert!(TraceId::from_u128(0).is_none());
        assert!(SpanId::from_u64(0).is_none());
    }

    #[cfg(feature = "std")]
    #[test]
    fn shared_tls_scope_restores_on_nested_and_forgotten_guards() {
        assert!(current_trace_context().is_none());
        let root = fresh_trace_context();
        let child = root.child(42);
        assert_eq!(child.trace_id, root.trace_id);
        assert_ne!(child.parent_id, root.parent_id);

        {
            let _g1 = enter_trace_context(Some(root));
            assert_eq!(current_trace_context(), Some(root));
            assert!(has_ambient_trace());
            {
                let _g2 = enter_trace_context(Some(child));
                assert_eq!(current_trace_context(), Some(child));
            }
            assert_eq!(current_trace_context(), Some(root));
        }
        assert!(current_trace_context().is_none());
        assert!(!has_ambient_trace());

        // Leaked inner guard is defensively cleaned up by outer no-op guard.
        {
            let _outer = enter_trace_context(None);
            let leaked = enter_trace_context(Some(root));
            core::mem::forget(leaked);
            assert_eq!(current_trace_context(), Some(root));
        }
        assert!(current_trace_context().is_none());
    }

    #[cfg(feature = "http")]
    #[test]
    fn http_header_extract_and_inject_roundtrip() {
        let mut headers = http::HeaderMap::new();
        let root = extract_or_new_trace_context(&headers);
        inject_traceparent_header(&mut headers, root);
        let child = extract_or_new_trace_context(&headers);
        assert_eq!(child.trace_id, root.trace_id);
        assert_ne!(child.parent_id, root.parent_id);
        assert_eq!(child.trace_flags, root.trace_flags);
    }
}
