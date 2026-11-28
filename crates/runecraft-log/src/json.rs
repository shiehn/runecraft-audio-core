//! D4: the line format. One JSON object per line, the shared schema of core, host and app:
//! `ts, mono, level, area, thread, seq, pid, comp, corr, msg, fields`. Hand-written (no third-party code, D1); every
//! string is escaped per RFC 8259, a non-finite float is `null`.

use crate::Value;
use std::fmt::Write as _;

/// A JSON string literal of `s`, appended to `out`.
pub(crate) fn push_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                let mut b = String::new();
                let _ = write!(b, "\\u{:04x}", c as u32);
                out.extend_from_slice(b.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

pub(crate) fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut b = itoa_buf();
    out.extend_from_slice(fmt_u64(&mut b, v));
}

fn itoa_buf() -> [u8; 20] {
    [0u8; 20]
}

fn fmt_u64(buf: &mut [u8; 20], mut v: u64) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

pub(crate) fn push_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::U64(x) => push_u64(out, *x),
        Value::I64(x) => {
            if *x < 0 {
                out.push(b'-');
            }
            push_u64(out, x.unsigned_abs());
        }
        Value::F64(x) if x.is_finite() => {
            let mut s = String::new();
            let _ = write!(s, "{x}");
            out.extend_from_slice(s.as_bytes());
        }
        Value::F64(_) | Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Str(s) => push_str(out, s),
    }
}

/// The fixed head of a line, through `"fields":` (the caller writes the object and `}\n`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn push_head(
    out: &mut Vec<u8>,
    ts_ns: u64,
    mono_ns: u64,
    level: &str,
    area: &str,
    thread: Option<&str>,
    seq: u64,
    pid: u32,
    comp: &str,
    corr: Option<&str>,
    msg: &str,
) {
    out.extend_from_slice(b"{\"ts\":");
    push_str(out, &format_ts(ts_ns));
    out.extend_from_slice(b",\"mono\":");
    push_u64(out, mono_ns);
    out.extend_from_slice(b",\"level\":");
    push_str(out, level);
    out.extend_from_slice(b",\"area\":");
    push_str(out, area);
    out.extend_from_slice(b",\"thread\":");
    match thread {
        Some(t) => push_str(out, t),
        None => out.extend_from_slice(b"null"),
    }
    out.extend_from_slice(b",\"seq\":");
    push_u64(out, seq);
    out.extend_from_slice(b",\"pid\":");
    push_u64(out, u64::from(pid));
    out.extend_from_slice(b",\"comp\":");
    push_str(out, comp);
    out.extend_from_slice(b",\"corr\":");
    match corr {
        Some(c) => push_str(out, c),
        None => out.extend_from_slice(b"null"),
    }
    out.extend_from_slice(b",\"msg\":");
    push_str(out, msg);
    out.extend_from_slice(b",\"fields\":");
}

pub(crate) fn push_fields<'a>(
    out: &mut Vec<u8>,
    fields: impl Iterator<Item = (&'a str, &'a Value)>,
) {
    out.push(b'{');
    let mut first = true;
    for (k, v) in fields {
        if !first {
            out.push(b',');
        }
        first = false;
        push_str(out, k);
        out.push(b':');
        push_value(out, v);
    }
    out.push(b'}');
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `ts` (D4): UTC ISO-8601 with microseconds, `2026-11-10T21:04:05.123456Z`.
pub fn format_ts(ts_ns: u64) -> String {
    let secs = (ts_ns / 1_000_000_000) as i64;
    let micros = (ts_ns % 1_000_000_000) / 1000;
    let (y, mo, d) = civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

/// The file stamp (D5): `20261110T210405Z`.
pub fn utc_stamp(ts_ns: u64) -> String {
    let secs = (ts_ns / 1_000_000_000) as i64;
    let (y, mo, d) = civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}{mo:02}{d:02}T{:02}{:02}{:02}Z",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_utc_iso() {
        assert_eq!(format_ts(0), "1970-01-01T00:00:00.000000Z");
        // 2026-11-10T21:04:05.123456Z = 1794344645 s.
        assert_eq!(
            format_ts(1_794_344_645_123_456_789),
            "2026-11-10T21:04:05.123456Z"
        );
        assert_eq!(utc_stamp(1_794_344_645_000_000_000), "20261110T210405Z");
        // A leap day.
        assert_eq!(&format_ts(951_782_400_000_000_000)[..10], "2000-02-29");
    }

    #[test]
    fn strings_are_escaped() {
        let mut out = Vec::new();
        push_str(&mut out, "a\"b\\c\nd\u{1}e\u{2028}é");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\"a\\\"b\\\\c\\nd\\u0001e\\u2028é\""
        );
        let mut out = Vec::new();
        push_value(&mut out, &Value::I64(-42));
        push_value(&mut out, &Value::F64(f64::NAN));
        push_value(&mut out, &Value::U64(u64::MAX));
        assert_eq!(out, b"-42null18446744073709551615");
    }
}
