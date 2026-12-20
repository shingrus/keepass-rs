use base64::{engine::general_purpose as base64_engine, Engine as _};
use chrono::{NaiveDateTime, Timelike};
use serde::{Deserialize, Serialize, Serializer};

/// In KDBX4, timestamps are stored as seconds, Base64 encoded, since 0001-01-01 00:00:00.
/// This function returns the epoch baseline used by KDBX for date serialization.
pub fn get_epoch_baseline() -> chrono::NaiveDateTime {
    #[allow(clippy::unwrap_used)] // This is a known constant, so unwrap is safe here.
    chrono::NaiveDateTime::parse_from_str("0001-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S").unwrap()
}

#[derive(Debug, Clone, Copy)]
pub enum TimestampMode {
    Base64,
    Iso8601,
}

#[derive(Debug)]
pub struct Timestamp {
    pub mode: TimestampMode,
    pub time: NaiveDateTime,
}

impl Timestamp {
    pub fn new_base64(time: NaiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Base64,
            time,
        }
    }

    pub fn new_iso8601(time: NaiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Iso8601,
            time,
        }
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Timestamp::new_base64(NaiveDateTime::default())
    }
}

impl From<Timestamp> for NaiveDateTime {
    fn from(t: Timestamp) -> Self {
        t.time
    }
}

impl From<NaiveDateTime> for Timestamp {
    fn from(t: NaiveDateTime) -> Self {
        // always use base64 for serialization since that seems to be most compatible with keepass
        Timestamp::new_base64(t)
    }
}

/// What a timestamp that cannot be read at all is taken for where the data model needs a time: the
/// Unix epoch, 1970-01-01T00:00:00
///
/// It is a fixed value (never "now"), so that opening a file twice gives the same result. Where the
/// data model has an optional time, a time that cannot be read is absent instead (see
/// [`cs_opt_timestamp`]); this is only for the ones that are required, that is, the time at which
/// an entry or group expires.
pub fn fallback_timestamp() -> NaiveDateTime {
    NaiveDateTime::default()
}

/// The latest time KDBX can hold, 9999-12-31T23:59:59
fn latest_timestamp() -> NaiveDateTime {
    chrono::NaiveDate::from_ymd_opt(9999, 12, 31)
        .and_then(|d| d.and_hms_opt(23, 59, 59))
        .unwrap_or(NaiveDateTime::MAX)
}

/// The time that a number of seconds since 0001-01-01T00:00:00 is, clamped to the range of times
/// from that one to 9999-12-31T23:59:59 (the range of a .NET `DateTime`, which KeePass uses)
fn timestamp_from_seconds(seconds: i64) -> NaiveDateTime {
    let baseline = get_epoch_baseline();

    if seconds <= 0 {
        return baseline;
    }

    chrono::Duration::try_seconds(seconds)
        .and_then(|d| baseline.checked_add_signed(d))
        .map_or_else(latest_timestamp, |t| t.min(latest_timestamp()))
}

/// Parse an ISO 8601 time: `2023-10-05T12:34:56Z` as KeePass writes it, and the variants that
/// other writers produce: fractional seconds (cut off: KDBX times are whole seconds, and what is
/// kept in memory must be what is read again after saving), no `Z` (taken to be UTC) or a numeric
/// offset (converted to UTC).
fn parse_iso8601(t: &str) -> Option<NaiveDateTime> {
    let parsed = NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%SZ")
        .ok()
        // `Z` or an offset
        .or_else(|| {
            chrono::DateTime::parse_from_rfc3339(t)
                .ok()
                .map(|dt| dt.naive_utc())
        })
        // no `Z`, with or without fractional seconds
        .or_else(|| NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f").ok())?;

    // whole seconds
    let parsed = parsed.with_nanosecond(0)?;

    // the range of times KDBX can hold (an offset can move a time out of it)
    Some(parsed.clamp(get_epoch_baseline(), latest_timestamp()))
}

/// Parse the Base64 encoded 64-bit number of seconds since 0001-01-01T00:00:00
fn parse_base64(t: &str) -> Option<NaiveDateTime> {
    let v = base64_engine::STANDARD.decode(t).ok()?;

    // KeePass reads a shorter value as if it were padded with zeros, and ignores what follows the
    // eighth byte.
    let mut a = [0u8; 8];
    for (to, from) in a.iter_mut().zip(v.iter()) {
        *to = *from;
    }

    Some(timestamp_from_seconds(i64::from_le_bytes(a)))
}

impl Timestamp {
    /// Read a timestamp as leniently as possible, or `None` if it cannot be read at all
    ///
    /// A user needs their vault more than a correct modification time, so a time that cannot be
    /// read does not make the file unreadable:
    ///
    /// - ISO 8601 times with fractional seconds (cut off, times are whole seconds), without the
    ///   `Z` or with a numeric offset are accepted (an offset is converted to UTC)
    /// - Base64 shorter than 8 bytes is padded with zeros, longer than 8 bytes is cut to 8
    /// - a number of seconds beyond what can be represented is clamped to 0001-01-01T00:00:00 or
    ///   9999-12-31T23:59:59
    /// - empty is 0001-01-01T00:00:00, as KeePass reads it
    /// - anything else is `None`: there is no time to be had from it, and none is made up
    ///
    /// A time that is valid as KeePass writes it is read as it always was.
    pub fn parse_opt(t: &str) -> Option<Timestamp> {
        let t = t.trim();

        // Some writers leave a timestamp empty when it does not apply: Passbolt's
        // KDBX export puts `<ExpiryTime></ExpiryTime>` on every entry that never
        // expires. KeePass reads that as the epoch baseline, so do the same here.
        if t.is_empty() {
            return Some(Timestamp::new_base64(get_epoch_baseline()));
        }

        if let Some(ndt) = parse_iso8601(t) {
            return Some(Timestamp::new_iso8601(ndt));
        }

        // If we don't have a valid ISO 8601 string, assume we have found a Base64 encoded int.
        parse_base64(t).map(Timestamp::new_base64)
    }

    /// [`Timestamp::parse_opt`], and the Unix epoch (see [`fallback_timestamp`]) for what cannot
    /// be read: for a time that the data model requires
    pub fn parse_lenient(t: &str) -> Timestamp {
        Timestamp::parse_opt(t).unwrap_or_else(|| Timestamp::new_base64(fallback_timestamp()))
    }
}

/// For `Option<Timestamp>` fields: an element that is absent or empty, or whose text cannot be
/// read as a time (see [`Timestamp::parse_opt`]), is `None`, not a time that was made up
///
/// Used as `#[serde(default, with = "cs_opt_timestamp")]`; it writes as `cs_opt_string` does.
pub mod cs_opt_timestamp {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::Timestamp;

    pub fn serialize<S>(data: &Option<Timestamp>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match data {
            Some(v) => v.serialize(s),
            None => s.serialize_str(""), // this will make quick-xml serialize as <Tag></Tag>
        }
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Option<Timestamp>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Option::<String>::deserialize(d)?
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| Timestamp::parse_opt(&s)))
    }
}

/// For an `Option<Timestamp>` field that is `Some` for an empty element (0001-01-01T00:00:00, as
/// KeePass reads it) and `None` for text that cannot be read as a time
pub fn deserialize_opt_empty_is_baseline<'de, D>(d: D) -> Result<Option<Timestamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?.and_then(|s| Timestamp::parse_opt(&s)))
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let t = String::deserialize(deserializer)?;

        Ok(Timestamp::parse_lenient(&t))
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.mode {
            TimestampMode::Iso8601 => {
                let s = self.time.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                serializer.serialize_str(&s)
            }
            TimestampMode::Base64 => {
                let duration = self.time - get_epoch_baseline();
                let seconds = duration.num_seconds();
                let b = seconds.to_le_bytes();
                let b64 = base64_engine::STANDARD.encode(b);
                serializer.serialize_str(&b64)
            }
        }
    }
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_timestamp_iso8601() {
        let ts_str = "2023-10-05T12:34:56Z";
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(
            ts.time,
            NaiveDateTime::parse_from_str("2023-10-05T12:34:56", "%Y-%m-%dT%H:%M:%S").unwrap()
        );
        match ts.mode {
            TimestampMode::Iso8601 => (),
            _ => panic!("Expected Iso8601 mode"),
        }
    }

    #[test]
    fn test_deserialize_timestamp_base64() {
        let ts_str = "AQAAAAAAAAA="; // Base64 for 1 second since epoch
        let ts: Timestamp = quick_xml::de::from_str(ts_str).unwrap();
        assert_eq!(ts.time, get_epoch_baseline() + chrono::Duration::seconds(1));
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    fn parse(t: &str) -> Timestamp {
        use serde::de::value::{Error, StrDeserializer};
        use serde::de::IntoDeserializer;

        let de: StrDeserializer<'_, Error> = t.into_deserializer();
        Timestamp::deserialize(de).unwrap()
    }

    fn at(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap()
    }

    fn base64_of(bytes: &[u8]) -> String {
        base64_engine::STANDARD.encode(bytes)
    }

    #[test]
    fn test_deserialize_empty_timestamp_is_the_baseline() {
        for t in ["", "  ", "\n"] {
            let ts = parse(t);
            assert_eq!(ts.time, get_epoch_baseline());
            assert!(matches!(ts.mode, TimestampMode::Base64));
        }
    }

    /// KeePass reads a short value as if padded with zeros, and ignores what follows 8 bytes
    #[test]
    fn test_deserialize_short_and_long_base64_timestamps() {
        // 4 bytes: 1 second
        assert_eq!(
            parse("AQAAAA==").time,
            get_epoch_baseline() + chrono::Duration::seconds(1)
        );
        assert_eq!(
            parse(&base64_of(&[1, 1])).time,
            get_epoch_baseline() + chrono::Duration::seconds(257)
        );
        // 1 byte, and no bytes
        assert_eq!(
            parse(&base64_of(&[5])).time,
            get_epoch_baseline() + chrono::Duration::seconds(5)
        );
        assert_eq!(parse(&base64_of(&[])).time, get_epoch_baseline());

        // 10 bytes: the first 8 are the number
        let mut ten = 1i64.to_le_bytes().to_vec();
        ten.extend([0xff, 0xff]);
        assert_eq!(
            parse(&base64_of(&ten)).time,
            get_epoch_baseline() + chrono::Duration::seconds(1)
        );
    }

    /// Values beyond 0001-01-01T00:00:00 ... 9999-12-31T23:59:59 are clamped, never an error
    #[test]
    fn test_deserialize_out_of_range_base64_timestamp_is_clamped() {
        for seconds in [
            i64::MAX,
            i64::MAX / 1000 + 1,
            1 << 50,
            8_000_000_000_000,
            315_537_897_600,
        ] {
            assert_eq!(
                parse(&base64_of(&seconds.to_le_bytes())).time,
                at("9999-12-31T23:59:59"),
                "{} seconds",
                seconds
            );
        }
        for seconds in [i64::MIN, -(1 << 50), -1] {
            assert_eq!(
                parse(&base64_of(&seconds.to_le_bytes())).time,
                get_epoch_baseline(),
                "{} seconds",
                seconds
            );
        }

        // the last second that is in range is kept
        assert_eq!(
            parse(&base64_of(&315_537_897_599i64.to_le_bytes())).time,
            at("9999-12-31T23:59:59")
        );
        assert_eq!(
            parse(&base64_of(&315_537_897_598i64.to_le_bytes())).time,
            at("9999-12-31T23:59:58")
        );
        for seconds in [0i64, 1, 63_000_000_000] {
            assert_eq!(
                parse(&base64_of(&seconds.to_le_bytes())).time,
                get_epoch_baseline() + chrono::Duration::seconds(seconds)
            );
        }
    }

    #[test]
    fn test_deserialize_iso8601_variants() {
        let expected = at("2023-10-05T12:34:56");
        for t in [
            "2023-10-05T12:34:56Z",
            "2023-10-05T12:34:56",
            "2023-10-05T12:34:56.000Z",
            "2023-10-05T12:34:56.789Z",
            "2023-10-05T12:34:56.789123456Z",
            "2023-10-05T12:34:56.789",
            "2023-10-05T12:34:56+00:00",
            "2023-10-05T12:34:56.5+00:00",
            "2023-10-05T14:34:56+02:00",
            "2023-10-05T14:34:56.25+02:00",
            "2023-10-05T07:04:56-05:30",
            " 2023-10-05T12:34:56Z\n",
        ] {
            let ts = parse(t);
            // the whole time, fractions of a second included: what is in memory is what is read
            // again after saving
            assert_eq!(ts.time, expected, "{}", t);
            assert!(matches!(ts.mode, TimestampMode::Iso8601), "{}", t);
        }

        // fractions are cut off, not rounded
        assert_eq!(parse("2023-10-05T12:34:56.999999999Z").time, expected);
        assert_eq!(parse("2023-10-05T12:34:56.999").time, expected);

        // an offset can move a time out of the range
        assert_eq!(parse("0001-01-01T00:00:00+02:00").time, get_epoch_baseline());
        assert_eq!(parse("9999-12-31T23:59:59-02:00").time, at("9999-12-31T23:59:59"));
        assert_eq!(parse("0000-06-01T00:00:00Z").time, get_epoch_baseline());
    }

    const GARBAGE: [&str; 10] = [
        "garbage",
        "not a date at all",
        "2023-10-05",
        "2023-13-45T99:99:99Z",
        "12345-01-01T00:00:00Z",
        "2023-10-05 12:34:56",
        "!!!!",
        "AQAAAAAAAAA=junk",
        "\u{1f600}",
        "-",
    ];

    /// Anything that is neither a date nor Base64 is no time at all, and never an error
    #[test]
    fn test_garbage_is_not_a_timestamp() {
        for t in GARBAGE {
            assert!(Timestamp::parse_opt(t).is_none(), "{:?}", t);
            // the same every time
            assert!(Timestamp::parse_opt(t).is_none(), "{:?}", t);
        }
    }

    /// Where a time is required, what cannot be read is the Unix epoch
    #[test]
    fn test_garbage_is_the_unix_epoch_where_a_time_is_required() {
        for t in GARBAGE {
            let ts = parse(t);
            assert_eq!(ts.time, at("1970-01-01T00:00:00"), "{:?}", t);
            assert!(matches!(ts.mode, TimestampMode::Base64), "{:?}", t);
            assert_eq!(parse(t).time, ts.time);
            assert_eq!(Timestamp::parse_lenient(t).time, ts.time);
        }
        assert_eq!(fallback_timestamp(), at("1970-01-01T00:00:00"));
    }

    /// What is read from an element, as a field that is optional in the data model and as one
    /// that is required
    #[derive(Deserialize)]
    #[serde(rename = "Times")]
    struct Fields {
        #[serde(default, with = "cs_opt_timestamp", rename = "Optional")]
        optional: Option<Timestamp>,
        #[serde(default, rename = "Required")]
        required: Timestamp,
    }

    fn fields(text: &str) -> Fields {
        let text = text.replace('&', "&amp;").replace('<', "&lt;");
        quick_xml::de::from_str(&format!(
            "<Times><Optional>{}</Optional><Required>{}</Required></Times>",
            text, text
        ))
        .unwrap()
    }

    /// The cases that are lenient, in one table: what an optional field and a required field
    /// make of the text, and what is written back
    #[test]
    fn test_lenient_cases() {
        let epoch = at("1970-01-01T00:00:00");
        let baseline = get_epoch_baseline();
        let one_second = baseline + chrono::Duration::seconds(1);
        let last = at("9999-12-31T23:59:59");
        let base64_of_seconds = |s: i64| base64_of(&s.to_le_bytes());

        // (what, text, optional field, required field, what is written for the time that was read)
        let cases: Vec<(&str, String, Option<NaiveDateTime>, NaiveDateTime, &str)> = vec![
            ("garbage", "garbage".into(), None, epoch, ""),
            ("not base64", "!!not base64!!".into(), None, epoch, ""),
            (
                "short base64",
                "AQAAAA==".into(),
                Some(one_second),
                one_second,
                "AQAAAAAAAAA=",
            ),
            (
                "long base64",
                base64_of(&[1, 0, 0, 0, 0, 0, 0, 0, 9, 9]),
                Some(one_second),
                one_second,
                "AQAAAAAAAAA=",
            ),
            (
                "fractional",
                "2023-10-05T12:34:56.789Z".into(),
                Some(at("2023-10-05T12:34:56")),
                at("2023-10-05T12:34:56"),
                "2023-10-05T12:34:56Z",
            ),
            (
                "offset",
                "2023-10-05T14:34:56+02:00".into(),
                Some(at("2023-10-05T12:34:56")),
                at("2023-10-05T12:34:56"),
                "2023-10-05T12:34:56Z",
            ),
            (
                "no Z",
                "2023-10-05T12:34:56".into(),
                Some(at("2023-10-05T12:34:56")),
                at("2023-10-05T12:34:56"),
                "2023-10-05T12:34:56Z",
            ),
            (
                "negative",
                base64_of_seconds(-1),
                Some(baseline),
                baseline,
                "AAAAAAAAAAA=",
            ),
            (
                "negative, the lowest",
                base64_of_seconds(i64::MIN),
                Some(baseline),
                baseline,
                "AAAAAAAAAAA=",
            ),
            (
                "2^62",
                base64_of_seconds(1 << 62),
                Some(last),
                last,
                "//////////8=",
            ),
        ];

        for (what, text, optional, required, _written) in &cases {
            let f = fields(text);
            assert_eq!(f.optional.as_ref().map(|t| t.time), *optional, "{}", what);
            assert_eq!(f.required.time, *required, "{}", what);
        }

        // the time that was read is written back as whole seconds, in the form it was read, and
        // is the same again when it is read from that
        for (what, text, optional, _, written) in &cases {
            let Some(time) = optional else { continue };
            let ts = Timestamp::parse_opt(text).unwrap();
            let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
            let again = parse(
                serialized
                    .trim_start_matches("<Test>")
                    .trim_end_matches("</Test>"),
            );
            assert_eq!(again.time, *time, "{}", what);
            if text.starts_with("2023") {
                assert_eq!(serialized, format!("<Test>{}</Test>", written), "{}", what);
            }
        }

        // an optional field that is absent or empty is `None`; a required one that is absent is
        // the Unix epoch (the default of the field) and one that is empty the baseline
        let f: Fields = quick_xml::de::from_str("<Times></Times>").unwrap();
        assert!(f.optional.is_none());
        assert_eq!(f.required.time, epoch);
        for empty in ["", "  "] {
            let f = fields(empty);
            assert!(f.optional.is_none());
            assert_eq!(f.required.time, baseline);
        }
        let f: Fields = quick_xml::de::from_str("<Times><Optional/><Required/></Times>").unwrap();
        assert!(f.optional.is_none());
        assert_eq!(f.required.time, baseline);
    }

    #[test]
    fn test_opt_timestamp_is_written_as_an_optional_string_is() {
        #[derive(Serialize)]
        struct Written {
            #[serde(with = "cs_opt_timestamp")]
            some: Option<Timestamp>,
            #[serde(with = "cs_opt_timestamp")]
            none: Option<Timestamp>,
        }
        let xml = quick_xml::se::to_string(&Written {
            some: Some(Timestamp::new_base64(
                get_epoch_baseline() + chrono::Duration::seconds(1),
            )),
            none: None,
        })
        .unwrap();
        assert_eq!(xml, "<Written><some>AQAAAAAAAAA=</some><none/></Written>");
    }

    /// What KeePass writes is read as it always was, and written back as it was
    #[test]
    fn test_valid_timestamps_round_trip() {
        for seconds in [0i64, 1, 63_000_000_000, 63_850_000_000, 315_537_897_599] {
            let encoded = base64_of(&seconds.to_le_bytes());
            let ts = parse(&encoded);
            assert!(matches!(ts.mode, TimestampMode::Base64));
            let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
            assert_eq!(serialized, format!("<Test>{}</Test>", encoded));
        }

        let ts = parse("2023-10-05T12:34:56Z");
        assert_eq!(
            quick_xml::se::to_string(&Test(ts)).unwrap(),
            "<Test>2023-10-05T12:34:56Z</Test>"
        );
    }

    #[test]
    fn test_serialize_timestamp_iso8601() {
        let ts = Timestamp {
            mode: TimestampMode::Iso8601,
            time: NaiveDateTime::parse_from_str("2023-10-05T12:34:56", "%Y-%m-%dT%H:%M:%S").unwrap(),
        };
        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>2023-10-05T12:34:56Z</Test>");
    }

    #[test]
    fn test_serialize_timestamp_base64() {
        let ts = Timestamp {
            mode: TimestampMode::Base64,
            time: get_epoch_baseline() + chrono::Duration::seconds(1),
        };

        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>AQAAAAAAAAA=</Test>");
    }
}
