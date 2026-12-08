use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_segment_names() {
        assert_eq!(
            parse_segment_name("202601010000000-1000.mp4"),
            Some((202601010000000, 1000))
        );
        assert_eq!(parse_segment_name("1234567890123-1.mp4"), Some((1234567890123, 1)));
        assert_eq!(
            parse_segment_name("1234567890123-60000.mp4"),
            Some((1234567890123, 60000))
        );
    }

    #[test]
    fn bad_segment_names() {
        assert_eq!(parse_segment_name("20260101000000-1000.mp4"), None);
        assert_eq!(parse_segment_name("2026010100000001-1000.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000-0.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000-01.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000-60001.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000-1000.MP4"), None);
        assert_eq!(parse_segment_name("202601010000000-10-00.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000.mp4"), None);
        assert_eq!(parse_segment_name("202601010000000--1.mp4"), None);
    }

    #[test]
    fn camera_valid() {
        assert!(valid_camera("cam-1"));
        assert!(valid_camera("a"));
        assert!(valid_camera("abc123"));
        assert!(!valid_camera(""));
        assert!(!valid_camera("CAM"));
        assert!(!valid_camera("has space"));
    }

    #[test]
    fn hold_overlap() {
        assert!(overlaps(100, 200, 150, 10));
        assert!(overlaps(100, 200, 90, 20));
        assert!(overlaps(100, 200, 190, 20));
        assert!(!overlaps(100, 200, 200, 10));
        assert!(!overlaps(100, 200, 99, 1));
    }

    #[test]
    fn clock_parsing() {
        assert_eq!(parse_clock_bytes(b"1700000000000"), Some(1700000000000));
        assert_eq!(parse_clock_bytes(b"1700000000000.5"), None);
        assert_eq!(parse_clock_bytes(b"abc"), None);
        assert_eq!(parse_clock_bytes(b""), None);
        assert_eq!(parse_clock_bytes(b"   \n"), None);
        assert_eq!(parse_clock_bytes(b"12 34"), None);
    }

    #[test]
    fn state_roundtrip_and_corruption() {
        let mut st = State::ready();
        st.policy = Some(Policy {
            reserve: 10,
            cameras: {
                let mut m = BTreeMap::new();
                m.insert("*".to_string(), (5, 60));
                m
            },
        });
        st.holds.insert(
            "h1".to_string(),
            Hold {
                id: "h1".to_string(),
                camera: "cam".to_string(),
                from: 100,
                to: 200,
            },
        );
        let bytes = serialize_state(&st);
        let mut file = Vec::new();
        file.extend_from_slice(MAGIC);
        file.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        file.extend_from_slice(&bytes);
        file.extend_from_slice(&crc32(&file).to_le_bytes());
        let parsed = parse_state(&file).unwrap().unwrap();
        assert_eq!(parsed.policy.as_ref().unwrap().reserve, 10);
        assert!(parsed.holds.contains_key("h1"));

        file[20] ^= 0xFF;
        assert!(parse_state(&file).is_err());

        let mut short = file.clone();
        short.pop();
        assert!(parse_state(&short).is_err());

        assert!(parse_state(&[]).is_err());
    }

    #[test]
    fn space_targets_oldest_first() {
        let mut segs = Vec::new();
        let rows = [
            ("a", 1000u64, 10),
            ("a", 2000, 10),
            ("b", 1500, 10),
        ];
        for (c, s, l) in rows.iter() {
            let path = format!("{}/{}-{}.mp4", c, s, l);
            segs.push(Segment {
                camera: c.to_string(),
                start: *s,
                length: *l,
                path,
            });
        }
        let holds: BTreeMap<String, Hold> = BTreeMap::new();
        let policy = Policy {
            reserve: 0,
            cameras: {
                let mut m = BTreeMap::new();
                m.insert("*".to_string(), (0, 0));
                m
            },
        };
        let order = space_targets(&segs, &holds, &policy, Some(10_000_000));
        assert_eq!(
            order,
            vec![
                "a/1000-10.mp4".to_string(),
                "b/1500-10.mp4".to_string(),
                "a/2000-10.mp4".to_string(),
            ]
        );
    }
}
