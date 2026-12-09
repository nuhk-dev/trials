// A small strict JSON parser, enough for validating and storing this service's
// requests and state records. Integers are kept exactly (i128) so that integer
// fields can be rejected when the text has a fraction or exponent.

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num { int: Option<i128>, #[allow(dead_code)] val: f64 },
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, k: &str) -> Option<&Json> {
        if let Json::Obj(v) = self {
            v.iter().rev().find(|(kk, _)| kk == k).map(|(_, vv)| vv)
        } else {
            None
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        if let Json::Num { int: Some(i), .. } = self {
            if *i >= 0 && *i <= u64::MAX as i128 {
                Some(*i as u64)
            } else {
                None
            }
        } else {
            None
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        if let Json::Num { int: Some(i), .. } = self {
            if *i >= i64::MIN as i128 && *i <= i64::MAX as i128 {
                Some(*i as i64)
            } else {
                None
            }
        } else {
            None
        }
    }
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() {
            match self.b[self.i] {
                b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                _ => break,
            }
        }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("too deep".into());
        }
        let r = self.value_inner();
        self.depth -= 1;
        r
    }
    fn expect(&mut self, w: &[u8], j: Json) -> Result<Json, String> {
        if self.b.len() - self.i >= w.len() && &self.b[self.i..self.i + w.len()] == w {
            self.i += w.len();
            Ok(j)
        } else {
            Err("bad literal".into())
        }
    }
    fn value_inner(&mut self) -> Result<Json, String> {
        if self.i >= self.b.len() {
            return Err("eof".into());
        }
        match self.b[self.i] {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.expect(b"true", Json::Bool(true)),
            b'f' => self.expect(b"false", Json::Bool(false)),
            b'n' => self.expect(b"null", Json::Null),
            c if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err("bad character".into()),
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        let ds = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == ds {
            return Err("bad number".into());
        }
        if self.i - ds > 1 && self.b[ds] == b'0' {
            return Err("leading zero".into());
        }
        let mut is_int = true;
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            is_int = false;
            self.i += 1;
            let fs = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == fs {
                return Err("bad fraction".into());
            }
        }
        if self.i < self.b.len() && (self.b[self.i] == b'e' || self.b[self.i] == b'E') {
            is_int = false;
            self.i += 1;
            if self.i < self.b.len() && (self.b[self.i] == b'+' || self.b[self.i] == b'-') {
                self.i += 1;
            }
            let es = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == es {
                return Err("bad exponent".into());
            }
        }
        let tok = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "utf8")?;
        let int = if is_int { tok.parse::<i128>().ok() } else { None };
        let val = tok.parse::<f64>().map_err(|_| "number range")?;
        if !val.is_finite() {
            return Err("number range".into());
        }
        Ok(Json::Num { int, val })
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err("bad escape".into());
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| "utf8")?;
        let v = u32::from_str_radix(s, 16).map_err(|_| "bad hex")?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b[self.i] != b'"' {
            return Err("expected string".into());
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            if self.i >= self.b.len() {
                return Err("unterminated string".into());
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err("bad escape".into());
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // high surrogate; expect a low one
                                if self.i + 2 > self.b.len() || self.b[self.i] != b'\\' || self.b[self.i + 1] != b'u' {
                                    return Err("bad surrogate".into());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("bad surrogate".into());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or("bad codepoint")?);
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                c if c < 0x20 => return Err("control in string".into()),
                _ => {
                    out.push(c as char);
                    self.i += 1;
                }
            }
        }
    }
    fn object(&mut self) -> Result<Json, String> {
        self.i += 1; // {
        let mut v = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            return Ok(Json::Obj(v));
        }
        loop {
            self.ws();
            if self.i >= self.b.len() || self.b[self.i] != b'"' {
                return Err("expected key".into());
            }
            let k = self.string()?;
            self.ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err("expected colon".into());
            }
            self.i += 1;
            self.ws();
            let val = self.value()?;
            v.push((k, val));
            self.ws();
            if self.i >= self.b.len() {
                return Err("unterminated object".into());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    return Ok(Json::Obj(v));
                }
                _ => return Err("bad object".into()),
            }
        }
    }
    fn array(&mut self) -> Result<Json, String> {
        self.i += 1; // [
        let mut v = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            return Ok(Json::Arr(v));
        }
        loop {
            self.ws();
            v.push(self.value()?);
            self.ws();
            if self.i >= self.b.len() {
                return Err("unterminated array".into());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    return Ok(Json::Arr(v));
                }
                _ => return Err("bad array".into()),
            }
        }
    }
}

pub fn parse(s: &str) -> Result<Json, String> {
    let mut p = P { b: s.as_bytes(), i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err("trailing data".into());
    }
    Ok(v)
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_and_numbers() {
        let j = parse(r#"{"a": 12, "b": [1, true, null], "c": "x\ny"}"#).unwrap();
        assert_eq!(j.get("a").unwrap().as_u64(), Some(12));
        match j.get("b").unwrap() {
            Json::Arr(v) => assert_eq!(v.len(), 3),
            _ => panic!(),
        }
        assert_eq!(j.get("c").unwrap().as_str(), Some("x\ny"));
    }

    #[test]
    fn rejects_bad_forms() {
        assert!(parse("").is_err());
        assert!(parse("{").is_err());
        assert!(parse("{} ").is_ok());
        assert!(parse("1 2").is_err());
        assert!(parse(r#"{"a":01}"#).is_err());
        assert!(parse(r#""tab	in""#).is_err());
    }

    #[test]
    fn floats_are_not_ints() {
        let j = parse("1.5").unwrap();
        assert_eq!(j.as_u64(), None);
        let j = parse("1.0").unwrap();
        assert_eq!(j.as_u64(), None);
        let j = parse("1e3").unwrap();
        assert_eq!(j.as_u64(), None);
        let j = parse("-3").unwrap();
        assert_eq!(j.as_u64(), None);
        assert_eq!(parse("-3").unwrap().as_i64(), Some(-3));
    }

    #[test]
    fn escapes_roundtrip() {
        let s = "a\"b\\c\nd";
        let enc = format!("\"{}\"", esc(s));
        let j = parse(&enc).unwrap();
        assert_eq!(j.as_str(), Some(s));
    }
}
