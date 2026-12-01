// Minimal JSON parser/serializer. Only standard JSON, no external crates.

#[derive(Debug)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

pub fn parse(input: &[u8]) -> Result<Json, ()> {
    let mut p = Parser { b: input, i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(());
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: u32,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() {
            match self.b[self.i] {
                b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                _ => break,
            }
        }
    }

    fn value(&mut self) -> Result<Json, ()> {
        if self.i >= self.b.len() {
            return Err(());
        }
        match self.b[self.i] {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => {
                self.lit(b"true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.lit(b"false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.lit(b"null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(()),
        }
    }

    fn lit(&mut self, s: &[u8]) -> Result<(), ()> {
        if self.i + s.len() > self.b.len() {
            return Err(());
        }
        if &self.b[self.i..self.i + s.len()] != s {
            return Err(());
        }
        self.i += s.len();
        Ok(())
    }

    fn number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        // integer part
        if self.i >= self.b.len() {
            return Err(());
        }
        if self.b[self.i] == b'0' {
            self.i += 1;
        } else if (b'1'..=b'9').contains(&self.b[self.i]) {
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        } else {
            return Err(());
        }
        // fraction
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            self.i += 1;
            let d0 = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d0 {
                return Err(());
            }
        }
        // exponent
        if self.i < self.b.len() && (self.b[self.i] == b'e' || self.b[self.i] == b'E') {
            self.i += 1;
            if self.i < self.b.len() && (self.b[self.i] == b'+' || self.b[self.i] == b'-') {
                self.i += 1;
            }
            let d0 = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == d0 {
                return Err(());
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
        let v: f64 = s.parse().map_err(|_| ())?;
        Ok(Json::Num(v))
    }

    fn string(&mut self) -> Result<String, ()> {
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return Err(());
        }
        self.i += 1;
        let mut out = String::new();
        let mut start = self.i;
        loop {
            if self.i >= self.b.len() {
                return Err(());
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    let span = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
                    out.push_str(span);
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let span = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
                    out.push_str(span);
                    self.i += 1;
                    self.escape_into(&mut out)?;
                    start = self.i;
                }
                0x00..=0x1f => return Err(()),
                _ => self.i += 1,
            }
        }
    }

    fn escape_into(&mut self, out: &mut String) -> Result<(), ()> {
        if self.i >= self.b.len() {
            return Err(());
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
                if (0xD800..=0xDBFF).contains(&hi) {
                    if self.i + 1 >= self.b.len()
                        || self.b[self.i] != b'\\'
                        || self.b[self.i + 1] != b'u'
                    {
                        return Err(());
                    }
                    self.i += 2;
                    let lo = self.hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(());
                    }
                    let cp = 0x10000u32
                        + (((hi as u32) - 0xD800) << 10)
                        + ((lo as u32) - 0xDC00);
                    out.push(char::from_u32(cp).ok_or(())?);
                } else if (0xDC00..=0xDFFF).contains(&hi) {
                    return Err(());
                } else {
                    out.push(char::from_u32(hi as u32).ok_or(())?);
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let mut v: u16 = 0;
        for _ in 0..4 {
            let c = self.b[self.i];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(()),
            };
            v = (v << 4) | d as u16;
            self.i += 1;
        }
        Ok(v)
    }

    fn array(&mut self) -> Result<Json, ()> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(());
        }
        self.i += 1; // [
        let mut items = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.ws();
            items.push(self.value()?);
            self.ws();
            if self.i >= self.b.len() {
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn object(&mut self) -> Result<Json, ()> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(());
        }
        self.i += 1; // {
        let mut items = Vec::new();
        self.ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Obj(items));
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err(());
            }
            self.i += 1;
            self.ws();
            let val = self.value()?;
            items.push((key, val));
            self.ws();
            if self.i >= self.b.len() {
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Obj(items));
                }
                _ => return Err(()),
            }
        }
    }
}

/// Escape `s` as a JSON string (including the surrounding quotes).
pub fn escape_into(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let v = c as u32;
                out.push_str("\\u");
                let hex = b"0123456789abcdef";
                out.push(hex[((v >> 12) & 0xF) as usize] as char);
                out.push(hex[((v >> 8) & 0xF) as usize] as char);
                out.push(hex[((v >> 4) & 0xF) as usize] as char);
                out.push(hex[(v & 0xF) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
