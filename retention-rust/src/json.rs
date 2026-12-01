use std::collections::HashSet;

#[derive(Debug, Clone)]
pub enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

pub fn parse(input: &[u8]) -> Result<J, ()> {
    let mut p = Parser {
        b: input,
        i: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.value()?;
    p.skip_ws();
    if p.i != p.b.len() {
        return Err(());
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self) -> Result<J, ()> {
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => {
                self.enter()?;
                let r = self.object();
                self.depth -= 1;
                r
            }
            b'[' => {
                self.enter()?;
                let r = self.array();
                self.depth -= 1;
                r
            }
            b'"' => Ok(J::Str(self.string()?)),
            b't' => {
                self.lit(b"true")?;
                Ok(J::Bool(true))
            }
            b'f' => {
                self.lit(b"false")?;
                Ok(J::Bool(false))
            }
            b'n' => {
                self.lit(b"null")?;
                Ok(J::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(()),
        }
    }

    fn enter(&mut self) -> Result<(), ()> {
        self.depth += 1;
        if self.depth > 128 {
            Err(())
        } else {
            Ok(())
        }
    }

    fn lit(&mut self, s: &[u8]) -> Result<(), ()> {
        if self.b[self.i..].starts_with(s) {
            self.i += s.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn number(&mut self) -> Result<J, ()> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        return Err(());
                    }
                }
            }
            Some(c) if (b'1'..=b'9').contains(&c) => {
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            let mut n = 0usize;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    self.i += 1;
                    n += 1;
                } else {
                    break;
                }
            }
            if n == 0 {
                return Err(());
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            let mut n = 0usize;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    self.i += 1;
                    n += 1;
                } else {
                    break;
                }
            }
            if n == 0 {
                return Err(());
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
        Ok(J::Num(s.to_string()))
    }

    fn string(&mut self) -> Result<String, ()> {
        if self.bump() != Some(b'"') {
            return Err(());
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.bump().ok_or(())?;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.bump().ok_or(())?;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&cp) {
                                if self.bump() != Some(b'\\') {
                                    return Err(());
                                }
                                if self.bump() != Some(b'u') {
                                    return Err(());
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(());
                                }
                                let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                char::from_u32(c).ok_or(())?
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return Err(());
                            } else {
                                char::from_u32(cp).ok_or(())?
                            };
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(()),
                    }
                }
                0x00..=0x1f => return Err(()),
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.bump().ok_or(())?;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(()),
            };
            v = (v << 4) | d as u32;
        }
        Ok(v)
    }

    fn array(&mut self) -> Result<J, ()> {
        self.bump();
        let mut v = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(J::Arr(v));
        }
        loop {
            v.push(self.value()?);
            self.skip_ws();
            match self.bump().ok_or(())? {
                b',' => {
                    self.skip_ws();
                }
                b']' => break,
                _ => return Err(()),
            }
        }
        Ok(J::Arr(v))
    }

    fn object(&mut self) -> Result<J, ()> {
        self.bump();
        let mut v: Vec<(String, J)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(J::Obj(v));
        }
        loop {
            self.skip_ws();
            let k = self.string()?;
            if !seen.insert(k.clone()) {
                return Err(());
            }
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(());
            }
            let val = self.value()?;
            v.push((k, val));
            self.skip_ws();
            match self.bump().ok_or(())? {
                b',' => {
                    self.skip_ws();
                }
                b'}' => break,
                _ => return Err(()),
            }
        }
        Ok(J::Obj(v))
    }
}

impl J {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            J::Num(s) => {
                if s.is_empty() || s.starts_with('-') {
                    return None;
                }
                if s.bytes().any(|c| c == b'.' || c == b'e' || c == b'E') {
                    return None;
                }
                s.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, J)]> {
        match self {
            J::Obj(o) => Some(o.as_slice()),
            _ => None,
        }
    }
}
