//! Bounded, borrowed projection of machine-generated JSON. The supported schema
//! only needs ASCII field names, addresses, protocol names, numbers and booleans.
use crate::Result;

#[derive(Debug)]
pub enum Value<'a> {
    Object(Vec<(&'a str, Self)>),
    Array(Vec<Self>),
    Str(&'a str),
    Number(&'a str),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    pub fn field(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| *k == key).map(|f| &f.1),
            _ => None,
        }
    }
    pub fn array(&self) -> Result<&[Self]> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err("expected JSON array".into()),
        }
    }
    pub fn string(&self, key: &str) -> Option<&'a str> {
        match self.field(key)? {
            Self::Str(s) if !s.contains('\\') => Some(s),
            _ => None,
        }
    }
    pub fn num<T: std::str::FromStr>(&self, key: &str) -> Option<T> {
        match self.field(key)? {
            Self::Number(s) => s.parse().ok(),
            _ => None,
        }
    }
    pub fn boolean(&self, key: &str) -> Option<bool> {
        match self.field(key)? {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

struct Parser<'a>(&'a str);
impl<'a> Parser<'a> {
    fn eat(&mut self, token: &str) -> bool {
        self.0 = self.0.trim_start();
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            true
        } else {
            false
        }
    }
    fn string(&mut self) -> Result<&'a str> {
        if !self.eat("\"") {
            return Err("expected string".into());
        }
        let mut chars = self.0.char_indices();
        while let Some((i, ch)) = chars.next() {
            match ch {
                '"' => {
                    let s = &self.0[..i];
                    self.0 = &self.0[i + 1..];
                    return Ok(s);
                }
                '\\' => match chars.next() {
                    Some((_, 'u')) => {
                        for _ in 0..4 {
                            if !chars.next().is_some_and(|(_, c)| c.is_ascii_hexdigit()) {
                                return Err("invalid unicode escape".into());
                            }
                        }
                    }
                    Some((_, c)) if "\"\\/bfnrt".contains(c) => (),
                    _ => return Err("invalid JSON escape".into()),
                },
                c if c < ' ' => return Err("invalid control character".into()),
                _ => (),
            }
        }
        Err("unterminated string".into())
    }
    fn value(&mut self, depth: u8) -> Result<Value<'a>> {
        if depth > 16 {
            return Err("JSON nesting limit".into());
        }
        if self.eat("{") {
            let mut fields = Vec::new();
            if !self.eat("}") {
                loop {
                    let key = self.string()?;
                    if fields.len() >= 128
                        || fields.iter().any(|(k, _)| *k == key)
                        || !self.eat(":")
                    {
                        return Err("bad object field".into());
                    }
                    fields.push((key, self.value(depth + 1)?));
                    if self.eat("}") {
                        break;
                    }
                    if !self.eat(",") {
                        return Err("expected comma".into());
                    }
                }
            }
            return Ok(Value::Object(fields));
        }
        if self.eat("[") {
            let mut items = Vec::new();
            if !self.eat("]") {
                loop {
                    if items.len() >= 512 {
                        return Err("array too long".into());
                    }
                    items.push(self.value(depth + 1)?);
                    if self.eat("]") {
                        break;
                    }
                    if !self.eat(",") {
                        return Err("expected comma".into());
                    }
                }
            }
            return Ok(Value::Array(items));
        }
        if self.0.starts_with('"') {
            return Ok(Value::Str(self.string()?));
        }
        if self.eat("true") {
            return Ok(Value::Bool(true));
        }
        if self.eat("false") {
            return Ok(Value::Bool(false));
        }
        if self.eat("null") {
            return Ok(Value::Null);
        }
        let n = self
            .0
            .find(|c: char| !c.is_ascii_digit() && !".eE-+".contains(c))
            .unwrap_or(self.0.len());
        let (number, rest) = self.0.split_at(n);
        if !number.parse::<f64>()?.is_finite()
            || number.starts_with(['+', '.'])
            || number.ends_with('.')
        {
            return Err("invalid number".into());
        }
        self.0 = rest;
        Ok(Value::Number(number))
    }
}

pub fn parse(input: &str) -> Result<Value<'_>> {
    let mut p = Parser(input);
    let v = p.value(0)?;
    if !p.0.trim().is_empty() {
        return Err("trailing JSON data".into());
    }
    Ok(v)
}

pub fn opt<T: std::fmt::Display>(n: Option<T>) -> String {
    n.map_or_else(|| "null".into(), |x| x.to_string())
}

pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c)
            }
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn rejects_ambiguous_or_incomplete_data() {
    for s in [
        r#"{"index":1,"index":2}"#,
        r#"{"str":"x""#,
        "[0,]",
        "truefalse",
        "[1e999]",
        "{{",
    ] {
        assert!(parse(s).is_err(), "{s}");
    }
    assert!(parse(&quote("x\n\"\\\t")).is_ok());
}
