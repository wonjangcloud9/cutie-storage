//! The SQL subset of S3 Select over CSV, evaluated in memory. No expression
//! ever reaches the storage database.
//!
//! SELECT (* | COUNT(*) | column, ...) FROM S3Object [[AS] alias]
//!   [WHERE condition] [LIMIT n]
//!
//! A column is `_N`, `s._N`, or with FileHeaderInfo USE a header name
//! (`name`, `s.name`, `"name"`, `s."name"`). Conditions combine with AND, OR,
//! NOT and parentheses. Predicates: = != <> < <= > >=, [NOT] LIKE, [NOT] IN,
//! [NOT] BETWEEN, IS [NOT] NULL. Operands are columns, 'strings', numbers and
//! CAST(x AS INT | INTEGER | FLOAT | DECIMAL | STRING). Comparing with a number
//! reads the field as a number; a field that is not a number does not match.
use s3s::{S3Result, s3_error};

const MAX_EXPRESSION: usize = 16 * 1024;
const MAX_TOKENS: usize = 2048;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),   // identifier or keyword, original case
    Quoted(String), // "identifier"
    Text(String),   // 'string'
    Number(f64),
    Symbol(&'static str),
}

fn tokens(expression: &str) -> S3Result<Vec<Token>> {
    if expression.len() > MAX_EXPRESSION {
        return Err(s3_error!(InvalidArgument, "the expression is too long"));
    }
    let chars: Vec<char> = expression.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if out.len() > MAX_TOKENS {
            return Err(s3_error!(InvalidArgument, "the expression is too long"));
        }
        if c.is_whitespace() {
            i += 1;
        } else if c == '\'' || c == '"' {
            let mut value = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err(s3_error!(InvalidArgument, "unterminated quote")),
                    Some(&q) if q == c && chars.get(i + 1) == Some(&c) => {
                        value.push(c);
                        i += 2;
                    }
                    Some(&q) if q == c => {
                        i += 1;
                        break;
                    }
                    Some(&other) => {
                        value.push(other);
                        i += 1;
                    }
                }
            }
            out.push(if c == '\'' {
                Token::Text(value)
            } else {
                Token::Quoted(value)
            });
        } else if c.is_ascii_digit()
            || (c == '-'
                && chars.get(i + 1).is_some_and(char::is_ascii_digit)
                && !matches!(
                    out.last(),
                    Some(
                        Token::Word(_)
                            | Token::Quoted(_)
                            | Token::Text(_)
                            | Token::Number(_)
                            | Token::Symbol(")")
                    )
                ))
        {
            let start = i;
            i += 1;
            while chars
                .get(i)
                .is_some_and(|d| d.is_ascii_digit() || *d == '.')
            {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            out.push(Token::Number(
                text.parse()
                    .map_err(|_| s3_error!(InvalidArgument, "invalid number"))?,
            ));
        } else if c.is_alphabetic() || c == '_' {
            let start = i;
            while chars
                .get(i)
                .is_some_and(|d| d.is_alphanumeric() || *d == '_')
            {
                i += 1;
            }
            out.push(Token::Word(chars[start..i].iter().collect()));
        } else {
            let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
            let symbol = match two.as_str() {
                "!=" | "<>" => Some("!="),
                "<=" => Some("<="),
                ">=" => Some(">="),
                _ => None,
            };
            if let Some(s) = symbol {
                out.push(Token::Symbol(s));
                i += 2;
                continue;
            }
            out.push(Token::Symbol(match c {
                '=' => "=",
                '<' => "<",
                '>' => ">",
                '(' => "(",
                ')' => ")",
                ',' => ",",
                '*' => "*",
                '.' => ".",
                _ => {
                    return Err(s3_error!(
                        InvalidArgument,
                        "unexpected character in the expression"
                    ));
                }
            }));
            i += 1;
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Column {
    Index(usize),
    Name(String),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cast {
    Number,
    Text,
}

#[derive(Debug, Clone, PartialEq)]
enum Operand {
    Field(Column),
    Text(String),
    Number(f64),
    Cast(Box<Operand>, Cast),
}

#[derive(Debug, Clone, PartialEq)]
enum Condition {
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Not(Box<Condition>),
    Compare(Operand, &'static str, Operand),
    Like(Operand, String),
    In(Operand, Vec<Operand>),
    Between(Operand, Operand, Operand),
    Null(Operand),
}

#[derive(Debug, PartialEq)]
pub(super) enum Projection {
    All,
    Count,
    Columns(Vec<Column>),
}

#[derive(Debug)]
pub(super) struct Statement {
    pub projection: Projection,
    condition: Option<Condition>,
    pub limit: usize,
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    alias: Option<String>,
    depth: usize,
}

fn keyword(token: Option<&Token>, word: &str) -> bool {
    matches!(token, Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }
    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.at).cloned();
        self.at += 1;
        t
    }
    fn eat(&mut self, word: &str) -> bool {
        if keyword(self.peek(), word) {
            self.at += 1;
            return true;
        }
        false
    }
    fn symbol(&mut self, s: &str) -> bool {
        if self.peek()
            == Some(&Token::Symbol(match s {
                "(" => "(",
                ")" => ")",
                "," => ",",
                "*" => "*",
                "." => ".",
                _ => return false,
            }))
        {
            self.at += 1;
            return true;
        }
        false
    }
    fn expect(&mut self, s: &str) -> S3Result<()> {
        if self.symbol(s) {
            Ok(())
        } else {
            Err(s3_error!(InvalidArgument, "the expression is malformed"))
        }
    }

    fn column_name(token: Token) -> S3Result<Column> {
        let name = match token {
            Token::Word(w) => w,
            Token::Quoted(q) => return Ok(Column::Name(q)),
            _ => return Err(s3_error!(InvalidArgument, "expected a column")),
        };
        if let Some(n) = name.strip_prefix('_')
            && let Ok(n) = n.parse::<usize>()
        {
            if !(1..=1024).contains(&n) {
                return Err(s3_error!(
                    InvalidArgument,
                    "column numbers run from 1 to 1024"
                ));
            }
            return Ok(Column::Index(n - 1));
        }
        Ok(Column::Name(name))
    }

    // `alias.column`, or a bare column.
    fn column(&mut self) -> S3Result<Column> {
        let first = self
            .next()
            .ok_or_else(|| s3_error!(InvalidArgument, "expected a column"))?;
        if self.peek() == Some(&Token::Symbol(".")) {
            let qualifier = match &first {
                Token::Word(w) => w.clone(),
                _ => return Err(s3_error!(InvalidArgument, "expected a column")),
            };
            if !qualifier.eq_ignore_ascii_case("s3object")
                && self
                    .alias
                    .as_deref()
                    .is_none_or(|a| !a.eq_ignore_ascii_case(&qualifier))
            {
                return Err(s3_error!(InvalidArgument, "unknown table alias"));
            }
            self.at += 1;
            let second = self
                .next()
                .ok_or_else(|| s3_error!(InvalidArgument, "expected a column"))?;
            return Self::column_name(second);
        }
        Self::column_name(first)
    }

    fn operand(&mut self) -> S3Result<Operand> {
        match self.peek().cloned() {
            Some(Token::Text(t)) => {
                self.at += 1;
                Ok(Operand::Text(t))
            }
            Some(Token::Number(n)) => {
                self.at += 1;
                Ok(Operand::Number(n))
            }
            Some(Token::Word(w)) if w.eq_ignore_ascii_case("cast") => {
                self.at += 1;
                self.expect("(")?;
                let inner = self.operand()?;
                if !self.eat("as") {
                    return Err(s3_error!(InvalidArgument, "CAST needs AS"));
                }
                let kind = match self.next() {
                    Some(Token::Word(t)) => match t.to_ascii_lowercase().as_str() {
                        "int" | "integer" | "float" | "decimal" | "numeric" => Cast::Number,
                        "string" | "varchar" => Cast::Text,
                        _ => return Err(s3_error!(InvalidArgument, "unsupported CAST type")),
                    },
                    _ => return Err(s3_error!(InvalidArgument, "unsupported CAST type")),
                };
                self.expect(")")?;
                Ok(Operand::Cast(Box::new(inner), kind))
            }
            Some(Token::Word(w))
                if ["and", "or", "not", "where", "limit"]
                    .iter()
                    .any(|k| w.eq_ignore_ascii_case(k)) =>
            {
                Err(s3_error!(InvalidArgument, "expected a value"))
            }
            Some(Token::Word(_) | Token::Quoted(_)) => Ok(Operand::Field(self.column()?)),
            _ => Err(s3_error!(InvalidArgument, "expected a value")),
        }
    }

    fn condition(&mut self) -> S3Result<Condition> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(s3_error!(
                InvalidArgument,
                "the expression is nested too deeply"
            ));
        }
        let mut left = self.conjunction()?;
        while self.eat("or") {
            left = Condition::Or(Box::new(left), Box::new(self.conjunction()?));
        }
        self.depth -= 1;
        Ok(left)
    }

    fn conjunction(&mut self) -> S3Result<Condition> {
        let mut left = self.negation()?;
        while self.eat("and") {
            left = Condition::And(Box::new(left), Box::new(self.negation()?));
        }
        Ok(left)
    }

    fn negation(&mut self) -> S3Result<Condition> {
        if self.eat("not") {
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err(s3_error!(
                    InvalidArgument,
                    "the expression is nested too deeply"
                ));
            }
            let inner = self.negation()?;
            self.depth -= 1;
            return Ok(Condition::Not(Box::new(inner)));
        }
        if self.symbol("(") {
            let inner = self.condition()?;
            self.expect(")")?;
            return Ok(inner);
        }
        self.predicate()
    }

    fn predicate(&mut self) -> S3Result<Condition> {
        let left = self.operand()?;
        if self.eat("is") {
            let negated = self.eat("not");
            if !self.eat("null") {
                return Err(s3_error!(InvalidArgument, "expected NULL"));
            }
            let c = Condition::Null(left);
            return Ok(if negated {
                Condition::Not(Box::new(c))
            } else {
                c
            });
        }
        let negated = self.eat("not");
        let c = if self.eat("like") {
            match self.next() {
                Some(Token::Text(p)) => Condition::Like(left, p),
                _ => return Err(s3_error!(InvalidArgument, "LIKE needs a string pattern")),
            }
        } else if self.eat("in") {
            self.expect("(")?;
            let mut values = vec![self.operand()?];
            while self.symbol(",") {
                if values.len() == 1024 {
                    return Err(s3_error!(InvalidArgument, "the IN list is too long"));
                }
                values.push(self.operand()?);
            }
            self.expect(")")?;
            Condition::In(left, values)
        } else if self.eat("between") {
            let low = self.operand()?;
            if !self.eat("and") {
                return Err(s3_error!(InvalidArgument, "BETWEEN needs AND"));
            }
            Condition::Between(left, low, self.operand()?)
        } else if negated {
            return Err(s3_error!(
                InvalidArgument,
                "NOT must precede LIKE, IN or BETWEEN"
            ));
        } else {
            let op = match self.next() {
                Some(Token::Symbol(s @ ("=" | "!=" | "<" | "<=" | ">" | ">="))) => s,
                _ => return Err(s3_error!(InvalidArgument, "expected a comparison")),
            };
            return Ok(Condition::Compare(left, op, self.operand()?));
        };
        Ok(if negated {
            Condition::Not(Box::new(c))
        } else {
            c
        })
    }
}

pub(super) fn parse(expression: &str) -> S3Result<Statement> {
    let tokens = tokens(expression)?;
    let mut p = Parser {
        tokens,
        at: 0,
        alias: None,
        depth: 0,
    };
    if !p.eat("select") {
        return Err(s3_error!(
            InvalidArgument,
            "the expression must start with SELECT"
        ));
    }
    // Find FROM first so the alias is known while reading columns.
    let from = p.tokens[p.at..]
        .iter()
        .position(|t| keyword(Some(t), "from"))
        .map(|n| n + p.at)
        .ok_or_else(|| s3_error!(InvalidArgument, "the expression needs FROM S3Object"))?;
    {
        let mut q = from + 1;
        if !keyword(p.tokens.get(q), "s3object") {
            return Err(s3_error!(
                InvalidArgument,
                "the expression needs FROM S3Object"
            ));
        }
        q += 1;
        if keyword(p.tokens.get(q), "as") {
            q += 1;
        }
        if let Some(Token::Word(w)) = p.tokens.get(q)
            && !["where", "limit"].iter().any(|k| w.eq_ignore_ascii_case(k))
        {
            p.alias = Some(w.clone());
        }
    }
    let projection = if p.symbol("*") {
        Projection::All
    } else if keyword(p.peek(), "count") && p.tokens.get(p.at + 1) == Some(&Token::Symbol("(")) {
        p.at += 2;
        p.expect("*")?;
        p.expect(")")?;
        Projection::Count
    } else {
        let mut columns = Vec::new();
        loop {
            // `s.*` selects every column.
            if matches!(p.peek(), Some(Token::Word(_)))
                && p.tokens.get(p.at + 1) == Some(&Token::Symbol("."))
                && p.tokens.get(p.at + 2) == Some(&Token::Symbol("*"))
            {
                p.at += 3;
                if !columns.is_empty() {
                    return Err(s3_error!(
                        InvalidArgument,
                        "s.* cannot be combined with columns"
                    ));
                }
                break;
            }
            if columns.len() == 64 {
                return Err(s3_error!(InvalidArgument, "at most 64 columns"));
            }
            columns.push(p.column()?);
            if !p.symbol(",") {
                break;
            }
        }
        if columns.is_empty() {
            Projection::All
        } else {
            Projection::Columns(columns)
        }
    };
    if p.at != from {
        return Err(s3_error!(InvalidArgument, "the column list is malformed"));
    }
    p.at = from + 2;
    if p.eat("as") || p.alias.is_some() {
        p.at += usize::from(p.alias.is_some());
    }
    let condition = if p.eat("where") {
        Some(p.condition()?)
    } else {
        None
    };
    let limit = if p.eat("limit") {
        match p.next() {
            Some(Token::Number(n)) if n >= 0.0 && n.fract() == 0.0 && n <= usize::MAX as f64 => {
                n as usize
            }
            _ => return Err(s3_error!(InvalidArgument, "LIMIT needs a whole number")),
        }
    } else {
        usize::MAX
    };
    if p.at != p.tokens.len() {
        return Err(s3_error!(
            InvalidArgument,
            "unexpected text after the expression"
        ));
    }
    Ok(Statement {
        projection,
        condition,
        limit,
    })
}

#[derive(Debug, Clone)]
enum Value<'a> {
    Missing,
    Text(std::borrow::Cow<'a, str>),
    Number(f64),
}

fn unquote(field: &str) -> std::borrow::Cow<'_, str> {
    match field.strip_prefix('"').and_then(|f| f.strip_suffix('"')) {
        Some(inner) if inner.contains("\"\"") => inner.replace("\"\"", "\"").into(),
        Some(inner) => inner.into(),
        None => field.into(),
    }
}

/// Resolves header names once, after the header row is known.
pub(super) fn resolve(column: &Column, header: Option<&[String]>) -> S3Result<usize> {
    match column {
        Column::Index(i) => Ok(*i),
        Column::Name(name) => header
            .and_then(|h| {
                h.iter()
                    .position(|c| c == name)
                    .or_else(|| h.iter().position(|c| c.eq_ignore_ascii_case(name)))
            })
            .ok_or_else(|| {
                s3_error!(
                    InvalidArgument,
                    "unknown column; use FileHeaderInfo USE to refer to header names"
                )
            }),
    }
}

impl Statement {
    /// Replaces header names with column numbers. Call once before `matches`.
    pub(super) fn bind(&mut self, header: Option<&[String]>) -> S3Result<()> {
        fn walk(c: &mut Condition, h: Option<&[String]>) -> S3Result<()> {
            fn operand(o: &mut Operand, h: Option<&[String]>) -> S3Result<()> {
                match o {
                    Operand::Field(col) => *col = Column::Index(resolve(col, h)?),
                    Operand::Cast(inner, _) => operand(inner, h)?,
                    _ => {}
                }
                Ok(())
            }
            match c {
                Condition::And(a, b) | Condition::Or(a, b) => {
                    walk(a, h)?;
                    walk(b, h)
                }
                Condition::Not(a) => walk(a, h),
                Condition::Compare(a, _, b) => {
                    operand(a, h)?;
                    operand(b, h)
                }
                Condition::Like(a, _) | Condition::Null(a) => operand(a, h),
                Condition::In(a, list) => {
                    operand(a, h)?;
                    list.iter_mut().try_for_each(|o| operand(o, h))
                }
                Condition::Between(a, b, c) => {
                    operand(a, h)?;
                    operand(b, h)?;
                    operand(c, h)
                }
            }
        }
        if let Some(c) = &mut self.condition {
            walk(c, header)?;
        }
        if let Projection::Columns(columns) = &mut self.projection {
            for c in columns.iter_mut() {
                *c = Column::Index(resolve(c, header)?);
            }
        }
        Ok(())
    }

    pub(super) fn matches(&self, fields: &[&str]) -> S3Result<bool> {
        Ok(match &self.condition {
            None => true,
            Some(c) => eval(c, fields)? == Some(true),
        })
    }
}

fn value<'a>(o: &'a Operand, fields: &[&'a str]) -> S3Result<Value<'a>> {
    Ok(match o {
        Operand::Field(Column::Index(i)) => fields
            .get(*i)
            .map_or(Value::Missing, |f| Value::Text(unquote(f))),
        Operand::Field(Column::Name(_)) => return Err(s3_error!(InternalError)),
        Operand::Text(t) => Value::Text(t.as_str().into()),
        Operand::Number(n) => Value::Number(*n),
        Operand::Cast(inner, Cast::Text) => match value(inner, fields)? {
            Value::Number(n) => Value::Text(n.to_string().into()),
            other => other,
        },
        Operand::Cast(inner, Cast::Number) => match value(inner, fields)? {
            Value::Text(t) => match t.trim().parse::<f64>() {
                Ok(n) => Value::Number(n),
                Err(_) => {
                    return Err(s3_error!(
                        InvalidArgument,
                        "CAST found a field that is not a number"
                    ));
                }
            },
            other => other,
        },
    })
}

// SQL three-valued comparison: None when either side is missing or the types differ.
fn compare(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Missing, _) | (_, Value::Missing) => None,
        (Value::Number(x), Value::Number(y)) => x.partial_cmp(y),
        (Value::Text(x), Value::Text(y)) => Some(x.as_ref().cmp(y.as_ref())),
        (Value::Text(x), Value::Number(y)) => x.trim().parse::<f64>().ok()?.partial_cmp(y),
        (Value::Number(x), Value::Text(y)) => x.partial_cmp(&y.trim().parse::<f64>().ok()?),
    }
}

fn like(text: &str, pattern: &str) -> bool {
    let (t, p): (Vec<char>, Vec<char>) = (text.chars().collect(), pattern.chars().collect());
    // Iterative wildcard match with backtracking to the last %.
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while i < t.len() {
        if j < p.len() && (p[j] == '_' || p[j] == t[i]) {
            i += 1;
            j += 1;
        } else if j < p.len() && p[j] == '%' {
            star = Some(j);
            mark = i;
            j += 1;
        } else if let Some(s) = star {
            j = s + 1;
            mark += 1;
            i = mark;
        } else {
            return false;
        }
    }
    p[j..].iter().all(|c| *c == '%')
}

fn eval(c: &Condition, fields: &[&str]) -> S3Result<Option<bool>> {
    use std::cmp::Ordering::*;
    Ok(match c {
        // Short-circuit, so a CAST on the right runs only when it can decide the row.
        Condition::And(a, b) => match eval(a, fields)? {
            Some(false) => Some(false),
            left => match (left, eval(b, fields)?) {
                (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
        },
        Condition::Or(a, b) => match eval(a, fields)? {
            Some(true) => Some(true),
            left => match (left, eval(b, fields)?) {
                (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
        },
        Condition::Not(a) => eval(a, fields)?.map(|v| !v),
        Condition::Null(a) => Some(matches!(value(a, fields)?, Value::Missing)),
        Condition::Compare(a, op, b) => {
            compare(&value(a, fields)?, &value(b, fields)?).map(|o| match *op {
                "=" => o == Equal,
                "!=" => o != Equal,
                "<" => o == Less,
                "<=" => o != Greater,
                ">" => o == Greater,
                _ => o != Less,
            })
        }
        Condition::Like(a, pattern) => match value(a, fields)? {
            Value::Text(t) => Some(like(&t, pattern)),
            Value::Number(n) => Some(like(&n.to_string(), pattern)),
            Value::Missing => None,
        },
        Condition::In(a, list) => {
            let left = value(a, fields)?;
            let mut unknown = false;
            for o in list {
                match compare(&left, &value(o, fields)?) {
                    Some(Equal) => return Ok(Some(true)),
                    None => unknown = true,
                    _ => {}
                }
            }
            if unknown { None } else { Some(false) }
        }
        Condition::Between(a, low, high) => {
            let v = value(a, fields)?;
            match (
                compare(&v, &value(low, fields)?),
                compare(&v, &value(high, fields)?),
            ) {
                (Some(l), Some(h)) => Some(l != Less && h != Greater),
                _ => None,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(expression: &str, header: Option<&[&str]>, rows: &[&[&str]]) -> Vec<usize> {
        let mut s = parse(expression).unwrap();
        let h: Option<Vec<String>> = header.map(|h| h.iter().map(|s| s.to_string()).collect());
        s.bind(h.as_deref()).unwrap();
        rows.iter()
            .enumerate()
            .filter(|(_, r)| s.matches(r).unwrap())
            .map(|(i, _)| i)
            .collect()
    }

    const ROWS: &[&[&str]] = &[
        &["alice", "30", "Seoul"],
        &["bob", "25", "Busan"],
        &["\"carol, jr\"", "41", "Seoul"],
        &["dave", "n/a"],
    ];

    #[test]
    fn where_filters_rows() {
        assert_eq!(
            run("SELECT * FROM S3Object s WHERE s._3 = 'Seoul'", None, ROWS),
            [0, 2]
        );
        assert_eq!(
            run("select * from s3object where _2 > 26", None, ROWS),
            [0, 2]
        );
        assert_eq!(
            run(
                "SELECT * FROM S3Object WHERE CAST(_2 AS INT) BETWEEN 25 AND 30",
                None,
                &ROWS[..3]
            ),
            [0, 1]
        );
        assert_eq!(
            run("SELECT * FROM S3Object WHERE _1 LIKE '%o%'", None, ROWS),
            [1, 2]
        );
        assert_eq!(
            run("SELECT * FROM S3Object WHERE _1 LIKE 'carol,%'", None, ROWS),
            [2]
        );
        assert_eq!(
            run("SELECT * FROM S3Object WHERE _3 IS NULL", None, ROWS),
            [3]
        );
        assert_eq!(
            run(
                "SELECT * FROM S3Object WHERE _3 IS NOT NULL AND NOT _1 IN ('alice', 'bob')",
                None,
                ROWS
            ),
            [2]
        );
        assert_eq!(
            run(
                "SELECT * FROM S3Object WHERE (_3 = 'Busan' OR _2 >= 41) AND _1 <> 'x'",
                None,
                ROWS
            ),
            [1, 2]
        );
        assert_eq!(
            run(
                "SELECT * FROM S3Object WHERE _1 = 'it''s'",
                None,
                &[&["it's"]]
            ),
            [0]
        );
        assert_eq!(
            run("SELECT * FROM S3Object WHERE _2 != 30", None, ROWS),
            [1, 2],
            "n/a is not a number"
        );
    }

    #[test]
    fn header_names_and_projection() {
        let h: &[&str] = &["name", "age", "city"];
        assert_eq!(
            run(
                "SELECT s.name FROM S3Object s WHERE s.\"city\" = 'Seoul' AND age < 35",
                Some(h),
                ROWS
            ),
            [0]
        );
        let mut s = parse("SELECT s.city, _1 FROM S3Object AS s LIMIT 5").unwrap();
        s.bind(Some(&["name".into(), "age".into(), "city".into()]))
            .unwrap();
        assert_eq!(
            s.projection,
            Projection::Columns(vec![Column::Index(2), Column::Index(0)])
        );
        assert_eq!(s.limit, 5);
        assert_eq!(
            parse("SELECT COUNT(*) FROM S3Object WHERE _1 = 'a'")
                .unwrap()
                .projection,
            Projection::Count
        );
        assert_eq!(
            parse("SELECT s.* FROM S3Object s").unwrap().projection,
            Projection::All
        );
    }

    #[test]
    fn malformed_expressions_are_refused() {
        for bad in [
            "DELETE FROM S3Object",
            "SELECT * FROM other",
            "SELECT * FROM S3Object WHERE",
            "SELECT * FROM S3Object WHERE _1 = 'open",
            "SELECT * FROM S3Object WHERE _1 ~ 'x'",
            "SELECT * FROM S3Object WHERE _0 = 'x'",
            "SELECT * FROM S3Object t WHERE s._1 = 'x'",
            "SELECT * FROM S3Object LIMIT -1",
            "SELECT * FROM S3Object WHERE _1 = 'x' extra",
            "SELECT * FROM S3Object WHERE _1 NOT = 'x'",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let deep = format!(
            "SELECT * FROM S3Object WHERE {}_1 = 'x'{}",
            "(".repeat(40),
            ")".repeat(40)
        );
        assert!(parse(&deep).is_err());
        let mut unknown = parse("SELECT * FROM S3Object WHERE city = 'x'").unwrap();
        assert!(unknown.bind(None).is_err(), "names need a header");
    }

    #[test]
    fn like_handles_wildcards() {
        assert!(like("report-2026.csv", "report-____.csv"));
        assert!(like("abc", "%"));
        assert!(like("", "%"));
        assert!(!like("abc", "a_"));
        assert!(like("aXbXc", "a%b%c"));
        assert!(!like("ab", "a%b%c"));
    }
}

#[cfg(test)]
#[test]
fn fuzz_select_expressions() {
    let seeds: &[&[u8]] = &[
        b"SELECT * FROM S3Object s WHERE s._3 = 'Seoul' AND CAST(_2 AS INT) BETWEEN 1 AND 9 LIMIT 3",
        b"SELECT name, s.\"city\" FROM S3Object AS s WHERE NOT (age < 3 OR name LIKE 'a%') ",
        b"SELECT COUNT(*) FROM S3Object WHERE _1 IN ('a', 'b''c', 3) AND _2 IS NOT NULL",
    ];
    let dictionary: &[&[u8]] = &[
        b"(",
        b")",
        b"'",
        b"\"",
        b" AND ",
        b" OR ",
        b" NOT ",
        b"CAST(",
        b" AS ",
        b"INT",
        b" LIKE ",
        b"%",
        b"_",
        b" IN (",
        b",",
        b" BETWEEN ",
        b" IS NULL",
        b"s.",
        b"_1024",
        b"_0",
        b"-",
        b".",
        b"99999999999999999999",
        b"<=",
        b"<>",
        b"!=",
        b"LIMIT ",
        b"COUNT(*)",
        "\u{00e9}".as_bytes(),
    ];
    let header = ["name".to_string(), "age".to_string(), "city".to_string()];
    let rows: [&[&str]; 4] = [
        &["a", "3", "Seoul"],
        &["\"x, y\"", "n/a"],
        &[],
        &["", "", "", ""],
    ];
    crate::fuzzing::run("select", 1, 20_000, seeds, dictionary, |data| {
        let text = String::from_utf8_lossy(data);
        if let Ok(mut statement) = parse(&text) {
            let named = statement.bind(Some(&header)).is_ok();
            if named {
                for row in rows {
                    let _ = statement.matches(row);
                }
            }
        }
    });
}
