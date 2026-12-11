//! Pure-Rust recursive-descent UCL (Universal Configuration Language) lexer, parser,
//! and [`neotales_config::Source`] implementation.

use std::collections::{BTreeMap, btree_map::Entry};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use neotales_config::{Source, SourceError, Value};

/// Maximum nested `.include` depth permitted while parsing UCL files.
pub const MAX_INCLUDE_DEPTH: usize = 16;
/// Hard allocation limit for each UCL document.
pub const MAX_UCL_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// One-based source location in a UCL document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// 1-based line number.
    pub line: usize,
    /// 1-based column number (Unicode scalar values).
    pub column: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// Error returned when lexing, parsing, or loading a UCL document fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UclError {
    /// File context retained across nested includes.
    File {
        /// File containing the diagnostic.
        path: PathBuf,
        /// Structured underlying diagnostic.
        error: Box<UclError>,
    },
    /// Lexical or grammatical error at a specific line and column.
    Syntax {
        /// Source position where the error occurred.
        span: Span,
        /// Description of the syntax failure.
        message: String,
    },
    /// Number or byte size cannot be represented in `neotales_config::Value`.
    Unrepresentable {
        /// Source position of the unrepresentable literal.
        span: Span,
        /// Description of the overflow or non-finite value.
        message: String,
    },
    /// An `.include` directive exceeded [`MAX_INCLUDE_DEPTH`].
    IncludeDepth {
        /// Source position of the `.include` directive.
        span: Span,
        /// Maximum allowed depth.
        max_depth: usize,
    },
    /// A cyclic `.include` chain was detected.
    IncludeCycle {
        /// Source position of the cyclic `.include` directive.
        span: Span,
    },
    /// A required `.include` target file or directory was not found.
    IncludeMissing {
        /// Source position of the `.include` directive.
        span: Span,
    },
    /// Underlying I/O or UTF-8 failure reading a UCL file.
    Io {
        /// Description of the I/O failure.
        message: String,
    },
}

impl UclError {
    /// Innermost error classification without the file context wrapper.
    pub fn cause(&self) -> &Self {
        match self {
            Self::File { error, .. } => error.cause(),
            other => other,
        }
    }
    fn syntax(span: Span, message: impl Into<String>) -> Self {
        Self::Syntax {
            span,
            message: message.into(),
        }
    }

    fn unrepresentable(span: Span, message: impl Into<String>) -> Self {
        Self::Unrepresentable {
            span,
            message: message.into(),
        }
    }

    /// Returns the source [`Span`] associated with this error, if any.
    pub const fn span(&self) -> Option<Span> {
        match self {
            Self::File { error, .. } => error.span(),
            Self::Syntax { span, .. }
            | Self::Unrepresentable { span, .. }
            | Self::IncludeDepth { span, .. }
            | Self::IncludeCycle { span }
            | Self::IncludeMissing { span } => Some(*span),
            Self::Io { .. } => None,
        }
    }

    /// Converts this error into a sanitized [`neotales_config::SourceError`].
    pub fn to_source_error(&self) -> SourceError {
        match self {
            Self::File { error, .. } => error.to_source_error(),
            Self::Unrepresentable { .. } => SourceError::unrepresentable(),
            Self::IncludeMissing { .. } | Self::Io { .. } => SourceError::unavailable(),
            Self::Syntax { .. } | Self::IncludeDepth { .. } | Self::IncludeCycle { .. } => {
                SourceError::invalid()
            }
        }
    }
}

impl fmt::Display for UclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { path, error } => write!(f, "{}: {error}", path.display()),
            Self::Syntax { span, message } => write!(f, "UCL syntax error at {span}: {message}"),
            Self::Unrepresentable { span, message } => {
                write!(f, "UCL unrepresentable value at {span}: {message}")
            }
            Self::IncludeDepth { span, max_depth } => {
                write!(
                    f,
                    "UCL include depth exceeded maximum of {max_depth} at {span}"
                )
            }
            Self::IncludeCycle { span } => {
                write!(f, "UCL cyclic .include detected at {span}")
            }
            Self::IncludeMissing { span } => {
                write!(f, "UCL .include target not found at {span}")
            }
            Self::Io { message } => write!(f, "UCL I/O error: {message}"),
        }
    }
}

impl std::error::Error for UclError {}

/// A UCL file configuration source implementing [`neotales_config::Source`].
///
/// Tracks the root file and all transitively included files in [`Source::watch_paths`]
/// so `neotales_config::reload::Reload` detects edits inside `.include`d files.
#[derive(Clone)]
pub struct UclSource {
    path: PathBuf,
    optional: bool,
    reload_on_change: bool,
    allow_outside_root: bool,
    watch_cache: Arc<Mutex<Vec<PathBuf>>>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "file paths may identify host topology; only behavior flags are shown"
)]
impl fmt::Debug for UclSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UclSource")
            .field("optional", &self.optional)
            .field("reload_on_change", &self.reload_on_change)
            .finish_non_exhaustive()
    }
}

impl UclSource {
    /// Creates a new [`UclSource`] reading `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            optional: false,
            reload_on_change: true,
            allow_outside_root: false,
            watch_cache: Arc::default(),
        }
    }

    /// Treats a missing root file (`NotFound`) as an empty map instead of an error.
    #[must_use]
    pub const fn optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    /// Controls whether this source contributes its root and included paths to [`Source::watch_paths`].
    #[must_use]
    pub const fn reload_on_change(mut self, reload_on_change: bool) -> Self {
        self.reload_on_change = reload_on_change;
        self
    }

    /// Returns the configured root file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly disables the default include jail at the base file's directory.
    #[must_use]
    pub const fn allow_outside_root(mut self, allow: bool) -> Self {
        self.allow_outside_root = allow;
        self
    }

    /// Loads with structured file and parser diagnostics intact.
    pub fn load_detailed(&self) -> Result<Value, UclError> {
        if self.optional
            && let Err(err) = fs::metadata(&self.path)
            && is_true_not_found(&self.path, &err)
        {
            return Ok(Value::Map(BTreeMap::new()));
        }
        let mut ctx = IncludeContext::new();
        let result = parse_file_context(&self.path, self.allow_outside_root, &mut ctx);
        let mut cache = self
            .watch_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Retain last-good dependencies on failed parses; add newly discovered ones.
        if result.is_ok() {
            cache.clear();
        }
        for path in ctx.included_paths {
            if !cache.contains(&path) {
                cache.push(path);
            }
        }
        result
    }
}

impl Source for UclSource {
    fn load(&self) -> Result<Value, SourceError> {
        self.load_detailed().map_err(|err| err.to_source_error())
    }

    fn watch_paths(&self) -> Vec<PathBuf> {
        if !self.reload_on_change {
            return Vec::new();
        }
        let _ = self.load_detailed();
        let mut paths = self
            .watch_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if !paths.contains(&self.path) {
            paths.push(self.path.clone());
        }
        paths
    }
}

/// Parses a UCL document string into a [`neotales_config::Value::Map`].
///
/// Relative `.include` directives (if any) resolve against the current working directory.
pub fn parse_ucl_str(input: &str) -> Result<Value, UclError> {
    let mut ctx = IncludeContext::new();
    let map = parse_root_str(input, None, &mut ctx)?;
    Ok(Value::Map(map))
}

/// Parses a UCL file (and any `.include` directives) into a [`neotales_config::Value::Map`]
/// and returns all participating file paths (root + included files) for watch tracking.
pub fn parse_ucl_file(path: &Path) -> Result<(Value, Vec<PathBuf>), UclError> {
    let mut ctx = IncludeContext::new();
    let value = parse_file_context(path, false, &mut ctx)?;
    Ok((value, ctx.included_paths))
}

fn parse_file_context(
    path: &Path,
    allow_outside_root: bool,
    ctx: &mut IncludeContext,
) -> Result<Value, UclError> {
    ctx.record_path(path.to_path_buf());
    let canonical = fs::canonicalize(path).map_err(|err| UclError::Io {
        message: format!("failed to resolve UCL file {}: {err}", path.display()),
    })?;
    ctx.root = if allow_outside_root {
        None
    } else {
        canonical.parent().map(Path::to_path_buf)
    };
    ctx.active_stack.push(canonical.clone());
    let map = read_and_parse_file(&canonical, ctx)?;
    ctx.active_stack.pop();
    Ok(Value::Map(map))
}

/// Recursively deep-merges `overlay` into `base`.
///
/// - When both `base` and `overlay` have a `Value::Map` at the same key, they merge recursively.
/// - Otherwise (`Scalar`, `Array`, `Null`, or `Map`/non-`Map` mismatch), `overlay` replaces `base`.
pub(crate) fn deep_merge_maps(
    base: &mut BTreeMap<String, Value>,
    overlay: BTreeMap<String, Value>,
) {
    for (key, value) in overlay {
        match (base.entry(key), value) {
            (Entry::Occupied(mut existing), Value::Map(overlay_map)) => {
                if let Value::Map(base_map) = existing.get_mut() {
                    deep_merge_maps(base_map, overlay_map);
                } else {
                    existing.insert(Value::Map(overlay_map));
                }
            }
            (Entry::Occupied(mut existing), other) => {
                existing.insert(other);
            }
            (Entry::Vacant(vacant), val) => {
                vacant.insert(val);
            }
        }
    }
}

pub(crate) fn is_true_not_found(path: &Path, err: &io::Error) -> bool {
    if err.kind() != io::ErrorKind::NotFound {
        return false;
    }
    #[cfg(windows)]
    {
        for ancestor in path.ancestors().skip(1) {
            if let Ok(meta) = fs::symlink_metadata(ancestor)
                && !meta.is_dir()
            {
                return false;
            }
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    true
}

struct IncludeContext {
    depth: usize,
    active_stack: Vec<PathBuf>,
    included_paths: Vec<PathBuf>,
    root: Option<PathBuf>,
}

impl IncludeContext {
    fn read_include(
        &mut self,
        path: &Path,
        span: Span,
        optional: bool,
    ) -> Result<Option<BTreeMap<String, Value>>, UclError> {
        if self.depth >= MAX_INCLUDE_DEPTH {
            return Err(UclError::IncludeDepth {
                span,
                max_depth: MAX_INCLUDE_DEPTH,
            });
        }
        let canonical = match fs::canonicalize(path) {
            Ok(c) => c,
            Err(err) if optional && is_true_not_found(path, &err) => return Ok(None),
            Err(err) => {
                return Err(UclError::Io {
                    message: format!(
                        "failed to canonicalize included UCL file {}: {err}",
                        path.display()
                    ),
                });
            }
        };
        if self
            .root
            .as_ref()
            .is_some_and(|root| !canonical.starts_with(root))
        {
            return Err(UclError::syntax(
                span,
                "included UCL file escapes config root; use allow_outside_root(true) explicitly to opt out",
            ));
        }
        if self.active_stack.contains(&canonical) {
            return Err(UclError::IncludeCycle { span });
        }
        self.record_path(path.to_path_buf());
        self.record_path(canonical.clone());
        self.active_stack.push(canonical.clone());
        self.depth += 1;
        let included = read_and_parse_file(&canonical, self);
        self.depth -= 1;
        self.active_stack.pop();
        included.map(Some)
    }

    fn new() -> Self {
        Self {
            depth: 0,
            active_stack: Vec::new(),
            included_paths: Vec::new(),
            root: None,
        }
    }

    fn record_path(&mut self, path: PathBuf) {
        if !self.included_paths.contains(&path) {
            self.included_paths.push(path);
        }
    }
}

fn read_and_parse_file(
    path: &Path,
    ctx: &mut IncludeContext,
) -> Result<BTreeMap<String, Value>, UclError> {
    let read = || -> Result<String, UclError> {
        let metadata = fs::metadata(path).map_err(|err| UclError::Io {
            message: err.to_string(),
        })?;
        if !metadata.is_file() || metadata.len() > MAX_UCL_FILE_BYTES {
            return Err(UclError::Io {
                message: "UCL requires a regular file of at most 4 MiB".to_owned(),
            });
        }
        let file = fs::File::open(path).map_err(|err| UclError::Io {
            message: err.to_string(),
        })?;
        let metadata = file.metadata().map_err(|err| UclError::Io {
            message: err.to_string(),
        })?;
        if !metadata.is_file() || metadata.len() > MAX_UCL_FILE_BYTES {
            return Err(UclError::Io {
                message: "UCL requires a regular file of at most 4 MiB".to_owned(),
            });
        }
        let mut bytes = Vec::new();
        file.take(MAX_UCL_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| UclError::Io {
                message: err.to_string(),
            })?;
        if bytes.len() as u64 > MAX_UCL_FILE_BYTES {
            return Err(UclError::Io {
                message: "UCL file exceeds 4 MiB".to_owned(),
            });
        }
        String::from_utf8(bytes).map_err(|_| UclError::Io {
            message: "UCL file is not valid UTF-8".to_owned(),
        })
    };
    let result = read().and_then(|text| parse_root_str(&text, path.parent(), ctx));
    result.map_err(|error| match error {
        UclError::File { .. } => error,
        error => UclError::File {
            path: path.to_path_buf(),
            error: Box::new(error),
        },
    })
}

fn parse_root_str(
    input: &str,
    base_dir: Option<&Path>,
    ctx: &mut IncludeContext,
) -> Result<BTreeMap<String, Value>, UclError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = Parser::new(input, base_dir, ctx);
    parser.parse_root()
}

struct Scanner<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    column: usize,
}

impl<'a> Scanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            column: 1,
        }
    }

    const fn span(&self) -> Span {
        Span {
            line: self.line,
            column: self.column,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(ch)
    }

    /// Skips whitespace and comments (`#`, `//`, `/* ... */`).
    /// Returns `true` if at least one `\n` was encountered.
    fn skip_trivia(&mut self) -> Result<bool, UclError> {
        let mut saw_newline = false;
        loop {
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    saw_newline = true;
                    self.advance();
                } else if ch == ' ' || ch == '\t' || ch == '\r' {
                    self.advance();
                } else {
                    break;
                }
            }

            if self.starts_with("#") || self.starts_with("//") {
                while let Some(ch) = self.peek() {
                    if ch == '\n' {
                        break;
                    }
                    self.advance();
                }
                continue;
            }

            if self.starts_with("/*") {
                let start_span = self.span();
                self.advance();
                self.advance();
                let mut depth = 1_usize;
                while depth > 0 {
                    if self.starts_with("/*") {
                        depth += 1;
                        self.advance();
                        self.advance();
                    } else if self.starts_with("*/") {
                        depth -= 1;
                        self.advance();
                        self.advance();
                    } else if let Some(ch) = self.advance() {
                        if ch == '\n' {
                            saw_newline = true;
                        }
                    } else {
                        return Err(UclError::syntax(start_span, "unterminated block comment"));
                    }
                }
                continue;
            }

            break;
        }
        Ok(saw_newline)
    }

    fn scan_double_quoted(&mut self) -> Result<String, UclError> {
        let start_span = self.span();
        self.advance(); // opening '"'
        let mut out = String::new();

        loop {
            let Some(ch) = self.advance() else {
                return Err(UclError::syntax(
                    start_span,
                    "unterminated double-quoted string",
                ));
            };
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc_span = self.span();
                    let Some(esc) = self.advance() else {
                        return Err(UclError::syntax(
                            start_span,
                            "unterminated escape in double-quoted string",
                        ));
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.scan_hex4(esc_span)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.starts_with("\\u") {
                                    return Err(UclError::syntax(
                                        esc_span,
                                        "lone UTF-16 high surrogate in string escape",
                                    ));
                                }
                                self.advance(); // '\'
                                self.advance(); // 'u'
                                let low_span = self.span();
                                let low = self.scan_hex4(low_span)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(UclError::syntax(
                                        low_span,
                                        "invalid UTF-16 surrogate pair in string escape",
                                    ));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let scalar = char::from_u32(cp).ok_or_else(|| {
                                    UclError::syntax(low_span, "invalid Unicode scalar value")
                                })?;
                                out.push(scalar);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(UclError::syntax(
                                    esc_span,
                                    "unexpected UTF-16 low surrogate in string escape",
                                ));
                            } else {
                                let scalar = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    UclError::syntax(esc_span, "invalid Unicode escape")
                                })?;
                                out.push(scalar);
                            }
                        }
                        other => {
                            return Err(UclError::syntax(
                                esc_span,
                                format!("unsupported escape sequence '\\{other}'"),
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn scan_hex4(&mut self, err_span: Span) -> Result<u16, UclError> {
        let mut val = 0_u16;
        for _ in 0..4 {
            let Some(ch) = self.advance() else {
                return Err(UclError::syntax(err_span, "truncated \\uXXXX escape"));
            };
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| UclError::syntax(err_span, "invalid hex digit in \\uXXXX escape"))?;
            val = (val << 4) | u16::try_from(digit).unwrap_or(0);
        }
        Ok(val)
    }

    fn scan_single_quoted(&mut self) -> Result<String, UclError> {
        let start_span = self.span();
        self.advance(); // opening '\''
        let mut out = String::new();

        loop {
            let Some(ch) = self.advance() else {
                return Err(UclError::syntax(
                    start_span,
                    "unterminated single-quoted string",
                ));
            };
            match ch {
                '\'' => return Ok(out),
                '\\' => match self.peek() {
                    Some('\'') => {
                        self.advance();
                        out.push('\'');
                    }
                    Some('\\') => {
                        self.advance();
                        out.push('\\');
                    }
                    _ => out.push('\\'),
                },
                other => out.push(other),
            }
        }
    }

    fn scan_heredoc(&mut self) -> Result<String, UclError> {
        let start_span = self.span();
        self.advance(); // '<'
        self.advance(); // '<'

        let mut tag = String::new();
        while let Some(ch) = self.peek() {
            if ch == '\r' || ch == '\n' {
                break;
            }
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                tag.push(ch);
                self.advance();
            } else {
                return Err(UclError::syntax(
                    self.span(),
                    "invalid character in heredoc delimiter tag",
                ));
            }
        }
        if tag.is_empty() {
            return Err(UclError::syntax(start_span, "empty heredoc delimiter tag"));
        }

        match self.peek() {
            Some('\r') => {
                self.advance();
                if self.peek() == Some('\n') {
                    self.advance();
                } else {
                    return Err(UclError::syntax(
                        self.span(),
                        "expected newline after heredoc tag",
                    ));
                }
            }
            Some('\n') => {
                self.advance();
            }
            _ => {
                return Err(UclError::syntax(
                    self.span(),
                    "expected newline after heredoc tag",
                ));
            }
        }

        let mut lines = Vec::new();
        loop {
            if self.peek().is_none() {
                return Err(UclError::syntax(
                    start_span,
                    format!("unterminated heredoc waiting for '{tag}'"),
                ));
            }

            let line_start = self.pos;
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    break;
                }
                self.advance();
            }
            let raw_line = &self.src[line_start..self.pos];
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if self.peek() == Some('\n') {
                self.advance();
            }

            if line == tag {
                return Ok(lines.join("\n"));
            }
            lines.push(line);
        }
    }

    fn scan_key_bareword(&mut self) -> Result<String, UclError> {
        let start_span = self.span();
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_whitespace()
                || matches!(
                    ch,
                    '=' | ':' | '{' | '}' | '[' | ']' | ';' | ',' | '(' | ')' | '"' | '\'' | '#'
                )
                || self.starts_with("//")
                || self.starts_with("/*")
            {
                break;
            }
            self.advance();
        }
        if self.pos == start {
            return Err(UclError::syntax(start_span, "expected key or directive"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn scan_value_bareword(&mut self) -> Result<(String, Span), UclError> {
        let start_span = self.span();
        let start = self.pos;
        let mut brace_depth = 0_usize;
        let mut prev_char: Option<char> = None;

        while let Some(ch) = self.peek() {
            if ch.is_whitespace()
                || matches!(ch, ';' | ',' | ']' | '#')
                || self.starts_with("/*")
                || (self.starts_with("//") && prev_char != Some(':'))
            {
                break;
            }
            if ch == '{' {
                if self.pos == start {
                    break;
                }
                brace_depth += 1;
            } else if ch == '}' {
                if brace_depth == 0 {
                    break;
                }
                brace_depth -= 1;
            }
            prev_char = Some(ch);
            self.advance();
        }

        if self.pos == start {
            return Err(UclError::syntax(start_span, "expected value"));
        }
        if brace_depth != 0 {
            return Err(UclError::syntax(
                start_span,
                "unbalanced '{' in bareword value",
            ));
        }
        Ok((self.src[start..self.pos].to_owned(), start_span))
    }
}

struct Parser<'a, 'ctx> {
    scanner: Scanner<'a>,
    base_dir: Option<&'a Path>,
    ctx: &'ctx mut IncludeContext,
}

impl<'a, 'ctx> Parser<'a, 'ctx> {
    fn new(src: &'a str, base_dir: Option<&'a Path>, ctx: &'ctx mut IncludeContext) -> Self {
        Self {
            scanner: Scanner::new(src),
            base_dir,
            ctx,
        }
    }

    fn parse_root(&mut self) -> Result<BTreeMap<String, Value>, UclError> {
        self.scanner.skip_trivia()?;
        if self.scanner.peek() == Some('{') {
            self.scanner.advance();
            let map = self.parse_map_entries(true)?;
            self.scanner.skip_trivia()?;
            while matches!(self.scanner.peek(), Some(';' | ',')) {
                self.scanner.advance();
                self.scanner.skip_trivia()?;
            }
            if let Some(ch) = self.scanner.peek() {
                return Err(UclError::syntax(
                    self.scanner.span(),
                    format!("unexpected trailing character '{ch}' after root block"),
                ));
            }
            Ok(map)
        } else {
            self.parse_map_entries(false)
        }
    }

    fn parse_map_entries(
        &mut self,
        stop_at_rbrace: bool,
    ) -> Result<BTreeMap<String, Value>, UclError> {
        let mut map = BTreeMap::new();

        loop {
            self.scanner.skip_trivia()?;
            match self.scanner.peek() {
                None => {
                    if stop_at_rbrace {
                        return Err(UclError::syntax(
                            self.scanner.span(),
                            "unterminated map block (expected '}')",
                        ));
                    }
                    return Ok(map);
                }
                Some('}') => {
                    if stop_at_rbrace {
                        self.scanner.advance();
                        return Ok(map);
                    }
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        "unexpected '}' at top level",
                    ));
                }
                Some(';' | ',') => {
                    self.scanner.advance();
                    continue;
                }
                _ => {}
            }

            let entry_span = self.scanner.span();
            let (key, quoted_key) = match self.scanner.peek() {
                Some('"') => (self.scanner.scan_double_quoted()?, true),
                Some('\'') => (self.scanner.scan_single_quoted()?, true),
                _ => (self.scanner.scan_key_bareword()?, false),
            };

            if !quoted_key && key == ".include" {
                self.parse_include(entry_span, &mut map)?;
                self.consume_optional_terminator()?;
                continue;
            }

            self.scanner.skip_trivia()?;
            match self.scanner.peek() {
                Some('[') => {
                    let value = self.parse_value()?;
                    deep_merge_entry(&mut map, key, value);
                    self.consume_optional_terminator()?;
                }
                Some('=' | ':') => {
                    self.scanner.advance();
                    let value = self.parse_value()?;
                    deep_merge_entry(&mut map, key, value);
                    self.consume_optional_terminator()?;
                }
                Some('{') => {
                    self.scanner.advance();
                    let block = self.parse_map_entries(true)?;
                    deep_merge_entry(&mut map, key, Value::Map(block));
                    self.consume_optional_terminator()?;
                }
                Some(_) => {
                    let mut labels = Vec::new();
                    loop {
                        self.scanner.skip_trivia()?;
                        match self.scanner.peek() {
                            Some('{') => {
                                self.scanner.advance();
                                break;
                            }
                            Some('"') => labels.push(self.scanner.scan_double_quoted()?),
                            Some('\'') => labels.push(self.scanner.scan_single_quoted()?),
                            Some(ch) if !matches!(ch, '=' | ':' | '}' | '[' | ']' | ';' | ',') => {
                                labels.push(self.scanner.scan_key_bareword()?);
                            }
                            _ => {
                                return Err(UclError::syntax(
                                    self.scanner.span(),
                                    "expected '=', ':', label, or '{' after key",
                                ));
                            }
                        }
                    }

                    let block = self.parse_map_entries(true)?;
                    let mut nested = Value::Map(block);
                    for label in labels.into_iter().rev() {
                        let mut wrapper = BTreeMap::new();
                        wrapper.insert(label, nested);
                        nested = Value::Map(wrapper);
                    }
                    deep_merge_entry(&mut map, key, nested);
                    self.consume_optional_terminator()?;
                }
                None => {
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        "unexpected end of file after key",
                    ));
                }
            }
        }
    }

    fn consume_optional_terminator(&mut self) -> Result<(), UclError> {
        self.scanner.skip_trivia()?;
        while matches!(self.scanner.peek(), Some(';' | ',')) {
            self.scanner.advance();
            self.scanner.skip_trivia()?;
        }
        Ok(())
    }

    fn parse_include(
        &mut self,
        directive_span: Span,
        target_map: &mut BTreeMap<String, Value>,
    ) -> Result<(), UclError> {
        self.scanner.skip_trivia()?;

        let mut try_include = false;
        if self.scanner.peek() == Some('(') {
            self.scanner.advance();
            loop {
                self.scanner.skip_trivia()?;
                if self.scanner.peek() == Some(')') {
                    self.scanner.advance();
                    break;
                }
                let param = self.scanner.scan_key_bareword()?;
                self.scanner.skip_trivia()?;
                if self.scanner.peek() != Some('=') {
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        "expected '=' after .include parameter name",
                    ));
                }
                self.scanner.advance();
                self.scanner.skip_trivia()?;
                let val = self.scanner.scan_key_bareword()?;
                if param == "try" {
                    try_include = match val.to_ascii_lowercase().as_str() {
                        "true" | "yes" | "on" => true,
                        "false" | "no" | "off" => false,
                        _ => {
                            return Err(UclError::syntax(
                                self.scanner.span(),
                                "invalid boolean for .include(try=...)",
                            ));
                        }
                    };
                } else {
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        format!("unknown .include option '{param}'"),
                    ));
                }

                self.scanner.skip_trivia()?;
                if self.scanner.peek() == Some(',') {
                    self.scanner.advance();
                } else if self.scanner.peek() != Some(')') {
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        "expected ',' or ')' in .include options",
                    ));
                }
            }
            self.scanner.skip_trivia()?;
        }

        let pattern = match self.scanner.peek() {
            Some('"') => self.scanner.scan_double_quoted()?,
            Some('\'') => self.scanner.scan_single_quoted()?,
            _ => {
                return Err(UclError::syntax(
                    self.scanner.span(),
                    "expected quoted path string after .include",
                ));
            }
        };

        let raw = Path::new(&pattern);
        let resolved = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            self.base_dir.unwrap_or_else(|| Path::new(".")).join(raw)
        };
        if (try_include || pattern.contains('*'))
            && let Some(parent) = resolved.parent()
        {
            self.ctx.record_path(parent.to_path_buf());
            // Watch the closest existing ancestor too, for optional missing directories.
            if let Some(existing) = parent.ancestors().find(|p| p.is_dir()) {
                self.ctx.record_path(existing.to_path_buf());
            }
        }
        let resolved_paths =
            resolve_include_paths(&pattern, self.base_dir, directive_span, try_include)?;

        for inc_path in resolved_paths {
            if let Some(map) = self
                .ctx
                .read_include(&inc_path, directive_span, try_include)?
            {
                deep_merge_maps(target_map, map);
            }
        }

        Ok(())
    }

    fn parse_value(&mut self) -> Result<Value, UclError> {
        self.scanner.skip_trivia()?;
        match self.scanner.peek() {
            None => Err(UclError::syntax(
                self.scanner.span(),
                "expected value, found end of file",
            )),
            Some('{') => {
                self.scanner.advance();
                Ok(Value::Map(self.parse_map_entries(true)?))
            }
            Some('[') => {
                self.scanner.advance();
                self.parse_array()
            }
            Some('"') => Ok(Value::String(self.scanner.scan_double_quoted()?)),
            Some('\'') => Ok(Value::String(self.scanner.scan_single_quoted()?)),
            Some(_) if self.scanner.starts_with("<<") => {
                Ok(Value::String(self.scanner.scan_heredoc()?))
            }
            Some(_) => {
                let (raw, span) = self.scanner.scan_value_bareword()?;
                interpret_bareword(&raw, span)
            }
        }
    }

    fn parse_array(&mut self) -> Result<Value, UclError> {
        let mut items = Vec::new();
        let mut need_sep = false;

        loop {
            let saw_nl = self.scanner.skip_trivia()?;
            if self.scanner.peek() == Some(']') {
                self.scanner.advance();
                return Ok(Value::Array(items));
            }
            if self.scanner.peek().is_none() {
                return Err(UclError::syntax(
                    self.scanner.span(),
                    "unterminated array literal (expected ']')",
                ));
            }
            if need_sep && !saw_nl {
                return Err(UclError::syntax(
                    self.scanner.span(),
                    "expected ',' or newline between array elements",
                ));
            }

            items.push(self.parse_value()?);

            let saw_nl_after = self.scanner.skip_trivia()?;
            match self.scanner.peek() {
                Some(',') => {
                    self.scanner.advance();
                    need_sep = false;
                }
                Some(']') => {
                    self.scanner.advance();
                    return Ok(Value::Array(items));
                }
                None => {
                    return Err(UclError::syntax(
                        self.scanner.span(),
                        "unterminated array literal (expected ']')",
                    ));
                }
                Some(_) => {
                    need_sep = !saw_nl_after;
                }
            }
        }
    }
}

fn deep_merge_entry(map: &mut BTreeMap<String, Value>, key: String, value: Value) {
    match (map.entry(key), value) {
        (Entry::Occupied(mut existing), Value::Map(overlay_map)) => {
            if let Value::Map(base_map) = existing.get_mut() {
                deep_merge_maps(base_map, overlay_map);
            } else {
                existing.insert(Value::Map(overlay_map));
            }
        }
        (Entry::Occupied(mut existing), other) => {
            existing.insert(other);
        }
        (Entry::Vacant(vacant), val) => {
            vacant.insert(val);
        }
    }
}

fn resolve_include_paths(
    pattern: &str,
    base_dir: Option<&Path>,
    span: Span,
    try_include: bool,
) -> Result<Vec<PathBuf>, UclError> {
    if pattern.is_empty() {
        return Err(UclError::syntax(span, ".include path cannot be empty"));
    }

    let raw_path = Path::new(pattern);
    let resolved = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    if pattern.contains('*') {
        let Some(file_pat) = resolved.file_name().and_then(|n| n.to_str()) else {
            return Err(UclError::syntax(span, "invalid glob pattern in .include"));
        };
        let parent = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        if parent.to_string_lossy().contains('*') {
            return Err(UclError::syntax(
                span,
                "wildcards are only supported in the filename component of .include",
            ));
        }

        let Some((prefix, suffix)) = file_pat.split_once('*') else {
            return Err(UclError::syntax(span, "invalid glob pattern in .include"));
        };
        if suffix.contains('*') {
            return Err(UclError::syntax(
                span,
                "at most one '*' wildcard is supported in .include glob",
            ));
        }

        let entries = match fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(err) if try_include && is_true_not_found(parent, &err) => return Ok(Vec::new()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(UclError::IncludeMissing { span });
            }
            Err(err) => {
                return Err(UclError::Io {
                    message: format!("failed to read .include directory: {err}"),
                });
            }
        };

        let mut matched = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| UclError::Io {
                message: format!("failed to read .include directory entry: {err}"),
            })?;
            let entry_path = entry.path();
            if !entry_path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.len() >= prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
            {
                matched.push((name, entry_path));
            }
        }
        matched.sort_by(|a, b| a.0.cmp(&b.0));
        return Ok(matched.into_iter().map(|(_, p)| p).collect());
    }

    match fs::metadata(&resolved) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(UclError::Io {
                    message: ".include target is a directory".to_owned(),
                });
            }
            Ok(vec![resolved])
        }
        Err(err) if try_include && is_true_not_found(&resolved, &err) => Ok(Vec::new()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(UclError::IncludeMissing { span }),
        Err(err) => Err(UclError::Io {
            message: format!("failed to inspect .include target: {err}"),
        }),
    }
}

fn interpret_bareword(raw: &str, span: Span) -> Result<Value, UclError> {
    if raw.eq_ignore_ascii_case("true")
        || raw.eq_ignore_ascii_case("yes")
        || raw.eq_ignore_ascii_case("on")
    {
        return Ok(Value::Bool(true));
    }
    if raw.eq_ignore_ascii_case("false")
        || raw.eq_ignore_ascii_case("no")
        || raw.eq_ignore_ascii_case("off")
    {
        return Ok(Value::Bool(false));
    }
    if raw == "null" {
        return Ok(Value::Null);
    }

    let lower = raw.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
    ) {
        return Err(UclError::unrepresentable(
            span,
            "non-finite floating point literal",
        ));
    }

    if let Some(dur) = try_parse_duration(raw, &lower, span)? {
        return Ok(dur);
    }

    if let Some(bytes) = try_parse_byte_size(&lower, span)? {
        return Ok(bytes);
    }

    if let Some(int_val) = try_parse_integer(raw, span)? {
        return Ok(Value::Integer(int_val));
    }

    if let Some(float_val) = try_parse_float(raw, span)? {
        return Ok(Value::Float(float_val));
    }

    Ok(Value::String(raw.to_owned()))
}

fn try_parse_duration(raw: &str, lower: &str, span: Span) -> Result<Option<Value>, UclError> {
    let suffixes = ["ms", "s", "m", "h", "d"];
    for suffix in suffixes {
        if let Some(num_part) = lower.strip_suffix(suffix)
            && is_clean_unsigned_digits(num_part)
        {
            let clean: String = num_part.chars().filter(|&c| c != '_').collect();
            clean
                .parse::<u64>()
                .map_err(|_| UclError::unrepresentable(span, "duration integer overflow"))?;
            return Ok(Some(Value::String(raw.to_owned())));
        }
    }
    Ok(None)
}

fn try_parse_byte_size(lower: &str, span: Span) -> Result<Option<Value>, UclError> {
    const UNITS: [(&str, u128); 10] = [
        ("kib", 1_024),
        ("mib", 1_024 * 1_024),
        ("gib", 1_024 * 1_024 * 1_024),
        ("kb", 1_000),
        ("mb", 1_000_000),
        ("gb", 1_000_000_000),
        ("b", 1),
        ("k", 1_000),
        ("m", 1_000_000),
        ("g", 1_000_000_000),
    ];

    if lower.starts_with("0x") || lower.starts_with("+0x") || lower.starts_with("-0x") {
        return Ok(None);
    }

    for (unit, multiplier) in UNITS {
        let Some(num_part) = lower.strip_suffix(unit) else {
            continue;
        };
        if is_clean_unsigned_digits(num_part) {
            let clean: String = num_part.chars().filter(|&c| c != '_').collect();
            let count = clean
                .parse::<u128>()
                .map_err(|_| UclError::unrepresentable(span, "byte size overflow"))?;
            let total = count
                .checked_mul(multiplier)
                .ok_or_else(|| UclError::unrepresentable(span, "byte size overflow"))?;
            let as_i128 = i128::try_from(total)
                .map_err(|_| UclError::unrepresentable(span, "byte size overflow"))?;
            return Ok(Some(Value::Integer(as_i128)));
        }

        if let Some(val) = parse_unsigned_float_literal(num_part) {
            if !val.is_finite() || val < 0.0 {
                return Err(UclError::unrepresentable(span, "invalid byte size float"));
            }
            #[allow(
                clippy::cast_precision_loss,
                reason = "multipliers fit within 2^30 so conversion to f64 is exact"
            )]
            let product = val * (multiplier as f64);
            #[allow(
                clippy::cast_precision_loss,
                reason = "bounds check against i128::MAX before truncating"
            )]
            if !product.is_finite() || product < 0.0 || product > (i128::MAX as f64) {
                return Err(UclError::unrepresentable(span, "byte size overflow"));
            }
            #[allow(
                clippy::cast_possible_truncation,
                reason = "product is checked finite, non-negative, and within i128::MAX"
            )]
            let rounded = product.round() as i128;
            return Ok(Some(Value::Integer(rounded)));
        }
    }
    Ok(None)
}

fn try_parse_integer(raw: &str, span: Span) -> Result<Option<i128>, UclError> {
    let (negative, rest) = if let Some(r) = raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, raw)
    };

    if let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        if !is_clean_hex_digits(hex_body) {
            return Ok(None);
        }
        let clean: String = hex_body.chars().filter(|&c| c != '_').collect();
        let mag = u128::from_str_radix(&clean, 16)
            .map_err(|_| UclError::unrepresentable(span, "hex integer overflow"))?;
        return signed_i128_from_magnitude(negative, mag, span).map(Some);
    }

    if !is_clean_unsigned_digits(rest) {
        return Ok(None);
    }
    let clean: String = rest.chars().filter(|&c| c != '_').collect();
    let mag = clean
        .parse::<u128>()
        .map_err(|_| UclError::unrepresentable(span, "decimal integer overflow"))?;
    signed_i128_from_magnitude(negative, mag, span).map(Some)
}

fn signed_i128_from_magnitude(negative: bool, mag: u128, span: Span) -> Result<i128, UclError> {
    if negative {
        let min_mag = 1_u128 << 127;
        if mag > min_mag {
            return Err(UclError::unrepresentable(span, "integer underflow"));
        }
        if mag == min_mag {
            Ok(i128::MIN)
        } else {
            Ok(-i128::try_from(mag).unwrap_or(0))
        }
    } else {
        i128::try_from(mag).map_err(|_| UclError::unrepresentable(span, "integer overflow"))
    }
}

fn try_parse_float(raw: &str, span: Span) -> Result<Option<f64>, UclError> {
    let rest = raw
        .strip_prefix('-')
        .or_else(|| raw.strip_prefix('+'))
        .unwrap_or(raw);
    if !is_float_syntax(rest) {
        return Ok(None);
    }
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    let parsed: f64 = clean
        .parse()
        .map_err(|_| UclError::unrepresentable(span, "invalid floating point literal"))?;
    if !parsed.is_finite() {
        return Err(UclError::unrepresentable(
            span,
            "non-finite floating point value",
        ));
    }
    Ok(Some(parsed))
}

fn parse_unsigned_float_literal(raw: &str) -> Option<f64> {
    if !is_float_syntax(raw) {
        return None;
    }
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    clean.parse::<f64>().ok()
}

fn is_float_syntax(s: &str) -> bool {
    if s.is_empty() || (!s.contains('.') && !s.contains('e') && !s.contains('E')) {
        return false;
    }
    let (mantissa, exp) = if let Some((m, e)) = s.split_once(['e', 'E']) {
        let e_digits = e.strip_prefix(['+', '-']).unwrap_or(e);
        if !is_clean_unsigned_digits(e_digits) {
            return false;
        }
        (m, Some(e))
    } else {
        (s, None)
    };

    if let Some((whole, frac)) = mantissa.split_once('.') {
        if whole.is_empty() && frac.is_empty() {
            return false;
        }
        if !whole.is_empty() && !is_clean_unsigned_digits(whole) {
            return false;
        }
        if !frac.is_empty() && !is_clean_unsigned_digits(frac) {
            return false;
        }
        true
    } else {
        exp.is_some() && is_clean_unsigned_digits(mantissa)
    }
}

fn is_clean_unsigned_digits(s: &str) -> bool {
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') {
        return false;
    }
    let mut prev_underscore = false;
    let mut has_digit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            has_digit = true;
            prev_underscore = false;
        } else if ch == '_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else {
            return false;
        }
    }
    has_digit
}

fn is_clean_hex_digits(s: &str) -> bool {
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') {
        return false;
    }
    let mut prev_underscore = false;
    let mut has_digit = false;
    for ch in s.chars() {
        if ch.is_ascii_hexdigit() {
            has_digit = true;
            prev_underscore = false;
        } else if ch == '_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else {
            return false;
        }
    }
    has_digit
}

#[cfg(test)]
mod tests {
    use super::*;
    use neotales_config::Builder;
    use tempfile::tempdir;

    #[test]
    fn parses_comments_strings_heredocs_and_barewords() {
        let src = r#"
            # hash comment
            // line comment
            /* nested /* block */ comment */
            quoted = "line1\nline2\t\"ok\"\\\/\b\f\r\u0041\uD83D\uDE00"
            raw = 'single\nquoted\'escaped\\'
            heredoc = <<EOF
hello
world
EOF
            bind = 0.0.0.0:443
            path = /api/{*rest}
            host = api.example.com
            mode = postgres
            url = https://acme.example.com/directory
        "#;

        let val = parse_ucl_str(src).expect("parse ucl");
        let map = val.as_map().expect("root map");

        assert_eq!(
            map["quoted"],
            Value::String("line1\nline2\t\"ok\"\\/\u{0008}\u{000C}\rA😀".to_owned())
        );
        assert_eq!(
            map["raw"],
            Value::String("single\\nquoted'escaped\\".to_owned())
        );
        assert_eq!(map["heredoc"], Value::String("hello\nworld".to_owned()));
        assert_eq!(map["bind"], Value::String("0.0.0.0:443".to_owned()));
        assert_eq!(map["path"], Value::String("/api/{*rest}".to_owned()));
        assert_eq!(map["host"], Value::String("api.example.com".to_owned()));
        assert_eq!(map["mode"], Value::String("postgres".to_owned()));
        assert_eq!(
            map["url"],
            Value::String("https://acme.example.com/directory".to_owned())
        );
    }

    #[test]
    fn parses_scalars_sizes_and_durations() {
        let src = r"
            b1 = true
            b2 = FALSE
            b3 = yes
            b4 = No
            b5 = on
            b6 = off
            n = null
            i1 = 42
            i2 = -10
            i3 = 1_000_000
            i4 = 0x1a
            f1 = 3.25
            f2 = -0.05
            f3 = 1e-5
            s_b = 512b
            s_k = 4k
            s_kb = 10kb
            s_kib = 64kib
            s_mb = 10mb
            s_mib = 1.5mib
            s_gb = 1gb
            s_gib = 2gib
            d_ms = 500ms
            d_s = 30s
            d_m = 2m
            d_h = 24h
            d_d = 7d
        ";

        let val = parse_ucl_str(src).expect("parse scalars");
        let map = val.as_map().unwrap();

        assert_eq!(map["b1"], Value::Bool(true));
        assert_eq!(map["b2"], Value::Bool(false));
        assert_eq!(map["b3"], Value::Bool(true));
        assert_eq!(map["b4"], Value::Bool(false));
        assert_eq!(map["b5"], Value::Bool(true));
        assert_eq!(map["b6"], Value::Bool(false));
        assert_eq!(map["n"], Value::Null);
        assert_eq!(map["i1"], Value::Integer(42));
        assert_eq!(map["i2"], Value::Integer(-10));
        assert_eq!(map["i3"], Value::Integer(1_000_000));
        assert_eq!(map["i4"], Value::Integer(26));
        assert_eq!(map["f1"], Value::Float(3.25));
        assert_eq!(map["f2"], Value::Float(-0.05));
        assert_eq!(map["f3"], Value::Float(1e-5));
        assert_eq!(map["s_b"], Value::Integer(512));
        assert_eq!(map["s_k"], Value::Integer(4_000));
        assert_eq!(map["s_kb"], Value::Integer(10_000));
        assert_eq!(map["s_kib"], Value::Integer(64 * 1024));
        assert_eq!(map["s_mb"], Value::Integer(10_000_000));
        assert_eq!(map["s_mib"], Value::Integer(1_572_864));
        assert_eq!(map["s_gb"], Value::Integer(1_000_000_000));
        assert_eq!(map["s_gib"], Value::Integer(2 * 1024 * 1024 * 1024));
        assert_eq!(map["d_ms"], Value::String("500ms".to_owned()));
        assert_eq!(map["d_s"], Value::String("30s".to_owned()));
        assert_eq!(map["d_m"], Value::String("2m".to_owned()));
        assert_eq!(map["d_h"], Value::String("24h".to_owned()));
        assert_eq!(map["d_d"], Value::String("7d".to_owned()));
    }

    #[test]
    fn rejects_non_finite_floats() {
        for bad in ["x = nan", "x = inf", "x = -inf", "x = 1e500"] {
            let err = parse_ucl_str(bad).expect_err(bad);
            assert!(matches!(err, UclError::Unrepresentable { .. }));
            assert_eq!(err.to_source_error(), SourceError::unrepresentable());
        }
    }

    #[test]
    fn parses_containers_named_blocks_and_deep_merge() {
        let src = r#"{
            version = 1;
            listeners "https" {
                bind: 0.0.0.0:443,
                protocol = https;
                tls = yes
            }
            services "api" "slots" "blue" {
                weight = 80
            }
            services "api" "slots" "green" {
                weight = 20
            }
            services "api" "slots" "blue" {
                upstreams = [
                    { address = 127.0.0.1:8081 }
                    { address = 127.0.0.1:8082 },
                ]
            }
            routes "api" {
                hosts = [api.example.com, "*.api.local",]
                paths = [/api/{*rest}, /health]
                service = api
            }
            routes "api" {
                hosts = [api.prod.example.com]
            }
        }"#;

        let val = parse_ucl_str(src).expect("parse blocks");
        let map = val.as_map().unwrap();

        let blue = map["services"].as_map().unwrap()["api"].as_map().unwrap()["slots"]
            .as_map()
            .unwrap()["blue"]
            .as_map()
            .unwrap();
        assert_eq!(blue["weight"], Value::Integer(80));
        assert_eq!(blue["upstreams"].as_array().unwrap().len(), 2);

        // Scalar/array redefinition is last-wins
        let hosts = map["routes"].as_map().unwrap()["api"].as_map().unwrap()["hosts"]
            .as_array()
            .unwrap();
        assert_eq!(
            hosts,
            &vec![Value::String("api.prod.example.com".to_owned())]
        );
    }

    #[test]
    fn includes_glob_try_cycle_and_watch_paths() {
        let dir = tempdir().unwrap();
        let conf_d = dir.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();

        fs::write(
            conf_d.join("01-first.ucl"),
            "services \"api\" { connect_timeout = 2s }\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("02-second.ucl"),
            "services \"api\" { request_timeout = 15s }\n",
        )
        .unwrap();

        let main_path = dir.path().join("vaelway.ucl");
        fs::write(
            &main_path,
            r#"
            version = 1
            .include "conf.d/*.ucl"
            .include(try=true) "missing-optional.ucl"
            "#,
        )
        .unwrap();

        let (val, watch_paths) = parse_ucl_file(&main_path).expect("parse with includes");
        let api = &val.as_map().unwrap()["services"].as_map().unwrap()["api"]
            .as_map()
            .unwrap();
        assert_eq!(api["connect_timeout"], Value::String("2s".to_owned()));
        assert_eq!(api["request_timeout"], Value::String("15s".to_owned()));

        assert_eq!(watch_paths.len(), 5);
        assert_eq!(watch_paths[0], main_path);
        assert!(watch_paths.contains(&conf_d.join("01-first.ucl")));
        assert!(watch_paths.contains(&conf_d.join("02-second.ucl")));
        assert!(watch_paths.contains(&conf_d));
        assert!(watch_paths.contains(&dir.path().to_path_buf()));

        // UclSource also tracks glob and optional-include parent directories.
        let src = UclSource::new(&main_path);
        assert_eq!(src.watch_paths(), watch_paths);

        // Missing required include fails with Unavailable
        let bad_missing = dir.path().join("bad_missing.ucl");
        fs::write(&bad_missing, r#".include "does_not_exist.ucl""#).unwrap();
        let err = parse_ucl_file(&bad_missing).unwrap_err();
        assert!(matches!(err.cause(), UclError::IncludeMissing { .. }));
        assert_eq!(err.to_source_error(), SourceError::unavailable());

        // Cycle detection
        let cyc_a = dir.path().join("a.ucl");
        let cyc_b = dir.path().join("b.ucl");
        fs::write(&cyc_a, r#".include "b.ucl""#).unwrap();
        fs::write(&cyc_b, r#".include "a.ucl""#).unwrap();
        let err = parse_ucl_file(&cyc_a).unwrap_err();
        assert!(matches!(err.cause(), UclError::IncludeCycle { .. }));
        assert_eq!(err.to_source_error(), SourceError::invalid());

        // UclSource integration with Builder
        let cfg = Builder::new()
            .source("ucl", UclSource::new(&main_path))
            .build()
            .unwrap();
        assert_eq!(cfg.get::<i64>("version").unwrap(), 1);
    }

    #[test]
    fn reports_line_and_column_on_syntax_errors() {
        let src = "version = 1\nbad = \"unterminated\n";
        let err = parse_ucl_str(src).unwrap_err();
        let span = err.span().expect("syntax span");
        assert_eq!(span.line, 2);
        assert_eq!(span.column, 7);
    }
}
