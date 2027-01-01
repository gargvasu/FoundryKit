//! Validated relative storage paths.
//!
//! A [`StoragePath`] is a `/`-separated sequence of non-empty segments. Validation is deliberately
//! strict and identical for every provider, so a path that is valid locally is also valid on
//! Nextcloud (and on Windows-compatible filesystems): no `.`/`..`, no empty segments, no control
//! characters, none of `\ < > : " | ? *`, no trailing dot or space, bounded length and depth.
//! Traversal is therefore impossible by construction, before any provider-specific defence.

use std::fmt;

/// Reserved prefix of the temporary files the local provider writes; never addressable.
pub(crate) const TEMP_PREFIX: &str = ".byos-tmp-";

/// Why a path was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PathError {
    /// The path is empty (use [`StoragePath::root`] for the namespace root).
    #[error("path is empty")]
    Empty,
    /// The operation needs a file path but got the namespace root.
    #[error("path is the namespace root")]
    IsRoot,
    /// The whole path exceeds [`StoragePath::MAX_LEN`] bytes.
    #[error("path is longer than {} bytes", StoragePath::MAX_LEN)]
    TooLong,
    /// A segment exceeds [`StoragePath::MAX_SEGMENT_LEN`] bytes.
    #[error("segment is longer than {} bytes", StoragePath::MAX_SEGMENT_LEN)]
    SegmentTooLong,
    /// More than [`StoragePath::MAX_DEPTH`] segments.
    #[error("path is deeper than {} segments", StoragePath::MAX_DEPTH)]
    TooDeep,
    /// Leading, trailing or doubled `/`.
    #[error("path contains an empty segment")]
    EmptySegment,
    /// A `.` or `..` segment.
    #[error("path contains a dot segment")]
    DotSegment,
    /// A forbidden character (control character or one of `\ < > : " | ? *`).
    #[error("path contains a forbidden character {0:?}")]
    ForbiddenCharacter(char),
    /// Trailing dot or space in a segment (not portable).
    #[error("segment ends with a dot or space")]
    TrailingDotOrSpace,
    /// Segment uses a name reserved by the library.
    #[error("segment uses a reserved name")]
    Reserved,
}

/// A validated, relative, `/`-separated path inside a storage namespace. The empty path is the root.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StoragePath(String);

impl StoragePath {
    /// Maximum total length in bytes.
    pub const MAX_LEN: usize = 1024;
    /// Maximum length of one segment in bytes.
    pub const MAX_SEGMENT_LEN: usize = 255;
    /// Maximum number of segments.
    pub const MAX_DEPTH: usize = 16;

    /// The namespace root (valid for `list`, `create_dir`; not for file operations).
    #[must_use]
    pub fn root() -> Self {
        Self(String::new())
    }

    /// Validates `s` as a non-root path.
    ///
    /// # Errors
    /// Returns a [`PathError`] describing the first violated rule.
    pub fn new(s: &str) -> Result<Self, PathError> {
        if s.is_empty() {
            return Err(PathError::Empty);
        }
        if s.len() > Self::MAX_LEN {
            return Err(PathError::TooLong);
        }
        let mut depth = 0;
        for segment in s.split('/') {
            validate_segment(segment)?;
            depth += 1;
            if depth > Self::MAX_DEPTH {
                return Err(PathError::TooDeep);
            }
        }
        Ok(Self(s.to_owned()))
    }

    /// The path as a `/`-separated string (empty for the root).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True for the namespace root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The segments, in order (none for the root).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// The last segment, if any.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.segments().last()
    }

    /// The containing directory (`None` for the root; the root for top-level entries).
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => Self(self.0[..i].to_owned()),
            None => Self::root(),
        })
    }

    /// Appends one validated segment.
    ///
    /// # Errors
    /// Returns a [`PathError`] if the segment or the resulting path is invalid.
    pub fn join(&self, segment: &str) -> Result<Self, PathError> {
        validate_segment(segment)?;
        if self.is_root() {
            return Self::new(segment);
        }
        Self::new(&format!("{}/{segment}", self.0))
    }

    /// Requires a non-root path (file operations).
    pub(crate) fn require_file(&self) -> Result<&Self, PathError> {
        if self.is_root() {
            Err(PathError::IsRoot)
        } else {
            Ok(self)
        }
    }
}

fn validate_segment(segment: &str) -> Result<(), PathError> {
    if segment.is_empty() {
        return Err(PathError::EmptySegment);
    }
    if segment == "." || segment == ".." {
        return Err(PathError::DotSegment);
    }
    if segment.len() > StoragePath::MAX_SEGMENT_LEN {
        return Err(PathError::SegmentTooLong);
    }
    if let Some(c) = segment.chars().find(|c| is_forbidden(*c)) {
        return Err(PathError::ForbiddenCharacter(c));
    }
    if segment.ends_with('.') || segment.ends_with(' ') {
        return Err(PathError::TrailingDotOrSpace);
    }
    if segment.starts_with(TEMP_PREFIX) {
        return Err(PathError::Reserved);
    }
    Ok(())
}

fn is_forbidden(c: char) -> bool {
    c.is_control() || matches!(c, '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*')
}

impl fmt::Display for StoragePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for StoragePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StoragePath({:?})", self.0)
    }
}

impl std::str::FromStr for StoragePath {
    type Err = PathError;
    fn from_str(s: &str) -> Result<Self, PathError> {
        Self::new(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_and_unicode_paths() {
        for ok in [
            "tasks.json",
            "a/b/c.json",
            "café/日本語.json",
            "with space/x y.json",
            ".hidden",
        ] {
            assert!(StoragePath::new(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_traversal_and_malformed_paths() {
        let cases = [
            ("", PathError::Empty),
            ("/abs", PathError::EmptySegment),
            ("a//b", PathError::EmptySegment),
            ("a/", PathError::EmptySegment),
            ("..", PathError::DotSegment),
            ("a/../b", PathError::DotSegment),
            ("./a", PathError::DotSegment),
            ("a\\b", PathError::ForbiddenCharacter('\\')),
            ("a\0b", PathError::ForbiddenCharacter('\0')),
            ("a\nb", PathError::ForbiddenCharacter('\n')),
            ("a:b", PathError::ForbiddenCharacter(':')),
            ("a?b", PathError::ForbiddenCharacter('?')),
            ("a.", PathError::TrailingDotOrSpace),
            ("a /b", PathError::TrailingDotOrSpace),
            (".byos-tmp-1", PathError::Reserved),
        ];
        for (input, expected) in cases {
            assert_eq!(StoragePath::new(input), Err(expected), "{input:?}");
        }
    }

    #[test]
    fn enforces_length_and_depth_limits() {
        assert_eq!(
            StoragePath::new(&"a".repeat(256)),
            Err(PathError::SegmentTooLong)
        );
        assert_eq!(
            StoragePath::new(&["abcdefgh"; 200].join("/")),
            Err(PathError::TooLong)
        );
        let deep = vec!["d"; StoragePath::MAX_DEPTH + 1].join("/");
        assert_eq!(StoragePath::new(&deep), Err(PathError::TooDeep));
        assert!(StoragePath::new(&vec!["d"; StoragePath::MAX_DEPTH].join("/")).is_ok());
    }

    #[test]
    fn navigation_helpers() {
        let p = StoragePath::new("a/b/c.json").unwrap();
        assert_eq!(p.file_name(), Some("c.json"));
        assert_eq!(p.parent().unwrap().as_str(), "a/b");
        assert!(StoragePath::new("top").unwrap().parent().unwrap().is_root());
        assert!(StoragePath::root().parent().is_none());
        assert_eq!(StoragePath::root().join("x").unwrap().as_str(), "x");
        assert_eq!(p.parent().unwrap().join("d").unwrap().as_str(), "a/b/d");
        assert!(StoragePath::root().join("..").is_err());
        assert_eq!(StoragePath::root().require_file(), Err(PathError::IsRoot));
    }
}
