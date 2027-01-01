//! Arguments and file names as the bytes the C has them as.
//!
//! On Unix that is what they are. On Windows they are UTF-16, and the C's are in the
//! system's code page; here they are UTF-8, with U+FFFD for what has no UTF-8.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// `s` as bytes.
#[must_use]
pub fn bytes(s: impl AsRef<OsStr>) -> Vec<u8> {
    let s = s.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

/// The path those bytes name.
#[must_use]
pub fn path(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// The path an argument names, as the option parser has it ([`nmap_core::argtext`]).
#[must_use]
pub fn arg_path(arg: &str) -> PathBuf {
    path(&nmap_core::argtext::to_bytes(arg))
}

/// A path for a message, as the option parser would have it: [`nmap_core::argtext::to_bytes`]
/// gives its bytes. `Path::display` would lose those that are not UTF-8.
#[must_use]
pub fn shown(path: &Path) -> String {
    nmap_core::argtext::from_bytes(&bytes(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_back() {
        assert_eq!(bytes(path(b"a/b c")), b"a/b c");
        assert_eq!(
            bytes(arg_path("caf\u{e9}")),
            "caf\u{e9}".as_bytes().to_vec()
        );
        #[cfg(unix)]
        assert_eq!(bytes(arg_path("x\u{10FFFF}")), b"x\xff");
        #[cfg(unix)]
        assert_eq!(shown(&path(b"x\xff")), "x\u{10FFFF}");
    }
}
