//! Bounded reads for local records and untrusted package inputs.
//! The metadata check avoids allocating for obvious oversize files. The
//! reader limit also covers a file growing after it was opened.

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub(crate) fn open(path: &Path, limit: u64) -> io::Result<File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    check_size(metadata.len(), limit)?;
    Ok(file)
}

fn check_size(size: u64, limit: u64) -> io::Result<()> {
    if size > limit {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("file exceeds the {limit} byte limit"),
        ));
    }
    Ok(())
}

pub(crate) fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_from(open(path, limit)?, limit)
}

fn read_from(input: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    check_size(bytes.len() as u64, limit)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_limit_is_allowed_and_a_growing_input_stops_at_one_extra_byte() {
        assert_eq!(read_from(&b"data"[..], 4).unwrap(), b"data");
        let mut input = &b"larger"[..];
        assert_eq!(
            read_from(&mut input, 4).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert_eq!(input, b"r");
    }

    #[test]
    fn distinguishes_non_files_missing_files_and_oversize_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        assert_eq!(
            read(dir.path(), 4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(read(&path, 4).unwrap_err().kind(), io::ErrorKind::NotFound);
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(
            read(&path, 4).unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
        assert_eq!(read(&path, 5).unwrap(), b"12345");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_link_even_when_it_points_to_an_ordinary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("data");
        std::fs::write(&target, b"data").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(target, &link).unwrap();
        assert_eq!(
            read(&link, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
