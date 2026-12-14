use super::{private_directory, stream_sha256};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(super) struct Cache {
    dir: PathBuf,
    identity: String,
}
impl Cache {
    pub fn open(path: &Path, identity: String) -> io::Result<Self> {
        if !path.try_exists()? {
            private_directory(path)?;
        }
        if !path.symlink_metadata()?.is_dir() {
            return Err(io::Error::other(
                "resume directory must be a real private directory",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::other(
                    "resume directory must be owner-only (0700)",
                ));
            }
        }
        Ok(Self {
            dir: path.canonicalize()?,
            identity,
        })
    }
    pub fn key(&self, select: &str) -> PathBuf {
        let digest = Sha256::digest(format!(
            "{}\n{}\n{select}",
            env!("CARGO_PKG_VERSION"),
            self.identity
        ));
        self.dir.join(format!("{digest:x}"))
    }
}

// Only generated names are opened. A cache hit must also pass the source
// query and Parquet readback checks in Session::export.
pub fn restore(key: &Path, dest: &Path) -> io::Result<bool> {
    if !key.try_exists()? {
        return Ok(false);
    }
    let data = key.join("data.parquet");
    let sha = key.join("sha256");
    if !key.symlink_metadata()?.is_dir()
        || !data.symlink_metadata()?.is_file()
        || !sha.symlink_metadata()?.is_file()
        || sha.metadata()?.len() != 64
    {
        return Err(io::Error::other("invalid resume entry"));
    }
    fs::copy(&data, dest)?;
    if stream_sha256(dest).map_err(io::Error::other)? != fs::read_to_string(sha)? {
        return Err(io::Error::other("resume digest mismatch"));
    }
    Ok(true)
}
pub fn save(key: &Path, src: &Path, hash: &str) -> io::Result<()> {
    let tmp = tempfile::tempdir_in(key.parent().ok_or_else(|| io::Error::other("cache path"))?)?;
    let data = tmp.path().join("data.parquet");
    fs::copy(src, &data)?;
    if stream_sha256(&data).map_err(io::Error::other)? != hash {
        return Err(io::Error::other("cache write mismatch"));
    }
    fs::write(tmp.path().join("sha256"), hash)?;
    fs::rename(tmp.path(), key)
}
