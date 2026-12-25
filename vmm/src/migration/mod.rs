// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::result;

use anyhow::{Context, anyhow};
use vm_migration::{MigratableError, Snapshot};

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::coredump::GuestDebuggableError;
use crate::vm::VmSnapshot;
use crate::vm_config::VmConfig;

pub(crate) mod transport;
pub(crate) mod worker;

pub const SNAPSHOT_STATE_FILE: &str = "state.json";
pub const SNAPSHOT_CONFIG_FILE: &str = "config.json";

pub fn url_to_path(url: &str) -> result::Result<PathBuf, MigratableError> {
    let path: PathBuf = url
        .strip_prefix("file://")
        .ok_or_else(|| {
            MigratableError::MigrateSend(anyhow!("Could not extract path from URL: {url}"))
        })
        .map(|s| s.into())?;

    if !path.is_dir() {
        return Err(MigratableError::MigrateSend(anyhow!(
            "Destination is not a directory: {path:?}"
        )));
    }

    Ok(path)
}

/// Open one of a snapshot's files for writing.
///
/// By default the file must not exist and is created, so a snapshot never
/// replaces an older one. With `into_existing_file` the caller has made the
/// file and nothing is created. It must be a regular file, not reached through
/// a symbolic link, and empty: what an older snapshot has written is refused
/// here too.
pub fn open_snapshot_file(path: &Path, into_existing_file: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if !into_existing_file {
        return options.create_new(true).open(path);
    }

    // O_NONBLOCK has no effect on a regular file, and anything else is refused
    // below without waiting for it.
    let file = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Not a regular file",
        ));
    }
    if metadata.len() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "The file is not empty",
        ));
    }

    Ok(file)
}

#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
pub fn url_to_file(url: &str) -> result::Result<PathBuf, GuestDebuggableError> {
    let file: PathBuf = url
        .strip_prefix("file://")
        .ok_or_else(|| {
            GuestDebuggableError::Coredump(anyhow!("Could not extract file from URL: {url}"))
        })
        .map(|s| s.into())?;

    Ok(file)
}

pub fn recv_vm_config(source_url: &str) -> result::Result<VmConfig, MigratableError> {
    let mut vm_config_path = url_to_path(source_url)?;

    vm_config_path.push(SNAPSHOT_CONFIG_FILE);

    // Try opening the snapshot file
    let mut vm_config_file = File::open(&vm_config_path)
        .with_context(|| format!("Error opening VM config snapshot file {vm_config_path:?}"))
        .map_err(MigratableError::MigrateReceive)?;
    let mut bytes = Vec::new();
    vm_config_file
        .read_to_end(&mut bytes)
        .with_context(|| format!("Error reading VM config snapshot file {vm_config_path:?}"))
        .map_err(MigratableError::MigrateReceive)?;

    let mut config: VmConfig = serde_json::from_slice(&bytes)
        .context("Error deserialising VM config snapshot")
        .map_err(MigratableError::MigrateReceive)?;
    // Device paths are invalid on the target host.
    if let Some(devices) = config.devices.as_mut() {
        devices.iter_mut().for_each(|device| device.path = None);
    }
    Ok(config)
}

pub fn recv_vm_state(source_url: &str) -> result::Result<Snapshot, MigratableError> {
    let mut vm_state_path = url_to_path(source_url)?;

    vm_state_path.push(SNAPSHOT_STATE_FILE);

    // Try opening the snapshot file
    let mut vm_state_file = File::open(&vm_state_path)
        .with_context(|| format!("Error opening VM state snapshot file {vm_state_path:?}"))
        .map_err(MigratableError::MigrateReceive)?;
    let mut bytes = Vec::new();
    vm_state_file
        .read_to_end(&mut bytes)
        .with_context(|| format!("Error reading VM state snapshot file {vm_state_path:?}"))
        .map_err(MigratableError::MigrateReceive)?;

    serde_json::from_slice(&bytes)
        .context("Error deserialising VM state snapshot")
        .map_err(MigratableError::MigrateReceive)
}

pub fn get_vm_snapshot(snapshot: &Snapshot) -> result::Result<VmSnapshot, MigratableError> {
    if let Some(snapshot_data) = snapshot.snapshot_data.as_ref() {
        return snapshot_data.to_state();
    }

    Err(MigratableError::Restore(anyhow!(
        "Could not find VM config snapshot section"
    )))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::tests::create_dummy_vm_config;
    use crate::vm_config::{DeviceConfig, PciDeviceCommonConfig};

    fn dir() -> TempDir {
        TempDir::new_with_prefix("/tmp/ch-snapshot-file-").unwrap()
    }

    #[test]
    fn test_snapshot_file_is_created_by_default() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);

        open_snapshot_file(&path, false)
            .unwrap()
            .write_all(b"state")
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"state");
    }

    #[test]
    fn test_snapshot_file_that_exists_is_refused_by_default() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);

        for content in ["", "older"] {
            fs::write(&path, content).unwrap();
            let e = open_snapshot_file(&path, false).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read_to_string(&path).unwrap(), content);
        }
    }

    #[test]
    fn test_snapshot_goes_into_an_existing_file() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);
        fs::write(&path, "").unwrap();
        // Another name for the same file shows that it was not replaced.
        let other = dir.as_path().join("other");
        fs::hard_link(&path, &other).unwrap();

        let mut file = open_snapshot_file(&path, true).unwrap();
        file.set_len(8).unwrap();
        file.write_all(b"state").unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"state\0\0\0");
    }

    #[test]
    fn test_snapshot_into_a_missing_file_is_refused() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);

        let e = open_snapshot_file(&path, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(!path.exists());
    }

    #[test]
    fn test_snapshot_never_overwrites_an_older_one() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);
        fs::write(&path, "older").unwrap();

        let e = open_snapshot_file(&path, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"older");
    }

    #[test]
    fn test_snapshot_into_an_existing_file_follows_no_link() {
        let dir = dir();
        let path = dir.as_path().join(SNAPSHOT_STATE_FILE);
        let target = dir.as_path().join("target");
        fs::write(&target, "").unwrap();
        symlink(&target, &path).unwrap();

        let e = open_snapshot_file(&path, true).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn test_snapshot_goes_only_into_a_regular_file() {
        // /dev/null can be opened for writing and has a length of zero.
        let e = open_snapshot_file(Path::new("/dev/null"), true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn recv_vm_config_removes_vfio_paths() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = create_dummy_vm_config();
        config.devices = Some(
            ["vfio0", "vfio1"]
                .into_iter()
                .map(|id| DeviceConfig {
                    pci_common: PciDeviceCommonConfig {
                        id: Some(id.to_owned()),
                        ..Default::default()
                    },
                    path: Some(format!("/sys/bus/pci/devices/{id}").into()),
                    fd: Default::default(),
                    x_nv_gpudirect_clique: None,
                    x_exclude_mmap_bars: vec![],
                    iommufd_dev_id: None,
                })
                .collect(),
        );
        fs::write(
            directory.path().join(super::SNAPSHOT_CONFIG_FILE),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();

        let received =
            super::recv_vm_config(&format!("file://{}", directory.path().display())).unwrap();
        let devices = received.devices.as_ref().unwrap();
        assert_eq!(devices.len(), 2);
        for (device, original) in devices.iter().zip(config.devices.as_ref().unwrap()) {
            let mut expected = original.clone();
            expected.path = None;
            assert_eq!(device, &expected);
        }
    }
}
