//! FUSE mount management.
//!
//! Provides a high-level interface for mounting and unmounting vaults.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fuser::{BackgroundSession, Config, MountOption, SessionACL};
use tokio::runtime::Handle;
use tracing::{error, info, warn};

use crate::filesystem::VaultFilesystem;
use axiomvault_common::{Error, Result};
use axiomvault_vault::VaultSession;

/// How long an unmount waits for a mount that is still in use before it
/// aborts the FUSE connection.
const BUSY_WAIT: Duration = Duration::from_secs(30);
/// How long the FUSE session gets to end after its connection was aborted.
const ABORT_WAIT: Duration = Duration::from_secs(5);

/// Mount options for FUSE filesystem.
#[derive(Debug, Clone)]
pub struct MountOptions {
    /// Allow other users to access the mount.
    pub allow_other: bool,
    /// Enable auto unmount when process exits.
    ///
    /// With owner-only access (no `allow_other`), fuser accepts this only as
    /// root or with fusermount3 3.15 or later.
    pub auto_unmount: bool,
    /// Read-only mount.
    pub read_only: bool,
    /// Default permissions.
    pub default_permissions: bool,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            allow_other: false,
            auto_unmount: false,
            read_only: false,
            default_permissions: true,
        }
    }
}

impl MountOptions {
    /// Refuse option combinations that expose decrypted data to other local users.
    ///
    /// `allow_other` without kernel `default_permissions` lets every local user read
    /// the plaintext, because the filesystem does not enforce mode bits itself.
    pub fn validate(&self) -> Result<()> {
        if self.allow_other && !self.default_permissions {
            return Err(Error::InvalidInput(
                "allow_other requires default_permissions: without it every local user \
                 could read the decrypted vault contents"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Handle to a mounted FUSE filesystem.
///
/// The mount is automatically unmounted when this handle is dropped.
/// Internally backed by a `fuser::BackgroundSession` which owns the OS mount
/// and the FUSE request-servicing thread.
pub struct MountHandle {
    mount_point: PathBuf,
    /// Keeps the background FUSE thread alive. Taken and joined on drop.
    session: Option<BackgroundSession>,
    /// Set once the FUSE session has ended and dropped the filesystem, which
    /// releases its vault session.
    released: Arc<AtomicBool>,
    /// Set by the caller to stop waiting for a mount that is still in use.
    force: Arc<AtomicBool>,
    /// The mount point as the kernel names it, resolved before mounting.
    canonical: PathBuf,
    /// The kernel's id for this FUSE connection, used to abort it.
    connection: Option<u32>,
    busy_wait: Duration,
}

impl MountHandle {
    /// Get the mount point path.
    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    /// Whether the FUSE session has ended, e.g. because the filesystem was
    /// unmounted externally (`fusermount3 -u`, `umount`).
    pub fn is_finished(&self) -> bool {
        self.session.is_none() || self.released.load(Ordering::SeqCst)
    }

    /// A flag that ends the wait for a mount that is still in use: once it is
    /// set, [`unmount`](Self::unmount) aborts the FUSE connection at once
    /// instead of waiting for the mount to be released. Set it when the user
    /// asks to stop a second time.
    pub fn force_flag(&self) -> Arc<AtomicBool> {
        self.force.clone()
    }

    /// Unmount the filesystem.
    ///
    /// Returns whether the vault session was released, which wipes its keys.
    /// A mount that is still in use is given a limited time; after that, or
    /// when [`force_flag`](Self::force_flag) is set, its FUSE connection is
    /// aborted, so every further access fails and the session ends. `false`
    /// means that this was not possible: the caller should exit, which makes
    /// the kernel cut the connection, but the keys are then freed unwiped.
    ///
    /// This is automatically called when the handle is dropped.
    pub fn unmount(mut self) -> bool {
        self.finish()
    }

    fn finish(&mut self) -> bool {
        let Some(session) = self.session.take() else {
            return true;
        };
        // After a lazy unmount the paths of open files no longer show the
        // mount point, so look for holders first.
        let holders = if self.released.load(Ordering::SeqCst) {
            Vec::new()
        } else {
            holders(&self.canonical)
        };
        // Join the background thread so the filesystem, and with it the vault
        // session, is dropped (closing vault files and zeroizing keys) before
        // the process can exit.
        let result = if self.released.load(Ordering::SeqCst) {
            session.join()
        } else {
            info!("Unmounting vault");
            session.umount_and_join()
        };
        let Err(e) = result else {
            return true;
        };
        // On Linux the unmount is lazy: a mount that is still in use is
        // detached, and fuser stops waiting for its session after a few
        // seconds and reports EBUSY. The session, and with it the keys, is
        // then still alive.
        if self.released.load(Ordering::SeqCst) {
            return true;
        }
        if e.raw_os_error() == Some(libc::EBUSY) {
            let by = if holders.is_empty() {
                "a process that could not be identified".to_string()
            } else {
                holders.join(", ")
            };
            warn!(
                "The mount is still in use by {by}. Waiting up to {} s for it to be released; \
                 stop again to force the unmount",
                self.busy_wait.as_secs()
            );
            if self.wait_released(self.busy_wait, true) {
                return true;
            }
            warn!("Forcing the unmount: programs still using the mount will get errors");
        } else {
            // The unmount itself failed, e.g. because fusermount3 is missing:
            // the vault is still mounted and its session still running.
            error!(
                "Failed to unmount vault: {e}. Cutting the mount off instead; \
                 the mount point stays unusable until it is unmounted"
            );
        }
        let aborted = self.connection.is_some_and(|id| {
            std::fs::write(format!("/sys/fs/fuse/connections/{id}/abort"), "1").is_ok()
        });
        if aborted && self.wait_released(ABORT_WAIT, false) {
            return true;
        }
        error!(
            "Could not end the FUSE session; the vault keys stay in memory until this process exits"
        );
        false
    }

    /// Wait until the session is released, for at most `limit`.
    fn wait_released(&self, limit: Duration, stop_on_force: bool) -> bool {
        let deadline = Instant::now() + limit;
        while !self.released.load(Ordering::SeqCst) {
            if Instant::now() >= deadline || (stop_on_force && self.force.load(Ordering::SeqCst)) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        self.finish();
    }
}

/// The processes whose working directory or open files are inside `mount`,
/// as `name (pid)`. Only processes this user may inspect are found.
#[cfg(target_os = "linux")]
fn holders(mount: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let proc_dir = entry.path();
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let links = std::fs::read_dir(proc_dir.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|fd| fd.path())
            .chain([proc_dir.join("cwd")]);
        if links
            .filter_map(|link| std::fs::read_link(link).ok())
            .any(|target| target.starts_with(mount))
        {
            // A process chooses its own name: keep control characters out of the log.
            let name = std::fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
            let name: String = name.trim().chars().filter(|c| !c.is_control()).collect();
            found.push(format!("{name} ({pid})"));
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn holders(_mount: &Path) -> Vec<String> {
    Vec::new()
}

/// The kernel's connection id of the FUSE filesystem mounted at `mount`: the
/// minor device number in its `/proc/self/mountinfo` line. Read from there
/// because asking the filesystem itself would be answered by this process.
#[cfg(target_os = "linux")]
fn connection_id(mount: &Path) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt;

    let mountinfo = std::fs::read("/proc/self/mountinfo").ok()?;
    mountinfo
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&b| b == b' ');
            let device = fields.nth(2)?;
            let mount_point = unescape_mountinfo(fields.nth(1)?);
            let fs_type = fields.skip_while(|field| *field != b"-").nth(1)?;
            if mount_point != mount.as_os_str().as_bytes() || fs_type != b"fuse.axiomvault" {
                return None;
            }
            let minor = device.split(|&b| b == b':').nth(1)?;
            std::str::from_utf8(minor).ok()?.parse().ok()
        })
        .next_back()
}

#[cfg(not(target_os = "linux"))]
fn connection_id(_mount: &Path) -> Option<u32> {
    None
}

/// Undo the `\ooo` octal escapes that mountinfo uses for space, tab, newline
/// and backslash.
#[cfg(target_os = "linux")]
fn unescape_mountinfo(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        let octal = field.get(i + 1..i + 4).filter(|_| field[i] == b'\\');
        match octal.and_then(|o| u8::from_str_radix(std::str::from_utf8(o).ok()?, 8).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(field[i]);
                i += 1;
            }
        }
    }
    out
}

/// Mount a vault session as a FUSE filesystem.
///
/// # Arguments
/// - `session`: Active vault session to mount
/// - `mount_point`: Directory where the vault will be mounted
/// - `options`: Mount configuration options
/// - `runtime`: Tokio runtime handle for async operations
///
/// # Preconditions
/// - Session must be active
/// - Mount point must exist and be an empty directory
/// - User must have FUSE permissions
///
/// # Postconditions
/// - Returns a handle that keeps the mount active
/// - Vault is accessible as a regular filesystem at mount_point
///
/// # Errors
/// - Mount point does not exist
/// - Mount point is not empty
/// - FUSE not available
/// - Permission denied
pub fn mount(
    session: Arc<VaultSession>,
    mount_point: impl AsRef<Path>,
    options: MountOptions,
    runtime: Handle,
) -> Result<MountHandle> {
    options.validate()?;
    let mount_point = mount_point.as_ref().to_path_buf();

    // Verify mount point exists
    if !mount_point.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Mount point does not exist: {:?}", mount_point),
        )));
    }

    if !mount_point.is_dir() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Mount point is not a directory: {:?}", mount_point),
        )));
    }

    // Resolved now: afterwards the lookup would go through the new mount.
    let canonical = mount_point
        .canonicalize()
        .unwrap_or_else(|_| mount_point.clone());

    info!("Mounting vault");

    // Create filesystem
    let fs = VaultFilesystem::new(session, runtime);
    let released = fs.released.0.clone();

    // Configure mount options
    let mut config = Config::default();

    config.mount_options = vec![
        MountOption::FSName("axiomvault".to_string()),
        MountOption::Subtype("axiomvault".to_string()),
    ];

    config.acl = if options.allow_other {
        SessionACL::All
    } else {
        SessionACL::Owner
    };

    if options.auto_unmount {
        config.mount_options.push(MountOption::AutoUnmount);
    }

    if options.read_only {
        config.mount_options.push(MountOption::RO);
    }

    if options.default_permissions {
        config.mount_options.push(MountOption::DefaultPermissions);
    }

    // Spawn the FUSE request-servicing thread via fuser::spawn_mount.
    // The BackgroundSession returned here:
    //   1. performs the kernel mount syscall,
    //   2. starts a dedicated OS thread to service /dev/fuse read/write,
    //   3. unmounts and joins the thread on drop.
    let bg_session = fuser::spawn_mount(fs, &mount_point, &config).map_err(|e| {
        error!("Failed to mount vault");
        Error::Io(e)
    })?;

    info!("Vault mounted successfully");

    Ok(MountHandle {
        connection: connection_id(&canonical),
        mount_point,
        session: Some(bg_session),
        released,
        force: Arc::new(AtomicBool::new(false)),
        canonical,
        busy_wait: BUSY_WAIT,
    })
}

/// Check if FUSE is available on the system.
///
/// # Returns
/// - `true` if FUSE is available
/// - `false` otherwise
pub fn is_fuse_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/dev/fuse").exists()
    }

    #[cfg(target_os = "macos")]
    {
        // Check for macFUSE
        Path::new("/Library/Filesystems/macfuse.fs").exists()
            || Path::new("/Library/Filesystems/osxfuse.fs").exists()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// Get platform-specific FUSE information.
pub fn fuse_info() -> String {
    #[cfg(target_os = "linux")]
    {
        if is_fuse_available() {
            "FUSE available via /dev/fuse".to_string()
        } else {
            "FUSE not available. Install fuse3 package.".to_string()
        }
    }

    #[cfg(target_os = "macos")]
    {
        if is_fuse_available() {
            "macFUSE available".to_string()
        } else {
            "macFUSE not installed. Visit https://osxfuse.github.io/".to_string()
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "FUSE not supported on this platform".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_mount_options() {
        let opts = MountOptions::default();
        assert!(!opts.allow_other);
        assert!(!opts.auto_unmount);
        assert!(!opts.read_only);
        assert!(opts.default_permissions);
    }

    #[test]
    fn test_validate_refuses_allow_other_without_default_permissions() {
        let opts = MountOptions {
            allow_other: true,
            default_permissions: false,
            ..Default::default()
        };
        let err = opts.validate().unwrap_err().to_string();
        assert!(err.contains("allow_other requires default_permissions"));
    }

    #[test]
    fn test_validate_accepts_safe_combinations() {
        assert!(MountOptions::default().validate().is_ok());
        let allow_other = MountOptions {
            allow_other: true,
            ..Default::default()
        };
        assert!(allow_other.validate().is_ok());
        let no_perms = MountOptions {
            default_permissions: false,
            ..Default::default()
        };
        assert!(no_perms.validate().is_ok());
    }

    #[test]
    fn test_fuse_info() {
        let info = fuse_info();
        assert!(!info.is_empty());
    }

    /// An external `fusermount3 -u` must end the session, and dropping the
    /// handle must then release the vault session. Skipped where FUSE is unusable.
    #[test]
    fn test_external_unmount_ends_session() {
        let _helper = MOUNT_HELPER.read().unwrap();
        use axiomvault_common::VaultId;
        use axiomvault_crypto::KdfParams;
        use axiomvault_storage::MemoryProvider;
        use axiomvault_vault::{VaultConfig, VaultTree};
        use std::process::Command;
        use std::time::{Duration, Instant};

        if !is_fuse_available() {
            return;
        }
        let creation = VaultConfig::new(
            VaultId::new("test").unwrap(),
            b"test-password",
            "memory",
            serde_json::Value::Null,
            KdfParams::interactive(),
        )
        .unwrap();
        let session = Arc::new(
            VaultSession::unlock(
                creation.config,
                b"test-password",
                Arc::new(MemoryProvider::new()),
                VaultTree::new(),
            )
            .unwrap(),
        );
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let Ok(handle) = mount(
            session.clone(),
            dir.path(),
            MountOptions::default(),
            runtime.handle().clone(),
        ) else {
            return;
        };
        assert!(!handle.is_finished());

        let unmounted = Command::new("fusermount3")
            .arg("-u")
            .arg(dir.path())
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(handle.is_finished());

        handle.unmount();
        assert_eq!(Arc::strong_count(&session), 1);
    }

    /// Held by every test that mounts for real; held exclusively by the one
    /// that changes which mount helper is used.
    static MOUNT_HELPER: std::sync::RwLock<()> = std::sync::RwLock::new(());

    /// A real mount of a synthetic in-memory vault, or `None` where FUSE is
    /// unusable.
    #[cfg(target_os = "linux")]
    fn mounted() -> Option<(
        Arc<VaultSession>,
        tokio::runtime::Runtime,
        tempfile::TempDir,
        MountHandle,
    )> {
        use axiomvault_common::VaultId;
        use axiomvault_crypto::KdfParams;
        use axiomvault_storage::MemoryProvider;
        use axiomvault_vault::{VaultConfig, VaultTree};

        if !is_fuse_available() {
            return None;
        }
        let creation = VaultConfig::new(
            VaultId::new("test").unwrap(),
            b"test-password",
            "memory",
            serde_json::Value::Null,
            KdfParams::interactive(),
        )
        .unwrap();
        let session = Arc::new(
            VaultSession::unlock(
                creation.config,
                b"test-password",
                Arc::new(MemoryProvider::new()),
                VaultTree::new(),
            )
            .unwrap(),
        );
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let handle = mount(
            session.clone(),
            dir.path(),
            MountOptions::default(),
            runtime.handle().clone(),
        )
        .ok()?;
        Some((session, runtime, dir, handle))
    }

    /// Unmounting a mount that is still in use must not return before the
    /// vault session has been released. Skipped where FUSE is unusable.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_busy_unmount_waits_for_session_release() {
        let _helper = MOUNT_HELPER.read().unwrap();
        let Some((session, _runtime, dir, handle)) = mounted() else {
            return;
        };

        // Keep the mount busy for longer than fuser waits for a lazily
        // unmounted session to end.
        let busy = std::fs::File::open(dir.path()).unwrap();
        let (released_tx, released_rx) = std::sync::mpsc::channel();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(7));
            released_tx.send(()).unwrap();
            drop(busy);
        });

        assert!(handle.unmount());
        assert!(
            released_rx.try_recv().is_ok(),
            "unmount returned while the mount was still in use"
        );
        assert_eq!(Arc::strong_count(&session), 1);
        releaser.join().unwrap();
    }

    /// A mount that stays in use past the limit is cut off: the session is
    /// released although a file is still open, and that file stops working.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_busy_unmount_aborts_the_connection_after_the_limit() {
        use std::os::unix::fs::MetadataExt;

        let _helper = MOUNT_HELPER.read().unwrap();
        let Some((session, _runtime, dir, mut handle)) = mounted() else {
            return;
        };
        assert!(handle.connection.is_some());
        handle.busy_wait = Duration::from_secs(1);

        let busy = std::fs::File::open(dir.path()).unwrap();
        let listed = holders(&handle.canonical);
        let me = format!("({})", std::process::id());
        assert!(
            listed.iter().any(|holder| holder.ends_with(&me)),
            "{listed:?}"
        );

        assert!(handle.unmount());
        assert_eq!(Arc::strong_count(&session), 1);
        assert!(busy.metadata().map(|m| m.ino()).is_err() || busy.sync_all().is_err());
    }

    /// When the unmount itself fails, the connection is aborted all the same,
    /// so the session does not stay alive behind a mount nobody stops.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_failed_unmount_aborts_the_connection() {
        // Exclusive: the variable below would break the other tests' mounts.
        let _helper = MOUNT_HELPER.write().unwrap();
        let Some((session, _runtime, dir, handle)) = mounted() else {
            return;
        };
        // fuser looks the helper up through this variable; make it fail.
        std::env::set_var("FUSERMOUNT_PATH", "/bin/false");
        let released = handle.unmount();
        std::env::remove_var("FUSERMOUNT_PATH");

        // Clear the dead mount point so the temporary directory can be removed.
        let _ = std::process::Command::new("fusermount3")
            .args(["-u", "-z"])
            .arg(dir.path())
            .status();
        assert!(released);
        assert_eq!(Arc::strong_count(&session), 1);
    }

    /// The force flag ends the wait at once.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_force_flag_ends_the_busy_wait() {
        let _helper = MOUNT_HELPER.read().unwrap();
        let Some((session, _runtime, dir, handle)) = mounted() else {
            return;
        };
        let _busy = std::fs::File::open(dir.path()).unwrap();
        let force = handle.force_flag();
        let forcer = std::thread::spawn(move || {
            // After fuser has given up on the lazily unmounted session.
            std::thread::sleep(Duration::from_secs(7));
            force.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        assert!(handle.unmount());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(Arc::strong_count(&session), 1);
        forcer.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_mountinfo_escapes_are_undone() {
        assert_eq!(unescape_mountinfo(br"/mnt/a\040b\134c"), b"/mnt/a b\\c");
        assert_eq!(unescape_mountinfo(br"/plain\04"), br"/plain\04");
    }
}
