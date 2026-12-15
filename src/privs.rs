use crate::config::Config;
use nix::errno::Errno;
#[cfg(not(target_vendor = "apple"))]
use nix::unistd::setgroups;
use nix::unistd::{
    Gid, Group, Uid, User, chdir, chroot, getegid, geteuid, getgid, getuid, setgid, setuid,
};
use std::io;
use std::path::Path;

pub(crate) fn will_drop_privileges(config: &Config) -> bool {
    geteuid().is_root() && !config.keep_root
}

pub fn drop_privileges(config: &Config) -> io::Result<()> {
    let effective_uid = geteuid();
    let is_root = effective_uid.is_root();
    let (target_uid, target_gid) = target_ids(config)?;

    if let Some(root) = config.chroot.as_deref() {
        if !is_root {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "--chroot requires root privileges",
            ));
        }
        chroot(root).map_err(|error| {
            syscall_error(
                &format!("chroot({})", root.display()),
                error,
                target_uid,
                target_gid,
                Some("requires CAP_SYS_CHROOT"),
            )
        })?;
        chdir(Path::new("/")).map_err(|error| {
            syscall_error("chdir(/) after chroot", error, target_uid, target_gid, None)
        })?;
    }

    if is_root && !config.keep_root {
        #[cfg(not(target_vendor = "apple"))]
        setgroups(&[target_gid]).map_err(|error| {
            syscall_error(
                &format!("setgroups([{}])", target_gid.as_raw()),
                error,
                target_uid,
                target_gid,
                Some("needs CAP_SETGID; check systemd CapabilityBoundingSet and the container user namespace"),
            )
        })?;
        setgid(target_gid).map_err(|error| {
            syscall_error(
                &format!("setgid({})", target_gid.as_raw()),
                error,
                target_uid,
                target_gid,
                Some("needs CAP_SETGID; check systemd CapabilityBoundingSet and NoNewPrivileges=, and the container user namespace"),
            )
        })?;
        setuid(target_uid).map_err(|error| {
            syscall_error(
                &format!("setuid({})", target_uid.as_raw()),
                error,
                target_uid,
                target_gid,
                Some("needs CAP_SETUID; check systemd CapabilityBoundingSet and NoNewPrivileges=, and the container user namespace"),
            )
        })?;
    }

    if getuid() != target_uid
        || geteuid() != target_uid
        || getgid() != target_gid
        || getegid() != target_gid
    {
        return Err(io::Error::other(
            "privilege drop did not set the requested uid/gid",
        ));
    }
    if !config.keep_root && setuid(Uid::from_raw(0)).is_ok() {
        return Err(io::Error::other(
            "privilege drop verification failed: setuid(0) succeeded",
        ));
    }

    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_no_new_privs().map_err(|error| {
        syscall_error(
            "prctl(PR_SET_NO_NEW_PRIVS)",
            error,
            target_uid,
            target_gid,
            None,
        )
    })?;

    if is_root && !config.keep_root {
        log::info!(
            "dropped privileges to uid {} gid {}",
            target_uid,
            target_gid
        );
    } else {
        log::info!("running with uid {} gid {}", getuid(), getgid());
    }
    Ok(())
}

fn syscall_error(
    operation: &str,
    error: Errno,
    target_uid: Uid,
    target_gid: Gid,
    hint: Option<&str>,
) -> io::Error {
    let source = io::Error::from_raw_os_error(error as i32);
    let kind = source.kind();
    let hint = hint.map_or_else(String::new, |hint| format!("; {hint}"));
    io::Error::new(
        kind,
        format!(
            "{operation} failed while dropping to uid {} gid {}: {source}{hint}",
            target_uid.as_raw(),
            target_gid.as_raw()
        ),
    )
}

pub fn target_ids(config: &Config) -> io::Result<(Uid, Gid)> {
    let effective_uid = geteuid();
    let is_root = effective_uid.is_root();
    let target_user = if let Some(user) = config.user.as_deref() {
        Some(resolve_user(user)?)
    } else if is_root && !config.keep_root {
        Some(resolve_user("nobody")?)
    } else {
        None
    };
    let target_uid = target_user.as_ref().map_or_else(getuid, |user| user.uid);
    let target_gid = match config.group.as_deref() {
        Some(group) => resolve_group(group)?.gid,
        None => target_user.as_ref().map_or_else(getgid, |user| user.gid),
    };

    if target_uid.is_root() && !config.keep_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to retain uid 0; use a non-root --user or --keep-root",
        ));
    }
    if !is_root && (target_uid != getuid() || target_uid != geteuid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "--user must match the current uid when owl is not running as root",
        ));
    }
    if !is_root && (target_gid != getgid() || target_gid != getegid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "--group must match the current gid when owl is not running as root",
        ));
    }

    Ok((target_uid, target_gid))
}

fn resolve_user(value: &str) -> io::Result<User> {
    if let Ok(uid) = value.parse::<u32>() {
        User::from_uid(Uid::from_raw(uid))
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown uid {uid}")))
    } else {
        User::from_name(value)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown user {value}")))
    }
}

fn resolve_group(value: &str) -> io::Result<Group> {
    if let Ok(gid) = value.parse::<u32>() {
        Group::from_gid(Gid::from_raw(gid))
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("unknown gid {gid}")))
    } else {
        Group::from_name(value)
            .map_err(io::Error::other)?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("unknown group {value}"))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{drop_privileges, resolve_user, syscall_error};
    use crate::config::Config;
    use nix::errno::Errno;
    use nix::unistd::{Gid, Uid, getuid};
    use std::io;

    #[test]
    fn resolves_root_by_name_and_numeric_id() {
        let named = resolve_user("root").unwrap();
        let numeric = resolve_user("0").unwrap();
        assert_eq!(named.uid.as_raw(), 0);
        assert_eq!(numeric.uid.as_raw(), 0);
    }

    #[test]
    fn non_root_privilege_setup_is_safe_to_repeat() {
        if getuid().is_root() {
            return;
        }
        let config = Config::parse_args(["owl".to_string()]).unwrap();
        drop_privileges(&config).unwrap();
        assert!(!getuid().is_root());
    }

    #[test]
    fn syscall_errors_include_context_and_keep_error_kind() {
        let error = syscall_error(
            "setgroups([65534])",
            Errno::EPERM,
            Uid::from_raw(65534),
            Gid::from_raw(65534),
            Some(
                "needs CAP_SETGID; check systemd CapabilityBoundingSet and the container user namespace",
            ),
        );

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("setgroups([65534])"));
        assert!(error.to_string().contains("uid 65534 gid 65534"));
        assert!(error.to_string().contains("CAP_SETGID"));

        let error = syscall_error(
            "setuid(65534)",
            Errno::EPERM,
            Uid::from_raw(65534),
            Gid::from_raw(65534),
            Some(
                "needs CAP_SETUID; check systemd CapabilityBoundingSet and NoNewPrivileges=, and the container user namespace",
            ),
        );

        assert!(error.to_string().contains("CAP_SETUID"));
        assert!(error.to_string().contains("NoNewPrivileges="));
    }
}
