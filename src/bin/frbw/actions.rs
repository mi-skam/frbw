use std::{io::Read as _, os::unix::ffi::OsStringExt as _};

use anyhow::Context as _;

pub fn register() -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::Register)
}

pub fn login() -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::Login)
}

pub fn unlock() -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::Unlock)
}

pub fn unlocked() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            sock.send(&frbw::protocol::Request::new(
                get_environment(),
                frbw::protocol::Action::CheckLock,
            ))?;

            let res = sock.recv()?;
            match res {
                frbw::protocol::Response::Ack => Ok(()),
                frbw::protocol::Response::Error { error } => {
                    Err(anyhow::anyhow!("{error}"))
                }
                _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
            }
        }
        Err(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
            ) {
                anyhow::bail!("agent not running");
            }
            Err(e.into())
        }
    }
}

pub fn sync() -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::Sync)
}

pub fn lock() -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::Lock)
}

pub fn quit() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            let pidfile = frbw::dirs::pid_file();
            let mut pid = String::new();
            std::fs::File::open(pidfile)?.read_to_string(&mut pid)?;
            let Some(pid) =
                rustix::process::Pid::from_raw(pid.trim_end().parse()?)
            else {
                anyhow::bail!("failed to read pid from pidfile");
            };
            sock.send(&frbw::protocol::Request::new(
                get_environment(),
                frbw::protocol::Action::Quit,
            ))?;
            wait_for_exit(pid);
            Ok(())
        }
        Err(e) => match e.kind() {
            // if the socket doesn't exist, or the socket exists but nothing
            // is listening on it, the agent must already be not running
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e.into()),
        },
    }
}

pub fn decrypt(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    decrypt_with_prompt(cipherstring, entry_key, org_id, false)
}

pub fn decrypt_with_prompt(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    no_prompt: bool,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::Decrypt {
            cipherstring: cipherstring.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
            no_prompt,
        },
    ))?;

    let res = sock.recv()?;
    match res {
        frbw::protocol::Response::Decrypt { plaintext } => Ok(plaintext),
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to decrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn encrypt(
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::Encrypt {
            plaintext: plaintext.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        frbw::protocol::Response::Encrypt { cipherstring } => {
            Ok(cipherstring)
        }
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to encrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn seal_login(
    login: frbw::blob::NewLogin,
) -> anyhow::Result<(String, String)> {
    let mut sock = connect()?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::SealLogin { login },
    ))?;
    match sock.recv()? {
        frbw::protocol::Response::SealedLogin { key, data } => {
            Ok((key, data))
        }
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to seal login: {error}"))
        }
        _ => anyhow::bail!("unexpected agent response"),
    }
}

pub fn seal_edit(entry: &frbw::db::Entry) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::SealEdit {
            entry: Box::new(entry.clone()),
        },
    ))?;
    match sock.recv()? {
        frbw::protocol::Response::Encrypt { cipherstring } => {
            Ok(cipherstring)
        }
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to seal item: {error}"))
        }
        _ => anyhow::bail!("unexpected agent response"),
    }
}

pub fn clipboard_store(text: &str) -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::ClipboardStore {
        text: text.to_string(),
    })
}

#[cfg(feature = "tui")]
pub fn vault_session() -> anyhow::Result<Option<String>> {
    let mut sock = connect()?;
    sock.set_timeout(std::time::Duration::from_millis(250))?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::VaultSession,
    ))?;
    match sock.recv()? {
        frbw::protocol::Response::VaultSession { session } => Ok(session),
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        _ => anyhow::bail!("unexpected session response from agent"),
    }
}

#[cfg(all(feature = "tui", feature = "clipboard"))]
pub fn clipboard_store_timed(
    text: &str,
    session: &str,
) -> anyhow::Result<()> {
    simple_action(frbw::protocol::Action::ClipboardStoreTimed {
        text: text.to_string(),
        session: session.to_string(),
    })
}

pub fn version() -> anyhow::Result<u32> {
    let mut sock = connect()?;
    sock.send(&frbw::protocol::Request::new(
        get_environment(),
        frbw::protocol::Action::Version,
    ))?;

    let res = sock.recv()?;
    match res {
        frbw::protocol::Response::Version { version } => Ok(version),
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to get version: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

fn simple_action(action: frbw::protocol::Action) -> anyhow::Result<()> {
    let mut sock = connect()?;

    sock.send(&frbw::protocol::Request::new(get_environment(), action))?;

    let res = sock.recv()?;
    match res {
        frbw::protocol::Response::Ack => Ok(()),
        frbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

fn connect() -> anyhow::Result<crate::sock::Sock> {
    crate::sock::Sock::connect().with_context(|| {
        let log = frbw::dirs::agent_stderr_file();
        format!(
            "failed to connect to frbw-agent \
            (this often means that the agent failed to start; \
            check {} for agent logs)",
            log.display()
        )
    })
}

fn wait_for_exit(pid: rustix::process::Pid) {
    loop {
        if rustix::process::test_kill_process(pid).is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn get_environment() -> frbw::protocol::Environment {
    let tty = std::env::var_os("FRBW_TTY").or_else(|| {
        rustix::termios::ttyname(std::io::stdin(), vec![])
            .ok()
            .map(|p| std::ffi::OsString::from_vec(p.as_bytes().to_vec()))
    });

    let env_vars = std::env::vars_os()
        .filter(|(var_name, _)| {
            (*frbw::protocol::ENVIRONMENT_VARIABLES_OS).contains(var_name)
        })
        .collect();
    frbw::protocol::Environment::new(tty, env_vars)
}
