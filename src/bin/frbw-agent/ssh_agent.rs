use anyhow::{ensure, Context as _};
use frbw::config::{Config, SshApproval};
use signature::Signer as _;
use ssh_agent_lib::ssh_key::HashAlg;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

// A separate pinentry per signature. No payload, vault label or client-supplied
// comment enters the Assuan command stream.
pub async fn confirm(
    pinentry: &str,
    environment: &frbw::protocol::Environment,
    fingerprint: &str,
) -> anyhow::Result<()> {
    static PROMPT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = PROMPT
        .try_lock()
        .context("SSH confirmation already active")?;
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let mut child = frbw::pinentry::command(pinentry, environment, true)
            .kill_on_drop(true)
            .spawn()?;
        let mut input =
            child.stdin.take().context("missing pinentry input")?;
        let mut output = BufReader::new(
            child.stdout.take().context("missing pinentry output")?,
        )
        .lines();
        let description = format!(
            "SETDESC Allow one SSH signature with key {fingerprint}?"
        );
        for command in [
            "",
            "SETTITLE frbw SSH agent",
            &description,
            "SETOK Sign once",
            "SETCANCEL Deny",
            "CONFIRM",
        ] {
            if !command.is_empty() {
                input.write_all(command.as_bytes()).await?;
                input.write_all(b"\n").await?;
            }
            loop {
                let line =
                    output.next_line().await?.context("pinentry closed")?;
                if line.starts_with("S ") || line.starts_with('#') {
                    continue;
                }
                ensure!(
                    line == "OK" || line.starts_with("OK "),
                    "SSH signing not confirmed"
                );
                break;
            }
        }
        drop(input);
        ensure!(child.wait().await?.success(), "pinentry failed");
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("SSH confirmation timed out")?
}

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let socket = frbw::dirs::ssh_agent_socket_file();

        let _ = std::fs::remove_file(&socket); // Ignore error if it doesn't exist

        let listener = tokio::net::UnixListener::bind(socket)?;
        ssh_agent_lib::agent::listen(listener, self).await?;

        Ok(())
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshAgent {
    async fn request_identities(
        &mut self,
    ) -> Result<
        Vec<ssh_agent_lib::proto::Identity>,
        ssh_agent_lib::error::AgentError,
    > {
        let policy = Config::load_async()
            .await
            .map_err(ssh_agent_lib::error::AgentError::other)?
            .ssh_agent;
        let keys = crate::actions::get_ssh_public_keys(self.state.clone())
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;
        let mut identities = Vec::new();
        for key in keys {
            let pk = key
                .parse::<ssh_agent_lib::ssh_key::PublicKey>()
                .map_err(ssh_agent_lib::error::AgentError::other)?;
            let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
            if policy.approval(&fingerprint) != SshApproval::Deny {
                identities.push(ssh_agent_lib::proto::Identity {
                    credential: ssh_agent_lib::proto::PublicCredential::Key(
                        pk.key_data().clone(),
                    ),
                    comment: pk.comment().to_string(),
                });
            }
        }
        Ok(identities)
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<
        ssh_agent_lib::ssh_key::Signature,
        ssh_agent_lib::error::AgentError,
    > {
        let pubkey = ssh_agent_lib::ssh_key::PublicKey::new(
            request.credential.key_data().clone(),
            "",
        );

        let private_key =
            crate::actions::find_ssh_private_key(self.state.clone(), pubkey)
                .await
                .map_err(|e| {
                    ssh_agent_lib::error::AgentError::Other(e.into())
                })?;

        match private_key.key_data() {
            ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
                .try_sign(&request.data)
                .map_err(ssh_agent_lib::error::AgentError::other),

            ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
                let hash = match request.flags {
                    SSH_AGENT_RSA_SHA2_512 => HashAlg::Sha512,
                    SSH_AGENT_RSA_SHA2_256 => HashAlg::Sha256,
                    _ => {
                        return Err(ssh_agent_lib::error::AgentError::Other(
                            "RSA signing requires SHA-2".into(),
                        ))
                    }
                };
                (key, Some(hash))
                    .try_sign(&request.data)
                    .map_err(ssh_agent_lib::error::AgentError::other)
            }
            _ => Err(ssh_agent_lib::error::AgentError::Other(
                "Unsupported SSH key type".into(),
            )),
        }
    }
}
