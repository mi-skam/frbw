use signature::Signer as _;
use ssh_agent_lib::ssh_key::HashAlg;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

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
        crate::actions::get_ssh_public_keys(self.state.clone())
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?
            .into_iter()
            .map(|p| {
                p.parse::<ssh_agent_lib::ssh_key::PublicKey>()
                    .map(|pk| ssh_agent_lib::proto::Identity {
                        credential:
                            ssh_agent_lib::proto::PublicCredential::Key(
                                pk.key_data().clone(),
                            ),
                        comment: pk.comment().to_string(),
                    })
                    .map_err(ssh_agent_lib::error::AgentError::other)
            })
            .collect()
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
