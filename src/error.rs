#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SSH operation {0} failed ({1}); inspect the remote service separately, raw output is not logged")]
    Ssh(&'static str, String),
    #[error("SSH exit 255 ({0}){1}")]
    SshExit255(&'static str, String),
    #[error("preflight refused: {0}")]
    Preflight(String),
    #[error("operation interrupted")]
    Cancelled,
    #[error("verification failed: {0}")]
    Verification(String),
}
