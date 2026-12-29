use super::session::Session;
use crate::error::Error;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Receipt {
    pub artifact: String,
    pub bytes: u64,
    pub sha256: String,
}
/// Both endpoints are managed processes. A successful receiver must never mask
/// a failed/truncated producer. No complete payload is kept locally.
pub async fn relay(
    src: &Session,
    export: &str,
    dst: &Session,
    import: &str,
    label: &str,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<Receipt> {
    let mut a = src.spawn(export, Stdio::null(), Stdio::piped())?;
    let mut b = dst.spawn(import, Stdio::piped(), Stdio::null())?;
    let mut r = a.stdout.take().context("source stream")?;
    let mut w = b.stdin.take().context("destination stream")?;
    let flow = async {
        let mut h = Sha256::new();
        let mut bytes = 0u64;
        // Keep bulk I/O storage on the heap: nested migration futures also run
        // on Tokio worker threads with a bounded stack.
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(300), r.read(&mut buf))
                .await
                .context("stalled source stream")??;
            if n == 0 {
                break;
            }
            tokio::time::timeout(Duration::from_secs(300), w.write_all(&buf[..n]))
                .await
                .context("stalled target stream")??;
            h.update(&buf[..n]);
            bytes += n as u64;
            progress(bytes);
        }
        drop(w);
        let (sa, sb) = tokio::time::timeout(Duration::from_secs(600), async {
            tokio::try_join!(a.wait(), b.wait())
        })
        .await
        .context("pipeline exit timed out")??;
        if !sa.success() || !sb.success() {
            bail!(
                "{} transfer failed (source {}, target {}); no restore attempted",
                label,
                sa,
                sb
            );
        }
        Ok(Receipt {
            artifact: label.into(),
            bytes,
            sha256: format!("{:x}", h.finalize()),
        })
    };
    tokio::select! { _=src.cancel.cancelled()=>Err(Error::Cancelled.into()), r=flow=>r }
}
