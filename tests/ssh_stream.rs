//! Synthetic process-level checks. No external SSH connection or credentials.
use dockshift::ssh::{session::Session, transfer::relay};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use tokio_util::sync::CancellationToken;

#[test]
fn streaming_process_contract() {
    // Use a separate process rather than mutating PATH for concurrent Rust tests.
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join("ssh");
    fs::write(
        &ssh,
        "#!/bin/sh\nfor command do :; done\nexec /bin/sh -c \"$command\"\n",
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "exercise_fake_ssh", "--nocapture"])
        .env("DOCKSHIFT_FAKE_SSH", "1")
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
#[tokio::test]
async fn exercise_fake_ssh() {
    if std::env::var("DOCKSHIFT_FAKE_SSH").as_deref() != Ok("1") {
        return;
    }
    let cancel = CancellationToken::new();
    let a = Session::new("source", cancel.clone()).unwrap();
    let b = Session::new("target", cancel.clone()).unwrap();
    let stream = relay(&a, "printf abc", &b, "cat >/dev/null", "fixture", &|_| {});
    // Regression: a packet-sized stack array in this future multiplies
    // through nested state machines and can overflow a Tokio worker.
    assert!(std::mem::size_of_val(&stream) < 32768);
    let result = stream.await.unwrap();
    assert_eq!(
        (result.bytes, result.sha256.as_str()),
        (
            3,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
    );
    assert!(relay(
        &a,
        "printf partial; exit 4",
        &b,
        "cat >/dev/null",
        "fixture",
        &|_| {}
    )
    .await
    .is_err());
    assert!(relay(
        &a,
        "printf abc",
        &b,
        "cat >/dev/null; exit 5",
        "fixture",
        &|_| {}
    )
    .await
    .is_err());
    assert!(a
        .run("bounded metadata", "head -c 9000000 /dev/zero", &[])
        .await
        .is_err());
    let future = relay(&a, "exec sleep 10", &b, "cat >/dev/null", "cancel", &|_| {});
    let (result, _) = tokio::join!(future, async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancel.cancel();
    });
    assert!(result.unwrap_err().to_string().contains("interrupted"));
}
