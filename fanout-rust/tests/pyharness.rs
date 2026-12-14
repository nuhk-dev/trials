// Runs the Python scenario suite (pytests/harness.py) against the built
// binary: scenarios written the way ordinary clients behave (raw-socket
// WebSocket, http.client keep-alive, json.dumps bodies with spaces).
// Set FANOUT_QUICK=1 to run only the fast scenarios.

use std::process::Command;

#[test]
fn python_scenario_harness() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let exe = env!("CARGO_BIN_EXE_app");
    let mut cmd = Command::new("python3");
    cmd.arg(format!("{manifest}/pytests/harness.py")).args(["--binary", exe]);
    if std::env::var("FANOUT_QUICK").is_ok() {
        cmd.arg("--quick");
    }
    let status = cmd.status().expect("python3 must be available");
    assert!(status.success(), "python scenario harness failed");
}
