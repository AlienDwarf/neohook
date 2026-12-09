// Copyright (c) 2026 NeoHook Authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared by the tests that re-run themselves in a child process.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What libtest prints when exactly one test ran and passed.
const ONE_PASSED: &str = "test result: ok. 1 passed; 0 failed;";

/// Collects everything `pipe` yields on its own thread, so a child that
/// prints a lot never blocks on a full pipe while the parent polls it.
fn drain(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// Runs the test `name` of this test binary alone in a child process, with
/// the environment variable `env` set to `value`.
///
/// Panics if the child fails, if it does not finish within `timeout`
/// (`on_timeout` says what that means), or if it did not run exactly that one
/// test: a name libtest does not know runs nothing and still exits with 0.
pub fn run_test_in_child(name: &str, env: &str, value: &str, timeout: Duration, on_timeout: &str) {
    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(env, value)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child test process");
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for child") {
            break Some(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout.join().expect("read child stdout");
    let stderr = stderr.join().expect("read child stderr");
    let output = format!("--- child stdout ---\n{stdout}\n--- child stderr ---\n{stderr}");

    let Some(status) = status else {
        panic!("{on_timeout}: child did not finish within {timeout:?}\n{output}");
    };
    assert!(status.success(), "child failed: {status}\n{output}");
    assert!(
        stdout.contains(ONE_PASSED),
        "child did not run exactly the test `{name}`\n{output}"
    );
}
