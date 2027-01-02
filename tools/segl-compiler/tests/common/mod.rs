//! Starts programs that the tests have just written.

use std::io::{self, ErrorKind, Read};
use std::process::{Command, Output, Stdio};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

/// Starts `c` directly and stops it after 10 seconds.
pub fn start(c: &mut Command) -> io::Result<Output> {
    start_within(c, 500, Duration::from_secs(10))
}

fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    spawn(move || {
        let mut v = Vec::new();
        let _ = r.read_to_end(&mut v);
        v
    })
}

/// Another thread's child may briefly hold the file open between fork and
/// exec. Only that error is retried, at most `retries` times.
pub fn start_within(c: &mut Command, retries: u32, limit: Duration) -> io::Result<Output> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut left = retries;
    let mut child = loop {
        match c.spawn() {
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && left > 0 => {
                left -= 1;
                sleep(Duration::from_millis(10));
            }
            r => break r?,
        }
    };
    let out = drain(child.stdout.take().unwrap());
    let err = drain(child.stderr.take().unwrap());
    let begin = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if begin.elapsed() > limit {
            let _ = child.kill();
            child.wait()?;
            return Err(io::Error::new(ErrorKind::TimedOut, "time limit reached"));
        }
        sleep(Duration::from_micros(200));
    };
    Ok(Output {
        status,
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    })
}
