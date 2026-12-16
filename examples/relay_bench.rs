//! Loopback microbenchmark: Tokio buffered relay vs Linux splice relay.
//! Run with: cargo run --release --example relay_bench

use std::process::Command;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use warp_rs::proxy::relay::splice_bidirectional;

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after = stat.rsplit_once(')').unwrap().1;
    let f: Vec<&str> = after.split_whitespace().collect();
    let utime: u64 = f[11].parse().unwrap();
    let stime: u64 = f[12].parse().unwrap();
    utime + stime
}

fn hz() -> u64 {
    let out = Command::new("getconf").arg("CLK_TCK").output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap_or(100)
}

async fn run_once(bytes: usize, splice: bool) -> (f64, f64, usize) {
    // External reader side <-> relay_client
    let ext_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ext_addr = ext_listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { ext_listener.accept().await.unwrap().0 });
    let external_client = TcpStream::connect(ext_addr).await.unwrap();
    let relay_client = accept.await.unwrap();

    // Relay upstream <-> origin writer
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (mut w, _) = origin_listener.accept().await.unwrap();
        let block = vec![0x5au8; 256 * 1024];
        let mut sent = 0;
        while sent < bytes {
            let n = (bytes - sent).min(block.len());
            if w.write_all(&block[..n]).await.is_err() {
                break;
            }
            sent += n;
        }
        let _ = w.shutdown().await;
        // Keep reading (ACKs/relay shutdown) until EOF.
        let mut sink = [0u8; 4096];
        while w.read(&mut sink).await.unwrap_or(0) > 0 {}
    });
    let relay_upstream = TcpStream::connect(origin_addr).await.unwrap();

    let mut external = external_client;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = 0usize;
        loop {
            match external.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        got
    });

    let t0 = Instant::now();
    let ticks0 = cpu_ticks();
    if splice {
        let r =
            tokio::spawn(async move { splice_bidirectional(&relay_client, &relay_upstream).await });
        let _ = origin_task.await;
        let got = reader.await.unwrap();
        let res = r.await.unwrap();
        let wall = t0.elapsed().as_secs_f64();
        let cpu = (cpu_ticks().saturating_sub(ticks0)) as f64 / hz() as f64;
        assert!(res.is_ok(), "splice relay error: {res:?}");
        (wall, cpu, got)
    } else {
        let r = tokio::spawn(async move {
            let (mut a, mut b) = (relay_client, relay_upstream);
            tokio::io::copy_bidirectional(&mut a, &mut b).await
        });
        let _ = origin_task.await;
        let got = reader.await.unwrap();
        let _ = r.await.unwrap().unwrap();
        let wall = t0.elapsed().as_secs_f64();
        let cpu = (cpu_ticks().saturating_sub(ticks0)) as f64 / hz() as f64;
        (wall, cpu, got)
    }
}

#[tokio::main]
async fn main() {
    let bytes = 256 * 1024 * 1024usize;
    for i in 0..4 {
        for splice in [false, true] {
            let (wall, cpu, got) = run_once(bytes, splice).await;
            assert_eq!(got, bytes);
            println!(
                "run {} {:<5} wall={:.3}s cpu={:.3}s MiB/s={:.0} cpu_ms_per_GB={:.0}",
                i + 1,
                if splice { "splice" } else { "copy" },
                wall,
                cpu,
                bytes as f64 / 1048576.0 / wall,
                cpu / (bytes as f64 / 1e9) * 1000.0
            );
        }
    }
}
