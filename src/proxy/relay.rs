//! Zero-copy TCP relay using Linux `splice(2)`.
//!
//! A CONNECT tunnel moves bytes between two kernel TCP sockets. Instead of
//! read+write copying every byte through a userspace buffer, each direction
//! moves pages socket -> pipe -> socket with two splice syscalls. Readiness is
//! driven by Tokio's existing registrations through `TcpStream::async_io`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use tokio::io::Interest;
use tokio::net::TcpStream;

const CHUNK: usize = 64 * 1024;
const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 writes two descriptors into the provided array.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors are valid and owned until wrapped.
        Ok(Self {
            read: unsafe { OwnedFd::from_raw_fd(fds[0]) },
            write: unsafe { OwnedFd::from_raw_fd(fds[1]) },
        })
    }
}

async fn splice_direction(src: &TcpStream, dst: &TcpStream, pipe: Pipe) -> io::Result<()> {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let pipe_read = pipe.read.as_raw_fd();
    let pipe_write = pipe.write.as_raw_fd();

    loop {
        // Move up to CHUNK bytes from source socket into the pipe. Once the
        // pipe has data, immediately drain it into the destination socket.
        let moved_in = src
            .async_io(Interest::READABLE, || {
                // SAFETY: all descriptors are live for this future's lifetime;
                // socket->pipe splice uses NULL offsets as required.
                let rc = unsafe {
                    libc::splice(
                        src_fd,
                        std::ptr::null_mut(),
                        pipe_write,
                        std::ptr::null_mut(),
                        CHUNK,
                        SPLICE_FLAGS,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            })
            .await?;
        if moved_in == 0 {
            // Source sent FIN. Propagate the half-close so protocols that use
            // half-open TCP (not just full close) work correctly. The opposite
            // direction keeps running until it also sees EOF.
            // SAFETY: dst_fd is a live connected socket descriptor.
            unsafe {
                libc::shutdown(dst_fd, libc::SHUT_WR);
            }
            return Ok(());
        }

        let mut remaining = moved_in;
        while remaining > 0 {
            let moved_out = dst
                .async_io(Interest::WRITABLE, || {
                    // SAFETY: pipe_read contains `remaining` bytes not yet
                    // consumed; dst_fd is a live connected socket.
                    let rc = unsafe {
                        libc::splice(
                            pipe_read,
                            std::ptr::null_mut(),
                            dst_fd,
                            std::ptr::null_mut(),
                            remaining,
                            SPLICE_FLAGS,
                        )
                    };
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(rc as usize)
                    }
                })
                .await?;
            if moved_out == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "splice pipe-to-socket made no progress",
                ));
            }
            remaining -= moved_out;
        }
        // Direction invariant: leave the inner loop only after every byte read
        // from src has been placed on dst's send queue.
    }
}

/// Relay bytes in both directions between two connected TCP sockets using
/// kernel page movement. When either direction encounters EOF its write half is
/// shut down and the other direction continues. An error in either direction
/// stops the relay and dropping the returned future closes both pipes.
pub async fn splice_bidirectional(a: &TcpStream, b: &TcpStream) -> io::Result<()> {
    let pipe_ab = Pipe::new()?;
    let pipe_ba = Pipe::new()?;
    let mut ab = Box::pin(splice_direction(a, b, pipe_ab));
    let mut ba = Box::pin(splice_direction(b, a, pipe_ba));
    let mut ab_done = false;
    let mut ba_done = false;

    while !(ab_done && ba_done) {
        tokio::select! {
            result = &mut ab, if !ab_done => {
                ab_done = true;
                result?;
            }
            result = &mut ba, if !ba_done => {
                ba_done = true;
                result?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn splice_relays_bulk_and_preserves_half_close() {
        // Simulated external proxy client <-> relay input socket.
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let accept_client = tokio::spawn(async move { client_listener.accept().await.unwrap().0 });
        let mut external_client = TcpStream::connect(client_addr).await.unwrap();
        let relay_client = accept_client.await.unwrap();

        // Simulated origin server <-> relay upstream socket.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 32_768];
            loop {
                let n = origin.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                origin.write_all(&buf[..n]).await.unwrap();
            }
            let _ = origin.shutdown().await;
        });
        let relay_upstream = TcpStream::connect(origin_addr).await.unwrap();

        let relay =
            tokio::spawn(async move { splice_bidirectional(&relay_client, &relay_upstream).await });

        let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
        external_client.write_all(&payload).await.unwrap();
        // Half-close client -> relay -> origin write direction; the reverse
        // direction must still deliver the complete echo afterwards.
        external_client.shutdown().await.unwrap();
        let mut received = Vec::new();
        external_client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);
        relay.await.unwrap().unwrap();
        echo.await.unwrap();
    }
}
