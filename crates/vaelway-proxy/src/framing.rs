//! Inspect HTTP/1 framing before Hyper normalizes conflicting wire headers.
//! Headers/metadata are bounded; body bytes are never buffered beyond one socket read.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_HEAD: usize = 65_536;
const INVALID: &[u8] = b"GET / HTTP/1.1\r\nContent-Length: invalid\r\n\r\n";

#[derive(Debug)]
enum Phase {
    Head,
    Fixed(u64),
    ChunkSize,
    Chunk(u64),
    ChunkEnd(u8),
    Trailers,
    Passthrough,
    Rejected,
}

pub(crate) struct FramingStream<S> {
    inner: S,
    phase: Phase,
    metadata: Vec<u8>,
    incoming: VecDeque<u8>,
    ready: VecDeque<u8>,
    upgraded: Arc<AtomicBool>,
}

impl<S> FramingStream<S> {
    pub(crate) fn new(inner: S, upgraded: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            phase: Phase::Head,
            metadata: Vec::new(),
            incoming: VecDeque::new(),
            ready: VecDeque::new(),
            upgraded,
        }
    }

    fn reject(&mut self) {
        self.ready.extend(INVALID);
        self.metadata.clear();
        self.incoming.clear();
        self.phase = Phase::Rejected;
    }

    fn consume(&mut self, byte: u8) {
        match self.phase {
            Phase::Head => {
                self.metadata.push(byte);
                if self.metadata.len() > MAX_HEAD {
                    self.reject();
                } else if self.metadata.ends_with(b"\r\n\r\n") {
                    if self.metadata == b"PRI * HTTP/2.0\r\n\r\n" {
                        self.phase = Phase::Passthrough;
                    } else if let Some(phase) = header_phase(&self.metadata) {
                        self.phase = phase;
                    } else {
                        self.reject();
                        return;
                    }
                    self.ready.extend(self.metadata.drain(..));
                }
            }
            Phase::Fixed(remaining) => {
                self.ready.push_back(byte);
                self.phase = if remaining == 1 {
                    Phase::Head
                } else {
                    Phase::Fixed(remaining - 1)
                };
            }
            Phase::ChunkSize => {
                self.metadata.push(byte);
                if self.metadata.len() > MAX_HEAD {
                    self.reject();
                } else if self.metadata.ends_with(b"\r\n") {
                    let size = self.metadata[..self.metadata.len() - 2]
                        .split(|b| *b == b';')
                        .next()
                        .unwrap_or_default();
                    let size = std::str::from_utf8(size)
                        .ok()
                        .and_then(|s| u64::from_str_radix(s, 16).ok());
                    if let Some(size) = size {
                        self.phase = if size == 0 {
                            Phase::Trailers
                        } else {
                            Phase::Chunk(size)
                        };
                        self.ready.extend(self.metadata.drain(..));
                    } else {
                        self.reject();
                    }
                }
            }
            Phase::Chunk(remaining) => {
                self.ready.push_back(byte);
                self.phase = if remaining == 1 {
                    Phase::ChunkEnd(0)
                } else {
                    Phase::Chunk(remaining - 1)
                };
            }
            Phase::ChunkEnd(n) => {
                if byte == if n == 0 { b'\r' } else { b'\n' } {
                    self.ready.push_back(byte);
                    self.phase = if n == 0 {
                        Phase::ChunkEnd(1)
                    } else {
                        Phase::ChunkSize
                    };
                } else {
                    self.reject();
                }
            }
            Phase::Trailers => {
                self.metadata.push(byte);
                if self.metadata.len() > MAX_HEAD {
                    self.reject();
                } else if self.metadata == b"\r\n" || self.metadata.ends_with(b"\r\n\r\n") {
                    self.ready.extend(self.metadata.drain(..));
                    self.phase = Phase::Head;
                }
            }
            Phase::Passthrough => self.ready.push_back(byte),
            Phase::Rejected => {}
        }
    }
}

fn header_phase(head: &[u8]) -> Option<Phase> {
    let mut length = None;
    let mut transfer = false;
    for line in head.split(|b| *b == b'\n').skip(1) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        if name.eq_ignore_ascii_case(b"content-length") {
            let value = std::str::from_utf8(&value[1..]).ok()?.trim();
            for item in value.split(',') {
                let item = item.trim();
                if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let parsed = item.parse::<u64>().ok()?;
                if length.is_some_and(|old| old != parsed) {
                    return None;
                }
                length = Some(parsed);
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer = true;
        }
    }
    if transfer && length.is_some() {
        return None;
    }
    Some(if transfer {
        Phase::ChunkSize
    } else if let Some(length) = length.filter(|n| *n > 0) {
        Phase::Fixed(length)
    } else {
        Phase::Head
    })
}

impl<S: AsyncRead + Unpin> AsyncRead for FramingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.upgraded.load(Ordering::Acquire)
                && !matches!(this.phase, Phase::Passthrough | Phase::Rejected)
            {
                this.phase = Phase::Passthrough;
                this.ready.extend(this.metadata.drain(..));
            }
            if !this.ready.is_empty() {
                while buf.remaining() > 0 {
                    let Some(byte) = this.ready.pop_front() else {
                        break;
                    };
                    buf.put_slice(&[byte]);
                }
                return Poll::Ready(Ok(()));
            }
            if matches!(this.phase, Phase::Rejected) {
                return Poll::Ready(Ok(()));
            }
            while let Some(byte) = this.incoming.pop_front() {
                let metadata =
                    matches!(this.phase, Phase::Head | Phase::ChunkSize | Phase::Trailers);
                this.consume(byte);
                if this.ready.len() >= buf.remaining() || (metadata && !this.ready.is_empty()) {
                    break;
                }
            }
            if !this.ready.is_empty() {
                continue;
            }
            let mut bytes = [0; 8192];
            let mut read = ReadBuf::new(&mut bytes);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    // Let Hyper diagnose incomplete final metadata instead of silently dropping it.
                    this.ready.extend(this.metadata.drain(..));
                    if this.ready.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Ok(())) => this.incoming.extend(read.filled()),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FramingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn inspect(wire: &[u8]) -> Vec<u8> {
        let (mut writer, reader) = tokio::io::duplex(4096);
        writer.write_all(wire).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut stream = FramingStream::new(reader, Arc::new(AtomicBool::new(false)));
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        output
    }

    #[tokio::test]
    async fn fixed_and_chunked_bodies_are_not_misinterpreted_as_request_headers() {
        let body = b"\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut wire = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend(body);
        wire.extend(b"GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(inspect(&wire).await, wire);
        let mut wire =
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in body.chunks(3) {
            wire.extend(format!("{:x};extension=value\r\n", chunk.len()).as_bytes());
            wire.extend(chunk);
            wire.extend(b"\r\n");
        }
        wire.extend(b"0\r\nX-Trailer: yes\r\n\r\nGET /next HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(inspect(&wire).await, wire);
    }

    #[tokio::test]
    async fn detects_conflicts_after_bodies_and_h2_is_losslessly_passed_through() {
        let first = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody";
        let mut wire = first.to_vec();
        wire.extend(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n");
        let mut expected = first.to_vec();
        expected.extend(INVALID);
        assert_eq!(inspect(&wire).await, expected);
        let wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\0\xff";
        assert_eq!(inspect(wire).await, wire);
    }

    #[tokio::test]
    async fn early_upgrade_bytes_are_preserved_after_the_101_decision() {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let head = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n";
        writer.write_all(head).await.unwrap();
        writer.write_all(b"\x81\0early").await.unwrap();
        writer.shutdown().await.unwrap();
        let upgraded = Arc::new(AtomicBool::new(false));
        let mut stream = FramingStream::new(reader, upgraded.clone());
        let mut received = vec![0; head.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, head);
        upgraded.store(true, Ordering::Release);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"\x81\0early");
    }
}
