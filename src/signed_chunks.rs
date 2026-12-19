//! Require the final signed zero frame even if the declared plaintext length
//! was already received. s3s handles all signatures and decoded length checks.
use crate::transport::Timed;
use hyper::body::{Body, Bytes, Frame};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

#[derive(Default)]
struct Framing {
    line: Vec<u8>,
    remaining: usize,
    closing: bool,
}

impl Framing {
    fn accept(&mut self, mut bytes: &[u8]) -> Option<()> {
        while !bytes.is_empty() {
            if self.remaining > 2 {
                let take = bytes.len().min(self.remaining - 2);
                bytes = &bytes[take..];
                self.remaining -= take;
                continue;
            }
            let (&byte, rest) = bytes.split_first()?;
            bytes = rest;
            if self.remaining > 0 {
                if byte != b"\r\n"[2 - self.remaining] {
                    return None;
                }
                self.remaining -= 1;
                continue;
            }
            if self.closing || self.line.len() >= 96 {
                return None;
            }
            self.line.push(byte);
            if byte == b'\n' {
                let meta = std::str::from_utf8(&self.line).ok()?.strip_suffix("\r\n")?;
                let (size, signature) = meta.split_once(";chunk-signature=")?;
                if signature.len() != 64 || !size.bytes().all(|v| v.is_ascii_hexdigit()) {
                    return None;
                }
                let size = usize::from_str_radix(size, 16).ok()?;
                self.closing = size == 0;
                self.remaining = size.checked_add(2)?;
                self.line.clear();
            }
        }
        Some(())
    }

    fn complete(&self) -> bool {
        self.closing && self.remaining == 0
    }
}

struct Signed {
    body: Timed,
    framing: Framing,
    ended: bool,
}

impl Body for Signed {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
            Some(Ok(frame))
                if frame
                    .data_ref()
                    .and_then(|data| self.framing.accept(data))
                    .is_some() =>
            {
                return Poll::Ready(Some(Ok(frame)));
            }
            None if self.framing.complete() => return Poll::Ready(None),
            _ => {}
        }
        self.ended = true;
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete signed framing",
        ))))
    }
}

pub fn wrap(body: Timed) -> s3s::Body {
    s3s::Body::http_body_unsync(Signed {
        body,
        framing: Framing::default(),
        ended: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_frame_boundary_not_payload_suffix() {
        let trailer = format!("0;chunk-signature={}\r\n\r\n", "0".repeat(64));
        let payload = format!(
            "{:x};chunk-signature={}\r\n{}\r\n",
            trailer.len(),
            "1".repeat(64),
            trailer
        );
        let mut guard = Framing::default();
        for byte in payload.as_bytes().chunks(1) {
            guard.accept(byte).unwrap();
        }
        assert!(!guard.complete());
        for byte in trailer.as_bytes().chunks(1) {
            guard.accept(byte).unwrap();
        }
        assert!(guard.complete());
        assert!(guard.accept(b"x").is_none());
    }
}
