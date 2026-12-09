//! Uniform async stream trait unifying `bt_sys::ipc::LocalIpcStream` and
//! `bt_net::RustlsServerStream` / `RustlsTransportStream` without `unsafe`.

use std::future::Future;
use std::pin::Pin;

use bt_net::TransportStream;
use bt_sys::ipc::LocalIpcStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub type BoxIoFuture<'a, T> = Pin<Box<dyn Future<Output = std::io::Result<T>> + Send + 'a>>;

/// Minimal async byte-stream abstraction shared by the HTTP/1.1 + WS server and client.
pub trait StreamIo: Send + Unpin {
    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxIoFuture<'a, usize>;
    fn write_all_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxIoFuture<'a, ()>;
    fn flush_stream(&mut self) -> BoxIoFuture<'_, ()>;
    fn shutdown_stream(&mut self) -> BoxIoFuture<'_, ()>;
}

impl StreamIo for LocalIpcStream {
    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxIoFuture<'a, usize> {
        Box::pin(async move { AsyncReadExt::read(self, buf).await })
    }

    fn write_all_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxIoFuture<'a, ()> {
        Box::pin(async move { AsyncWriteExt::write_all(self, data).await })
    }

    fn flush_stream(&mut self) -> BoxIoFuture<'_, ()> {
        Box::pin(async move { AsyncWriteExt::flush(self).await })
    }

    fn shutdown_stream(&mut self) -> BoxIoFuture<'_, ()> {
        Box::pin(async move { AsyncWriteExt::shutdown(self).await })
    }
}

/// Newtype wrapper adapting any `bt_net::TransportStream` (such as `RustlsServerStream`
/// or `RustlsTransportStream`) to [`StreamIo`].
pub struct TransportStreamIo<T>(pub T);

impl<T: TransportStream + Unpin> StreamIo for TransportStreamIo<T> {
    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxIoFuture<'a, usize> {
        Box::pin(async move {
            self.0
                .read(buf)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
        })
    }

    fn write_all_bytes<'a>(&'a mut self, mut data: &'a [u8]) -> BoxIoFuture<'a, ()> {
        Box::pin(async move {
            while !data.is_empty() {
                let n = self
                    .0
                    .write(data)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "transport wrote 0 bytes",
                    ));
                }
                data = data.get(n..).unwrap_or(&[]);
            }
            Ok(())
        })
    }

    fn flush_stream(&mut self) -> BoxIoFuture<'_, ()> {
        Box::pin(async move {
            self.0
                .flush()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
        })
    }

    fn shutdown_stream(&mut self) -> BoxIoFuture<'_, ()> {
        Box::pin(async move {
            self.0
                .shutdown()
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))
        })
    }
}
