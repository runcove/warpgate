//! How large a WebSocket message through a web target may be, and what both
//! sides get when one is larger.

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures::{Sink, SinkExt, Stream, StreamExt};
use poem::web::websocket::WebSocketConfig as BrowserConfig;
use tokio::time::Sleep;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig as TargetConfig};
use tokio_tungstenite::tungstenite::{self, Utf8Bytes};
use warpgate_common::helpers::websocket::{
    TungsteniteCompatibleWebsocketMessage, websocket_write_buffer_limit,
};
use warpgate_common_http::RequestAuthorization;

use crate::public_target::is_public_session_authorization;

/// The largest WebSocket message, and the largest frame of one, that an
/// anonymous visitor may send to a public target or get from it.
///
/// Everyone else, a ticket's user included, has the defaults of the WebSocket
/// library: 64 MiB for a message and 16 MiB for a frame.
pub(crate) const ANONYMOUS_WEBSOCKET_LIMIT: usize = 8 << 20;

/// How long the sender of a message that is too large has to read the close
/// frame before its connection ends. What it still sends is not read, so the
/// connection ends with a reset, which can overtake the close frame.
const CLOSE_READ_TIME: Duration = Duration::from_secs(1);

/// The settings of both connections of a proxied WebSocket for a request
/// authorized as `auth`, the browser's first.
pub(crate) fn websocket_configs(auth: &RequestAuthorization) -> (BrowserConfig, TargetConfig) {
    let anonymous = matches!(auth, RequestAuthorization::Session(auth) if is_public_session_authorization(auth));
    let limit = anonymous.then_some(ANONYMOUS_WEBSOCKET_LIMIT);
    let write_buffer = websocket_write_buffer_limit(limit);
    let browser = BrowserConfig::default().max_write_buffer_size(write_buffer);
    let target = TargetConfig::default().max_write_buffer_size(write_buffer);
    if limit.is_none() {
        return (browser, target);
    }
    (
        browser.max_message_size(limit).max_frame_size(limit),
        target.max_message_size(limit).max_frame_size(limit),
    )
}

/// An error of a WebSocket's reading half that may be about a message's size.
pub(crate) trait MessageSizeError {
    fn is_too_large(&self) -> bool;
}

impl MessageSizeError for tungstenite::Error {
    fn is_too_large(&self) -> bool {
        matches!(self, Self::Capacity(_))
    }
}

/// poem hands the library's error on as its text.
impl MessageSizeError for std::io::Error {
    fn is_too_large(&self) -> bool {
        self.to_string().starts_with("Space limit exceeded")
    }
}

/// A WebSocket that answers a message above its limit with a close frame, code
/// 1009 (message too big).
///
/// Reading then gives, after [`CLOSE_READ_TIME`], the same close frame, to pass
/// on to the other side, and then the error. What is sent to the WebSocket
/// after its close frame is dropped.
pub(crate) struct CloseTooLarge<S, E> {
    inner: S,
    state: State<E>,
}

enum State<E> {
    Open,
    Closing(Pin<Box<Sleep>>, E),
    Failed(E),
    Ended,
}

impl<S, E> CloseTooLarge<S, E> {
    pub(crate) const fn new(inner: S) -> Self {
        Self {
            inner,
            state: State::Open,
        }
    }

    const fn is_open(&self) -> bool {
        matches!(self.state, State::Open)
    }
}

fn too_large<M: TungsteniteCompatibleWebsocketMessage>() -> M {
    M::from_tungstenite_message(tungstenite::Message::Close(Some(CloseFrame {
        code: CloseCode::Size,
        reason: Utf8Bytes::from_static("message too large"),
    })))
}

impl<S, M, E> Stream for CloseTooLarge<S, E>
where
    S: Stream<Item = Result<M, E>> + Sink<M> + Unpin,
    M: TungsteniteCompatibleWebsocketMessage,
    E: MessageSizeError + Unpin,
{
    type Item = Result<M, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.is_open() {
            match ready!(this.inner.poll_next_unpin(cx)) {
                Some(Err(error)) if error.is_too_large() => {
                    // The library queues a message also while an earlier one is
                    // still being written, and writes what it can at once. A
                    // connection that fails here ends all the same.
                    let _ = this.inner.start_send_unpin(too_large());
                    this.state =
                        State::Closing(Box::pin(tokio::time::sleep(CLOSE_READ_TIME)), error);
                }
                item => return Poll::Ready(item),
            }
        }
        if let State::Closing(sleep, _) = &mut this.state {
            ready!(sleep.as_mut().poll(cx));
        }
        Poll::Ready(match std::mem::replace(&mut this.state, State::Ended) {
            State::Closing(_, error) => {
                this.state = State::Failed(error);
                Some(Ok(too_large()))
            }
            State::Failed(error) => Some(Err(error)),
            State::Open | State::Ended => None,
        })
    }
}

impl<S, M, E> Sink<M> for CloseTooLarge<S, E>
where
    S: Sink<M> + Unpin,
    E: Unpin,
{
    type Error = S::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        if self.is_open() {
            self.inner.poll_ready_unpin(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(mut self: Pin<&mut Self>, message: M) -> Result<(), S::Error> {
        if self.is_open() {
            self.inner.start_send_unpin(message)
        } else {
            Ok(())
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_flush_unpin(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_close_unpin(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;

    /// What waits unsent has a limit on both sides, for everyone.
    #[test]
    fn both_sides_have_a_limit_on_what_waits_unsent() {
        use crate::public_target::public_session_authorization;

        let named = RequestAuthorization::UserToken {
            user_id: warpgate_common::UserId(uuid::Uuid::nil()),
            username: "alice".into(),
        };
        let anonymous = RequestAuthorization::Session(public_session_authorization(
            warpgate_common::TargetId(uuid::Uuid::nil()),
        ));
        for (auth, mib) in [(named, 65), (anonymous, 9)] {
            let (browser, target) = websocket_configs(&auth);
            assert_eq!(browser.max_write_buffer_size, mib << 20);
            assert_eq!(target.max_write_buffer_size, mib << 20);
        }
    }

    /// The sender gets the close frame at once and has [`CLOSE_READ_TIME`] to
    /// read it. What the other side still sends is dropped, without an error
    /// that would end the connection earlier.
    #[tokio::test(start_paused = true)]
    async fn the_sender_has_time_to_read_the_close_frame() {
        let (near, far) = tokio::io::duplex(1024);
        let config = TargetConfig::default().max_message_size(Some(5));
        let near = WebSocketStream::from_raw_socket(near, Role::Server, Some(config)).await;
        let mut near = CloseTooLarge::new(near);
        let mut sender = WebSocketStream::from_raw_socket(far, Role::Client, None).await;
        sender.send(Message::text("123456")).await.unwrap();

        let started = Instant::now();
        let close: Message = too_large();
        let (at_sender, ()) = tokio::join!(sender.next(), async {
            // Reads until the close frame is written, and gives up waiting.
            let waited = tokio::time::timeout(CLOSE_READ_TIME / 2, near.next()).await;
            assert!(waited.is_err(), "{waited:?}");
            near.send(Message::text("late")).await.unwrap();
        });
        assert_eq!(at_sender.unwrap().unwrap(), close);

        assert_eq!(near.next().await.unwrap().unwrap(), close);
        assert_eq!(started.elapsed().as_secs(), CLOSE_READ_TIME.as_secs());
        let error = near.next().await.unwrap().unwrap_err();
        assert!(error.is_too_large(), "{error}");
        assert!(near.next().await.is_none());
    }
}
