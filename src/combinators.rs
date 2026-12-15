//! The one stream combinator the crate needs: waiting for a stream's next
//! item.

use std::pin::Pin;

use futures_core::Stream;

/// Returns the next item of `stream`, or `None` once it has ended.
pub(crate) async fn next<S: Stream + Unpin + ?Sized>(stream: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll};

    use super::*;

    /// Gives each number once, then ends.
    struct Count(u8, u8);

    impl Stream for Count {
        type Item = u8;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<u8>> {
            if self.0 == self.1 {
                return Poll::Ready(None);
            }
            self.0 += 1;
            Poll::Ready(Some(self.0))
        }
    }

    #[tokio::test]
    async fn next_gives_each_item_in_order_and_then_none() {
        let mut count = Count(0, 2);
        assert_eq!(next(&mut count).await, Some(1));
        assert_eq!(next(&mut count).await, Some(2));
        assert_eq!(next(&mut count).await, None);
        assert_eq!(next(&mut count).await, None);
    }
}
