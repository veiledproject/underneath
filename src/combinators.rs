//! The combinators the crate needs: waiting for a stream's next item, and for
//! two futures at once.

use std::future::Future;
use std::pin::{Pin, pin};
use std::task::Poll;

use futures_core::Stream;

/// Returns the next item of `stream`, or `None` once it has ended.
pub(crate) async fn next<S: Stream + Unpin + ?Sized>(stream: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

/// Runs both futures at once, and returns what they give once both are done.
pub(crate) async fn both<A: Future, B: Future>(one: A, other: B) -> (A::Output, B::Output) {
    let (mut one, mut other) = (pin!(one), pin!(other));
    let (mut first, mut second) = (None, None);
    std::future::poll_fn(|cx| {
        if first.is_none()
            && let Poll::Ready(done) = one.as_mut().poll(cx)
        {
            first = Some(done);
        }
        if second.is_none()
            && let Poll::Ready(done) = other.as_mut().poll(cx)
        {
            second = Some(done);
        }
        match (first.take(), second.take()) {
            (Some(one), Some(other)) => Poll::Ready((one, other)),
            (one, other) => {
                (first, second) = (one, other);
                Poll::Pending
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::task::Context;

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

    #[tokio::test(start_paused = true)]
    async fn both_futures_run_at_once() {
        let after = |seconds| async move {
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            seconds
        };
        let began = tokio::time::Instant::now();
        assert_eq!(both(after(3), after(1)).await, (3, 1));
        assert_eq!(both(after(1), after(3)).await, (1, 3));
        assert_eq!(began.elapsed().as_secs(), 6);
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
