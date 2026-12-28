//! Tries an onion service again on circuits of its own when a connection to
//! it has no answer.
//!
//! A client asks an onion service to meet it at a relay, and waits. If the
//! service cannot reach that relay, it gives up without a word. Arti then
//! waits as long as three circuits of the service could take to build
//! before it tries again, which is more than eight minutes until it has
//! measured enough circuits of its own, and every later connection with the
//! same isolation joins the same wait.
//!
//! So a connection without an answer after [`UNANSWERED`] is tried again
//! beside the first, isolated from it, and the first to connect is used. The
//! first attempt goes on, since a slow service may yet answer it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;
use tor_hscrypto::pk::HsId;

use crate::locked;

/// How long an attempt runs before another starts beside it. An onion
/// service that answers mostly does within ten seconds.
const UNANSWERED: Duration = Duration::from_secs(20);

/// How many attempts one connection makes at most.
const ATTEMPTS: usize = 3;

/// How many services the attempts are remembered for, over all isolation
/// keys.
const REMEMBERED: usize = 256;

/// Which attempt the next connection to each service joins, for the
/// services that left one without an answer or are being connected to.
#[derive(Default)]
pub(super) struct Attempts {
    /// By isolation key and service.
    toward: HashMap<(String, HsId), Latest>,
}

/// The latest attempt to connect to a service.
struct Latest {
    /// Its number, which sets its circuits apart from those of the others.
    number: u32,
    /// When it started, unless it has ended since. A connection that its
    /// caller gave up on leaves this as it was, so the caller's next one
    /// counts the time from there.
    waiting: Option<Instant>,
    /// When a connection last joined it.
    joined: Instant,
}

impl Attempts {
    /// Returns the number of the attempt that a connection made at `now`
    /// joins, and when to try again if that attempt has not ended.
    fn join(&mut self, toward: &(String, HsId), now: Instant) -> (u32, Instant) {
        if !self.toward.contains_key(toward) && self.toward.len() >= REMEMBERED {
            let oldest = self.toward.iter().min_by_key(|(_, latest)| latest.joined);
            if let Some(oldest) = oldest.map(|(toward, _)| toward.clone()) {
                self.toward.remove(&oldest);
            }
        }
        let latest = self.toward.entry(toward.clone()).or_insert(Latest {
            number: 0,
            waiting: None,
            joined: now,
        });
        latest.joined = now;
        let mut since = *latest.waiting.get_or_insert(now);
        if now.saturating_duration_since(since) >= UNANSWERED {
            latest.number = latest.number.wrapping_add(1);
            latest.waiting = Some(now);
            since = now;
        }
        (latest.number, since + UNANSWERED)
    }

    /// Records that attempt `number` ended, so later connections share its
    /// circuits.
    fn ended(&mut self, toward: &(String, HsId), number: u32) {
        if number == 0 {
            self.toward.remove(toward);
        } else if let Some(latest) = self.toward.get_mut(toward) {
            latest.number = number;
            latest.waiting = None;
        }
    }

    /// Forgets every attempt, once the circuits of all of them are set
    /// apart from those of later connections.
    pub(super) fn clear(&mut self) {
        self.toward.clear();
    }
}

/// Connects with `open`, which is given the number of the attempt, and
/// again beside it each time [`UNANSWERED`] passes, up to [`ATTEMPTS`]
/// attempts. Returns the first connection made, and calls `asked_again` as
/// each further attempt begins.
///
/// Fails when the first of its attempts does. An attempt made beside it
/// that fails is let go, so this never fails sooner than one attempt would.
pub(super) async fn answered<T, E, F>(
    attempts: &Mutex<Attempts>,
    toward: &(String, HsId),
    open: impl Fn(u32) -> F,
    asked_again: impl Fn(),
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let (first, mut until) = locked(attempts).join(toward, Instant::now());
    let mut running = vec![(first, Box::pin(open(first)))];
    let mut made = 1;
    loop {
        let ending = first_to_end(&mut running);
        let ended = if made < ATTEMPTS {
            tokio::time::timeout_at(until, ending).await.ok()
        } else {
            Some(ending.await)
        };
        if let Some((number, result)) = ended {
            locked(attempts).ended(toward, number);
            return result;
        }
        let (number, next) = locked(attempts).join(toward, Instant::now());
        until = next;
        if running.iter().all(|(other, _)| *other != number) {
            running.push((number, Box::pin(open(number))));
            made += 1;
            asked_again();
        }
    }
}

/// Waits until one of the attempts `running` connects, or the first of them
/// fails, and returns its number and result. Any other that fails is
/// removed.
async fn first_to_end<T, E, F>(running: &mut Vec<(u32, Pin<Box<F>>)>) -> (u32, Result<T, E>)
where
    F: Future<Output = Result<T, E>>,
{
    std::future::poll_fn(|cx| {
        let mut at = 0;
        while let Some((number, attempt)) = running.get_mut(at) {
            match attempt.as_mut().poll(cx) {
                Poll::Ready(result) if result.is_ok() || at == 0 => {
                    return Poll::Ready((*number, result));
                }
                Poll::Ready(_) => drop(running.remove(at)),
                Poll::Pending => at += 1,
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toward(key: &str) -> (String, HsId) {
        (key.to_owned(), HsId::from([7; 32]))
    }

    /// Connects as `attempt` says for each number: after so many seconds,
    /// with this result. Returns the result and the seconds it took.
    async fn connected(
        attempts: &Mutex<Attempts>,
        attempt: impl Fn(u32) -> (u64, Result<u32, u32>),
    ) -> (Result<u32, u32>, u64) {
        let began = Instant::now();
        let open = |number| {
            let (seconds, result) = attempt(number);
            async move {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                result
            }
        };
        let result = answered(attempts, &toward("key"), open, || {}).await;
        (result, began.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_in_time_takes_one_attempt() {
        let attempts = Mutex::default();
        let tried = connected(&attempts, |number| (5, Ok(number))).await;
        assert_eq!(tried, (Ok(0), 5));
        assert!(locked(&attempts).toward.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_without_an_answer_is_tried_again_on_circuits_of_its_own() {
        let attempts = Mutex::default();
        let lost = |number| {
            if number == 0 {
                (490, Ok(0))
            } else {
                (1, Ok(number))
            }
        };
        assert_eq!(connected(&attempts, lost).await, (Ok(1), 21));
        // The next connection takes the circuits that answered.
        assert_eq!(connected(&attempts, lost).await, (Ok(1), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_to_the_first_attempt_is_taken() {
        let attempts = Mutex::default();
        let slow = |number| {
            if number == 0 {
                (50, Ok(0))
            } else {
                (100, Ok(number))
            }
        };
        assert_eq!(connected(&attempts, slow).await, (Ok(0), 50));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_that_of_the_first_attempt() {
        let attempts = Mutex::default();
        let failed = |number| (if number == 0 { 70 } else { 1 }, Err(number));
        assert_eq!(connected(&attempts, failed).await, (Err(0), 70));
        assert_eq!(connected(&attempts, |_| (2, Err(9))).await, (Err(9), 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_makes_no_more_attempts_than_the_limit() {
        let (attempts, made) = (Mutex::default(), Mutex::new(Vec::new()));
        let never = |number| {
            locked(&made).push(number);
            (490, Err(number))
        };
        assert_eq!(connected(&attempts, never).await, (Err(0), 490));
        assert_eq!(*locked(&made), [0, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn each_attempt_but_the_first_is_told() {
        let (attempts, told) = (Mutex::default(), std::cell::Cell::new(0));
        let open = |number: u32| async move {
            // The third answers.
            let seconds = if number == 2 { 1 } else { 490 };
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            Ok::<_, ()>(number)
        };
        let tell = || told.set(told.get() + 1);
        let answer = answered(&attempts, &toward("key"), open, tell).await;
        assert_eq!((answer, told.get()), (Ok(2), 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_gives_up_and_calls_again_gets_a_new_attempt() {
        let attempts = Mutex::default();
        let lost = |number| {
            if number == 0 {
                (490, Ok(0))
            } else {
                (1, Ok(number))
            }
        };
        for _ in 0..2 {
            let limit = Duration::from_secs(10);
            tokio::time::timeout(limit, connected(&attempts, lost))
                .await
                .expect_err("no answer yet");
        }
        assert_eq!(connected(&attempts, lost).await, (Ok(1), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn the_attempts_are_remembered_for_a_limited_number_of_services() {
        let mut attempts = Attempts::default();
        for key in 0..2 * REMEMBERED {
            attempts.join(&toward(&key.to_string()), Instant::now());
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(attempts.toward.len(), REMEMBERED);
        let last = toward(&(2 * REMEMBERED - 1).to_string());
        assert!(attempts.toward.contains_key(&last));
    }
}
