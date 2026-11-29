//! Actual Native OwnerSession -> fixed receiver key lifetime.
//! Received scalar fields only select comparisons against the same-channel
//! registration. The original owner, registry object and InputBridge caller
//! remain held for the complete sequence; failures never reopen or replay it.
use crate::control::TaskCoordinator;
use crate::input::InputEpoch;
use droidloom_denial_ipc::kernel_owner::{OwnerSession, monotonic_nanos};
use droidloom_task_control::ime_fixture::{self, KeyStep, Request, Response, Session};
use droidloom_task_control::{ControlRequest, ControlResponse, PROTOCOL_MAJOR, PROTOCOL_MINOR};
use std::time::{Duration, Instant};

enum Eligible {
    Hello,
    Register,
    Bound { object: u64, task: u64 },
    No,
}
enum State {
    Fresh,
    Active(Active),
    Complete,
    Poisoned,
}
struct Active {
    object: u64,
    task: u64,
    input: InputEpoch,
    order: Order,
    original_end: Instant,
}
/// Exact ordering comparisons are separate from actual ownership factories.
struct Order {
    session: Session,
    next: usize,
    original_end_ns: u64,
}
impl Order {
    fn before_step(
        &self,
        id: u64,
        session: Session,
        step: KeyStep,
        now: u64,
    ) -> Result<(), String> {
        if now >= self.original_end_ns
            || session != self.session
            || id != 3 + self.next as u64
            || KeyStep::ORDER.get(self.next) != Some(&step)
        {
            return Err(
                "IME key is late, repeated, skipped or from another receiver session".into(),
            );
        }
        Ok(())
    }
    fn before_end(&self, id: u64, session: Session, now: u64) -> Result<(), String> {
        if now >= self.original_end_ns
            || session != self.session
            || id != 16
            || self.next != KeyStep::ORDER.len()
        {
            return Err("IME key plan has not completed its original thirteen steps".into());
        }
        Ok(())
    }
}

pub(super) struct ImeChannel {
    eligible: Eligible,
    state: State,
    first_error: Option<String>,
}
impl ImeChannel {
    pub(super) fn new() -> Self {
        Self {
            eligible: Eligible::Hello,
            state: State::Fresh,
            first_error: None,
        }
    }
    pub(super) fn original_end(&self) -> Option<Instant> {
        match &self.state {
            State::Active(active) => Some(active.original_end),
            _ => None,
        }
    }
    pub(super) fn completed(&self) -> bool {
        matches!(self.state, State::Complete)
    }
    pub(super) fn require_lifecycle_allowed(&self) -> Result<(), String> {
        if matches!(self.state, State::Fresh) {
            Ok(())
        } else {
            Err(self
                .first_error
                .clone()
                .unwrap_or_else(|| "an IME key lifetime cannot change lifecycle operations".into()))
        }
    }
    pub(super) fn observe_registration(
        &mut self,
        request: &ControlRequest,
        response: &ControlResponse,
    ) {
        self.eligible = match (&self.eligible, request, response) {
            (
                Eligible::Hello,
                ControlRequest::Hello {
                    min_major,
                    max_major,
                },
                ControlResponse::ServerHello { major, minor },
            ) if *min_major == PROTOCOL_MAJOR
                && *max_major == PROTOCOL_MAJOR
                && *major == PROTOCOL_MAJOR
                && *minor == PROTOCOL_MINOR =>
            {
                Eligible::Register
            }
            (
                Eligible::Register,
                ControlRequest::RegisterDirect {
                    request_id,
                    package,
                    task,
                    android_display,
                },
                ControlResponse::Bound {
                    request_id: returned,
                    object,
                    task: bound,
                    display,
                    android_display: ad,
                },
            ) if *request_id == 1
                && returned == request_id
                && package == ime_fixture::RECEIVER_PACKAGE
                && task == bound
                && *task > 0
                && *task <= i32::MAX as u64
                && *android_display == 0
                && *ad == 0
                && *object > 0
                && *display > 0 =>
            {
                Eligible::Bound {
                    object: *object,
                    task: *task,
                }
            }
            _ => Eligible::No,
        };
    }
    pub(super) fn handle(
        &mut self,
        owner: &OwnerSession,
        coordinator: &TaskCoordinator,
        request: Request,
    ) -> Result<Response, String> {
        if let Some(error) = &self.first_error {
            return Err(error.clone());
        }
        let old = std::mem::replace(&mut self.state, State::Poisoned);
        let result = self.handle_once(owner, coordinator, old, request);
        if let Err(error) = &result {
            self.first_error = Some(error.clone());
        }
        result
    }
    fn handle_once(
        &mut self,
        owner: &OwnerSession,
        coordinator: &TaskCoordinator,
        old: State,
        request: Request,
    ) -> Result<Response, String> {
        owner.revalidate().map_err(|e| e.to_string())?;
        match (old, request) {
            (
                State::Fresh,
                Request::Begin {
                    request_id,
                    object,
                    task,
                    session,
                    deadline_ns,
                },
            ) => {
                if request_id != 2
                    || !matches!(self.eligible,
                    Eligible::Bound{object:o,task:t} if o==object && t==task)
                {
                    return Err("IME begin has no exact same-channel receiver registration".into());
                }
                // Construct once, never replace this end from a later message.
                let base = Instant::now();
                let now = monotonic_nanos().map_err(|e| e.to_string())?;
                let duration = deadline_ns
                    .checked_sub(now)
                    .filter(|v| *v > 0 && *v <= ime_fixture::MAX_SECONDS * 1_000_000_000)
                    .ok_or("IME original deadline is expired or exceeds its source bound")?;
                let original_end = base
                    .checked_add(Duration::from_nanos(duration))
                    .ok_or("IME original deadline overflow")?;
                let input = coordinator.claim_ime(object, task)?;
                coordinator.verify_ime(object, task, &input)?;
                owner.revalidate().map_err(|e| e.to_string())?;
                if Instant::now() >= original_end
                    || monotonic_nanos().map_err(|e| e.to_string())? >= deadline_ns
                {
                    return Err("IME owner acquisition exceeded its original end".into());
                }
                self.state = State::Active(Active {
                    object,
                    task,
                    input,
                    order: Order {
                        session,
                        next: 0,
                        original_end_ns: deadline_ns,
                    },
                    original_end,
                });
                Ok(Response::Begun {
                    request_id,
                    object,
                    task,
                    session,
                })
            }
            (
                State::Active(mut active),
                Request::Step {
                    request_id,
                    session,
                    step,
                },
            ) => {
                active.order.before_step(
                    request_id,
                    session,
                    step,
                    monotonic_nanos().map_err(|e| e.to_string())?,
                )?;
                if Instant::now() >= active.original_end {
                    return Err("IME original window expired".into());
                }
                coordinator.verify_ime(active.object, active.task, &active.input)?;
                let (first_ns, last_ns) = coordinator.send_ime(
                    active.object,
                    active.task,
                    &active.input,
                    step,
                    active.order.original_end_ns,
                )?;
                owner.revalidate().map_err(|e| e.to_string())?;
                coordinator.verify_ime(active.object, active.task, &active.input)?;
                if Instant::now() >= active.original_end {
                    return Err("IME delivery bookend is late".into());
                }
                active.order.next += 1;
                self.state = State::Active(active);
                Ok(Response::Delivered {
                    request_id,
                    session,
                    step,
                    first_ns,
                    last_ns,
                })
            }
            (
                State::Active(active),
                Request::End {
                    request_id,
                    session,
                },
            ) => {
                active.order.before_end(
                    request_id,
                    session,
                    monotonic_nanos().map_err(|e| e.to_string())?,
                )?;
                if Instant::now() >= active.original_end {
                    return Err("IME original window expired".into());
                }
                coordinator.verify_ime(active.object, active.task, &active.input)?;
                owner.revalidate().map_err(|e| e.to_string())?;
                self.state = State::Complete;
                Ok(Response::Ended {
                    request_id,
                    session,
                })
            }
            _ => Err("IME owner request is out of sequence; no retry is permitted".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ime_order_rejects_replay_skip_foreign_session_and_deadline_extension() {
        let session = Session([1; 16]);
        let mut order = Order {
            session,
            next: 0,
            original_end_ns: 90,
        };
        for (i, step) in KeyStep::ORDER.into_iter().enumerate() {
            assert!(order.before_step(3 + i as u64, session, step, 89).is_ok());
            assert!(order.before_step(3 + i as u64, session, step, 90).is_err());
            assert!(order.before_step(4 + i as u64, session, step, 89).is_err());
            assert!(
                order
                    .before_step(3 + i as u64, Session([2; 16]), step, 89)
                    .is_err()
            );
            assert!(order.before_end(16, session, 89).is_err());
            order.next += 1;
            assert!(order.before_step(3 + i as u64, session, step, 89).is_err());
        }
        assert!(order.before_end(16, session, 89).is_ok());
        assert!(order.before_end(16, session, 90).is_err());
    }
    #[test]
    fn ime_eligibility_is_one_actual_hello_and_same_channel_fixed_receiver_binding() {
        let hello = ControlRequest::Hello {
            min_major: PROTOCOL_MAJOR,
            max_major: PROTOCOL_MAJOR,
        };
        let answer = ControlResponse::ServerHello {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
        };
        let request = ControlRequest::RegisterDirect {
            request_id: 1,
            package: ime_fixture::RECEIVER_PACKAGE.into(),
            task: 7,
            android_display: 0,
        };
        let bound = ControlResponse::Bound {
            request_id: 1,
            object: 9,
            task: 7,
            display: 1,
            android_display: 0,
        };
        let mut channel = ImeChannel::new();
        channel.observe_registration(&hello, &answer);
        channel.observe_registration(&request, &bound);
        assert!(matches!(
            channel.eligible,
            Eligible::Bound { object: 9, task: 7 }
        ));
        channel.observe_registration(&request, &bound);
        assert!(matches!(channel.eligible, Eligible::No));
        let mut channel = ImeChannel::new();
        channel.observe_registration(&request, &bound);
        assert!(matches!(channel.eligible, Eligible::No));
        let mut channel = ImeChannel::new();
        channel.observe_registration(&hello, &answer);
        let mut foreign = request;
        if let ControlRequest::RegisterDirect {
            ref mut package, ..
        } = foreign
        {
            *package = "foreign.app".into();
        }
        channel.observe_registration(&foreign, &bound);
        assert!(matches!(channel.eligible, Eligible::No));
    }
}
