//! One fixed IME plan on the original authenticated native task channel.
//! Comparison state cannot open a socket or manufacture a receiver lifetime.
use super::*;
use crate::native_ime_receiver::Snapshot;
use droidloom_task_control::ime_fixture::{self as wire, KeyStep, Request, Response, Session};
use serde_json::{json, Value};

fn monotonic_ns() -> Result<u64> {
    let mut ts: libc::timespec = unsafe { mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    require(
        ts.tv_sec >= 0 && (0..1_000_000_000).contains(&ts.tv_nsec),
        "IME monotonic clock is invalid",
    )?;
    (ts.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(ts.tv_nsec as u64))
        .ok_or_else(|| reject("IME monotonic clock overflow"))
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StepState {
    Begin,
    Key(usize),
    End,
    Complete,
    Failed,
}
struct Plan {
    object: u64,
    task: u64,
    session: Session,
    deadline_ns: u64,
    state: StepState,
    last_delivery_ns: u64,
}
impl Plan {
    fn new(object: u64, task: u64, session: Session, now: u64, deadline_ns: u64) -> Result<Self> {
        require(
            object > 0
                && task > 0
                && task <= i32::MAX as u64
                && deadline_ns > now
                && deadline_ns - now <= wire::MAX_SECONDS * 1_000_000_000,
            "IME original binding or bounded absolute end differs",
        )?;
        let value = Self {
            object,
            task,
            session,
            deadline_ns,
            state: StepState::Begin,
            last_delivery_ns: now,
        };
        wire::encode_request(&value.request(now)?).map_err(external)?;
        Ok(value)
    }
    fn request(&self, now: u64) -> Result<Request> {
        require(now < self.deadline_ns, "IME original absolute end expired")?;
        match self.state {
            StepState::Begin => Ok(Request::Begin {
                request_id: 2,
                object: self.object,
                task: self.task,
                session: self.session,
                deadline_ns: self.deadline_ns,
            }),
            StepState::Key(i) => Ok(Request::Step {
                request_id: 3 + i as u64,
                session: self.session,
                step: *KeyStep::ORDER
                    .get(i)
                    .ok_or_else(|| reject("IME key order exceeded its source plan"))?,
            }),
            StepState::End => Ok(Request::End {
                request_id: 16,
                session: self.session,
            }),
            StepState::Complete | StepState::Failed => {
                Err(reject("IME plan is complete or poisoned; no retry"))
            }
        }
    }
    fn consume(
        &mut self,
        sent: &Request,
        response: &Response,
        before: u64,
        after: u64,
    ) -> Result<()> {
        let old = mem::replace(&mut self.state, StepState::Failed);
        require(
            before <= after && after < self.deadline_ns,
            "IME response exceeded original window",
        )?;
        let matched = match (old, sent, response) {
            (
                StepState::Begin,
                Request::Begin {
                    request_id,
                    object,
                    task,
                    session,
                    deadline_ns,
                },
                Response::Begun {
                    request_id: rid,
                    object: o,
                    task: t,
                    session: s,
                },
            ) => {
                *request_id == 2
                    && rid == request_id
                    && *object == self.object
                    && o == object
                    && *task == self.task
                    && t == task
                    && *session == self.session
                    && s == session
                    && *deadline_ns == self.deadline_ns
            }
            (
                StepState::Key(i),
                Request::Step {
                    request_id,
                    session,
                    step,
                },
                Response::Delivered {
                    request_id: rid,
                    session: s,
                    step: k,
                    first_ns,
                    last_ns,
                },
            ) => {
                *request_id == 3 + i as u64
                    && rid == request_id
                    && *session == self.session
                    && s == session
                    && KeyStep::ORDER.get(i) == Some(step)
                    && k == step
                    && before <= *first_ns
                    && *first_ns <= *last_ns
                    && *last_ns <= after
                    && self.last_delivery_ns <= *first_ns
            }
            (
                StepState::End,
                Request::End {
                    request_id,
                    session,
                },
                Response::Ended {
                    request_id: rid,
                    session: s,
                },
            ) => *request_id == 16 && rid == request_id && *session == self.session && s == session,
            _ => false,
        };
        require(
            matched,
            "IME reply changed owner binding, fixed sequence, key, session or actual delivery times",
        )?;
        if let Response::Delivered { last_ns, .. } = response {
            self.last_delivery_ns = *last_ns;
        }
        self.state = match old {
            StepState::Begin => StepState::Key(0),
            StepState::Key(i) if i + 1 == KeyStep::ORDER.len() => StepState::End,
            StepState::Key(i) => StepState::Key(i + 1),
            StepState::End => StepState::Complete,
            _ => return Err(reject("IME response consumed a terminal plan")),
        };
        Ok(())
    }
}

/// The original socket, endpoint and real Composer PIDFD stay owned here.
/// There is no public path, descriptor, PID or saved-receipt constructor.
pub(crate) struct ImeTask {
    channel: ApplicationTaskControl,
    plan: Plan,
    exchanges: Vec<Value>,
}
impl ImeTask {
    pub(crate) fn begin(
        mut channel: ApplicationTaskControl,
        owner: &EarlyApplicationAuthority<'_>,
        first: &Snapshot,
        helper: &ApplicationInspection,
        client: &crate::production_application::ime_control::BoundClient,
        end: Instant,
    ) -> Result<Self> {
        channel.complete()?;
        channel.revalidate_early(owner, end)?;
        require(
            channel.package == wire::RECEIVER_PACKAGE
                && helper.package == wire::RECEIVER_PACKAGE
                && helper.user == 0
                && (10_000..20_000).contains(&helper.uid)
                && client.uid() == helper.uid
                && first.uid == helper.uid
                && first.alive,
            "IME channel did not retain its actual newly installed receiver",
        )?;
        let (object, task) = channel
            .binding
            .ok_or_else(|| reject("IME has no actual same-channel binding"))?;
        first
            .require_initial(helper.uid, client.pid(), task as i32)
            .map_err(external)?;
        let session = Session::from_hex(&first.session).map_err(external)?;
        let now = monotonic_ns()?;
        let duration = end
            .checked_duration_since(Instant::now())
            .ok_or_else(|| reject("IME original end expired"))?;
        require(
            duration.as_secs_f64() <= wire::MAX_SECONDS as f64,
            "IME key lifetime exceeds fixed source bound",
        )?;
        // Clock first, remaining duration second: the wire end is conservative.
        // The original held Instant separately fences every actual I/O.
        let deadline_ns = now
            .checked_add(u64::try_from(duration.as_nanos()).map_err(external)?)
            .ok_or_else(|| reject("IME deadline overflow"))?;
        let mut value = Self {
            channel,
            plan: Plan::new(object, task, session, now, deadline_ns)?,
            exchanges: Vec::new(),
        };
        value.exchange(owner, end)?;
        Ok(value)
    }
    fn exchange(&mut self, owner: &EarlyApplicationAuthority<'_>, end: Instant) -> Result<()> {
        self.channel.revalidate_early(owner, end)?;
        let before = monotonic_ns()?;
        let request = self.plan.request(before)?;
        let encoded = wire::encode_request(&request).map_err(external)?;
        self.channel.phase = Phase::Failed;
        // Any ambiguous send, malformed response or failed owner bookend
        // poisons both the original transport and this fixed plan.
        let result = (|| {
            let raw = self
                .channel
                .exchange_record_owned(Authority::Early(owner), &encoded, end)?;
            let response = wire::decode_response(&raw).map_err(external)?;
            let after = monotonic_ns()?;
            self.plan.consume(&request, &response, before, after)?;
            self.channel.revalidate_early(owner, end)?;
            self.exchanges.push(json!({"request_id":request.request_id(),
                "request":encoded,"response":raw,
                "request_bytes":encoded.len(),"request_sha256":crate::native_leaf_fixture::hash(&encoded),
                "response_bytes":raw.len(),"response_sha256":crate::native_leaf_fixture::hash(&raw),
                "before_monotonic_ns":before,"after_monotonic_ns":after,
                "delivered":match response{Response::Delivered{step,first_ns,last_ns,..}=>Some(json!({
                    "step":step.index(),"first_ns":first_ns,"last_ns":last_ns})),_=>None}}));
            self.channel.phase = Phase::Bound;
            Ok(())
        })();
        if result.is_err() {
            self.plan.state = StepState::Failed;
        }
        result
    }
    pub(crate) fn next(
        &mut self,
        owner: &EarlyApplicationAuthority<'_>,
        step: KeyStep,
        end: Instant,
    ) -> Result<()> {
        if !matches!(self.plan.state,StepState::Key(i) if KeyStep::ORDER.get(i)==Some(&step)) {
            self.plan.state = StepState::Failed;
            self.channel.phase = Phase::Failed;
            return Err(reject("IME caller skipped or repeated a source key"));
        }
        self.exchange(owner, end)
    }
    pub(crate) fn finish(
        mut self,
        owner: &EarlyApplicationAuthority<'_>,
        end: Instant,
    ) -> Result<Value> {
        require(
            self.plan.state == StepState::End,
            "IME original thirteen-key plan is not complete",
        )?;
        self.exchange(owner, end)?;
        require(
            self.plan.state == StepState::Complete && self.exchanges.len() == 15,
            "IME actual exchange lifetime is incomplete",
        )?;
        self.channel.complete()?;
        self.channel.revalidate_early(owner, end)?;
        let bridge = self.channel.close()?;
        Ok(
            json!({"schema":"droidloom.owned-ime-key-lifetime.v1","object":self.plan.object,
            "task":self.plan.task,"session":self.plan.session.0,"deadline_monotonic_ns":self.plan.deadline_ns,
            "exchanges":self.exchanges,"connector":bridge,"automatic_retry":false,
            "android_callbacks_qualified":false}),
        )
    }
}

pub(crate) fn validate_lifetime(
    value: &Value,
    object: u64,
    task: u64,
    session_hex: &str,
) -> Result<()> {
    fn fields(v: &Value, wanted: &[&str]) -> bool {
        v.as_object()
            .is_some_and(|o| o.len() == wanted.len() && wanted.iter().all(|k| o.contains_key(*k)))
    }
    require(
        fields(
            value,
            &[
                "schema",
                "object",
                "task",
                "session",
                "deadline_monotonic_ns",
                "exchanges",
                "connector",
                "automatic_retry",
                "android_callbacks_qualified",
            ],
        ) && value["schema"] == "droidloom.owned-ime-key-lifetime.v1"
            && value["object"] == object
            && value["task"] == task
            && value["automatic_retry"] == false
            && value["android_callbacks_qualified"] == false,
        "IME wire lifetime comparison shape differs",
    )?;
    let session = Session::from_hex(session_hex).map_err(external)?;
    require(
        value["session"] == serde_json::to_value(session.0).map_err(external)?,
        "IME wire session differs from the actual receiver",
    )?;
    let rows = value["exchanges"]
        .as_array()
        .filter(|v| v.len() == 15)
        .ok_or_else(|| reject("IME wire lifetime lacks its exact 15 exchanges"))?;
    let end = value["deadline_monotonic_ns"]
        .as_u64()
        .ok_or_else(|| reject("IME original wire end absent"))?;
    let first = rows[0]["before_monotonic_ns"]
        .as_u64()
        .ok_or_else(|| reject("IME original wire clock absent"))?;
    let mut plan = Plan::new(object, task, session, first, end)?;
    let mut last = first;
    for (i, row) in rows.iter().enumerate() {
        require(
            fields(
                row,
                &[
                    "request_id",
                    "request",
                    "response",
                    "request_bytes",
                    "request_sha256",
                    "response_bytes",
                    "response_sha256",
                    "before_monotonic_ns",
                    "after_monotonic_ns",
                    "delivered",
                ],
            ),
            "IME raw exchange comparison fields differ",
        )?;
        let request: Vec<u8> = serde_json::from_value(row["request"].clone()).map_err(external)?;
        let response: Vec<u8> =
            serde_json::from_value(row["response"].clone()).map_err(external)?;
        require(
            row["request_id"] == 2 + i as u64
                && row["request_bytes"] == request.len()
                && row["response_bytes"] == response.len()
                && row["request_sha256"] == crate::native_leaf_fixture::hash(&request)
                && row["response_sha256"] == crate::native_leaf_fixture::hash(&response),
            "IME complete raw request/response bytes changed",
        )?;
        let before = row["before_monotonic_ns"]
            .as_u64()
            .ok_or_else(|| reject("IME exchange before-clock absent"))?;
        let after = row["after_monotonic_ns"]
            .as_u64()
            .ok_or_else(|| reject("IME exchange after-clock absent"))?;
        require(last <= before, "IME exchange intervals were reordered")?;
        let request = wire::decode_request(&request)
            .map_err(external)?
            .ok_or_else(|| reject("IME recorded request used another wire protocol"))?;
        let response = wire::decode_response(&response).map_err(external)?;
        require(
            request == plan.request(before)?,
            "IME recorded request is outside its exact source plan",
        )?;
        plan.consume(&request, &response, before, after)?;
        let delivered = match response {
            Response::Delivered {
                step,
                first_ns,
                last_ns,
                ..
            } => Some(json!({
            "step":step.index(),"first_ns":first_ns,"last_ns":last_ns})),
            _ => None,
        };
        require(
            row["delivered"] == serde_json::to_value(delivered).map_err(external)?,
            "IME delivery summary differs from actual response bytes",
        )?;
        last = after;
    }
    require(
        plan.state == StepState::Complete
            && fields(
                &value["connector"],
                &[
                    "worker_pid",
                    "worker_waitid_code",
                    "worker_waitid_status",
                    "elapsed_millis",
                    "cgroup_removed",
                ],
            )
            && value["connector"]["worker_pid"]
                .as_u64()
                .is_some_and(|v| v > 1 && v <= i32::MAX as u64)
            && value["connector"]["elapsed_millis"]
                .as_u64()
                .is_some_and(|v| v <= wire::MAX_SECONDS * 1000)
            && value["connector"]["cgroup_removed"] == true
            && value["connector"]["worker_waitid_code"] == libc::CLD_EXITED
            && value["connector"]["worker_waitid_status"] == 0,
        "IME original channel/connector lifetime did not actually complete",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan::new(9, 7, Session([1; 16]), 1, 1000).unwrap()
    }
    fn response(p: &Plan, request: &Request, time: u64) -> Response {
        match request {
            Request::Begin { request_id, .. } => Response::Begun {
                request_id: *request_id,
                object: p.object,
                task: p.task,
                session: p.session,
            },
            Request::Step {
                request_id, step, ..
            } => Response::Delivered {
                request_id: *request_id,
                session: p.session,
                step: *step,
                first_ns: time,
                last_ns: time + 1,
            },
            Request::End { request_id, .. } => Response::Ended {
                request_id: *request_id,
                session: p.session,
            },
        }
    }
    #[test]
    fn ime_native_plan_requires_actual_ordered_bound_replies_and_balanced_complete_end() {
        let mut p = plan();
        for i in 0..15 {
            let now = 2 + 4 * i;
            let req = p.request(now).unwrap();
            let response = response(&p, &req, now + 1);
            let record = wire::encode_response(&response).unwrap();
            let decoded = wire::decode_response(&record).unwrap();
            p.consume(&req, &decoded, now, now + 3).unwrap();
        }
        assert_eq!(p.state, StepState::Complete);
        assert!(p.request(100).is_err());
    }
    #[test]
    fn ime_native_plan_rejects_wrong_owner_replay_foreign_session_and_late_or_fabricated_delivery()
    {
        for change in 0..5 {
            let mut p = plan();
            let req = p.request(2).unwrap();
            let mut ans = response(&p, &req, 3);
            if let Response::Begun {
                object,
                task,
                session,
                request_id,
            } = &mut ans
            {
                match change {
                    0 => *object += 1,
                    1 => *task += 1,
                    2 => *session = Session([2; 16]),
                    3 => *request_id += 1,
                    _ => (),
                }
            }
            assert!(p
                .consume(&req, &ans, 2, if change == 4 { 1000 } else { 4 })
                .is_err());
            assert_eq!(p.state, StepState::Failed);
            assert!(p.request(5).is_err());
        }
        for change in 0..6 {
            let mut p = plan();
            let req = p.request(2).unwrap();
            let ans = response(&p, &req, 3);
            p.consume(&req, &ans, 2, 4).unwrap();
            let req = p.request(10).unwrap();
            let mut ans = response(&p, &req, 11);
            if let Response::Delivered {
                request_id,
                session,
                step,
                first_ns,
                last_ns,
            } = &mut ans
            {
                match change {
                    0 => *request_id += 1,
                    1 => *session = Session([2; 16]),
                    2 => *step = KeyStep::ComposeI,
                    3 => *first_ns = 9,
                    4 => *last_ns = 14,
                    _ => *last_ns = 10,
                }
            }
            assert!(p.consume(&req, &ans, 10, 13).is_err());
            assert_eq!(p.state, StepState::Failed);
            assert!(p.request(14).is_err());
        }
    }
    #[test]
    fn ime_native_plan_cannot_extend_deadline_or_end_after_only_begin() {
        let mut p = plan();
        let mut req = p.request(2).unwrap();
        if let Request::Begin { deadline_ns, .. } = &mut req {
            *deadline_ns += 1;
        }
        let ans = response(&p, &req, 3);
        assert!(p.consume(&req, &ans, 2, 4).is_err());
        let mut p = plan();
        let req = p.request(2).unwrap();
        let ans = response(&p, &req, 3);
        p.consume(&req, &ans, 2, 4).unwrap();
        let end = Request::End {
            request_id: 16,
            session: p.session,
        };
        let ans = response(&p, &end, 5);
        assert!(p.consume(&end, &ans, 5, 6).is_err());
        assert!(Plan::new(
            9,
            7,
            Session([1; 16]),
            1,
            1 + wire::MAX_SECONDS * 1_000_000_000 + 1
        )
        .is_err());
    }

    fn actual_shaped_lifetime() -> Value {
        let mut p = plan();
        let mut rows = Vec::new();
        for i in 0..15 {
            let before = 2 + 4 * i;
            let after = before + 3;
            let request = p.request(before).unwrap();
            let response = response(&p, &request, before + 1);
            let encoded = wire::encode_request(&request).unwrap();
            let raw = wire::encode_response(&response).unwrap();
            let delivered = match &response {
                Response::Delivered {
                    step,
                    first_ns,
                    last_ns,
                    ..
                } => Some(json!({
                "step":step.index(),"first_ns":first_ns,"last_ns":last_ns})),
                _ => None,
            };
            rows.push(json!({"request_id":2+i,"request":encoded,"response":raw,
                "request_bytes":encoded.len(),"request_sha256":crate::native_leaf_fixture::hash(&encoded),
                "response_bytes":raw.len(),"response_sha256":crate::native_leaf_fixture::hash(&raw),
                "before_monotonic_ns":before,"after_monotonic_ns":after,"delivered":delivered}));
            p.consume(&request, &response, before, after).unwrap();
        }
        json!({"schema":"droidloom.owned-ime-key-lifetime.v1","object":9,"task":7,"session":vec![1;16],
            "deadline_monotonic_ns":1000,"exchanges":rows,"automatic_retry":false,
            "android_callbacks_qualified":false,"connector":{"worker_pid":42,"worker_waitid_code":libc::CLD_EXITED,
                "worker_waitid_status":0,"elapsed_millis":1,"cgroup_removed":true}})
    }
    #[test]
    fn ime_native_lifetime_replays_complete_raw_bytes_and_rejects_relabelled_or_partial_records() {
        let source = actual_shaped_lifetime();
        let session = "01".repeat(16);
        validate_lifetime(&source, 9, 7, &session).unwrap();
        for which in 0..10 {
            let mut wrong = source.clone();
            match which {
                0 => wrong["exchanges"][1]["request"][0] = 0.into(),
                1 => wrong["exchanges"][2]["response_bytes"] = 1.into(),
                2 => wrong["exchanges"][2]["request_id"] = 99.into(),
                3 => wrong["exchanges"][3]["after_monotonic_ns"] = 1000.into(),
                4 => wrong["exchanges"][4]["delivered"]["last_ns"] = 999.into(),
                5 => wrong["exchanges"].as_array_mut().unwrap().swap(1, 2),
                6 => {
                    wrong["exchanges"].as_array_mut().unwrap().pop();
                }
                7 => wrong["connector"]["cgroup_removed"] = false.into(),
                8 => wrong["connector"]["worker_waitid_status"] = 1.into(),
                _ => wrong["connector"]["extra"] = true.into(),
            }
            assert!(
                validate_lifetime(&wrong, 9, 7, &session).is_err(),
                "mutation {which}"
            );
        }
        assert!(validate_lifetime(&source, 10, 7, &session).is_err());
        assert!(validate_lifetime(&source, 9, 8, &session).is_err());
        assert!(validate_lifetime(&source, 9, 7, &"02".repeat(16)).is_err());
    }
}
