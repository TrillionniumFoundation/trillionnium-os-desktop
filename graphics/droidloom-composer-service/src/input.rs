//! Lazy connection from the Rust Composer service to Android's framework bridge.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use droidloom_denial_ipc::{SeqPacket, kernel_caller::KernelCaller};
use droidloom_denial_protocol::{InputEvent, TouchAction};
use droidloom_input_protocol::{
    MAX_POINTER_ID, encode_key, encode_task_bounds, encode_task_close, encode_task_focus,
    encode_touch,
};

#[derive(Default)]
struct BridgeState {
    socket: Option<SeqPacket>,
    caller: Option<Arc<KernelCaller>>,
    generation: u64,
    pointer_ids: PointerIds,
}

#[derive(Default)]
struct PointerIds {
    routes: BTreeMap<(u32, u32), PointerRoute>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PointerRoute {
    android_id: u32,
    task: u64,
}

impl PointerIds {
    fn translate(
        &mut self,
        display: u32,
        source: u32,
        task: u64,
        action: TouchAction,
    ) -> Result<Option<PointerRoute>, String> {
        let key = (display, source);
        match action {
            TouchAction::Down => {
                if self.routes.contains_key(&key) {
                    return Err(format!(
                        "touch source {source} repeated a live down on display {display}"
                    ));
                }
                let android_id = (0..=MAX_POINTER_ID)
                    .find(|candidate| {
                        !self.routes.iter().any(|((owned_display, _), owned)| {
                            *owned_display == display && owned.android_id == *candidate
                        })
                    })
                    .ok_or_else(|| {
                        format!("Android display {display} exhausted its pointer identities")
                    })?;
                let route = PointerRoute { android_id, task };
                self.routes.insert(key, route);
                Ok(Some(route))
            }
            TouchAction::Motion => self.routes.get(&key).copied().map(Some).ok_or_else(|| {
                format!("touch source {source} has no live down on display {display}")
            }),
            TouchAction::Up => self.routes.remove(&key).map(Some).ok_or_else(|| {
                format!("touch source {source} has no live down on display {display}")
            }),
            TouchAction::Cancel => {
                let android_id = self.routes.get(&key).copied();
                self.routes
                    .retain(|(owned_display, _), _| *owned_display != display);
                Ok(android_id)
            }
        }
    }

    fn clear(&mut self) {
        self.routes.clear();
    }
}

/// An original installed Binder caller retained across the whole IME plan.
/// Fields are private and only InputBridge::ime_epoch constructs this value.
pub(super) struct InputEpoch {
    generation: u64,
    caller: Arc<KernelCaller>,
}

/// Reconnecting sender for routed Android input records.
pub(super) struct InputBridge {
    state: Mutex<BridgeState>,
}

impl InputBridge {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(BridgeState::default()),
        }
    }

    /// Replace the previous channel only after the Binder entry authenticates
    /// the exact platform adapter. Closing the old sender resets its receiver.
    pub(super) fn install(&self, socket: SeqPacket, caller: KernelCaller) -> Result<(), String> {
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "input channel lock poisoned")?;
        caller.revalidate().map_err(|e| e.to_string())?;
        let generation = state
            .generation
            .checked_add(1)
            .ok_or_else(|| "input channel generation exhausted".to_owned())?;
        state.socket = Some(socket);
        state.caller = Some(Arc::new(caller));
        state.generation = generation;
        state.pointer_ids.clear();
        Ok(())
    }

    pub(super) fn ime_epoch(&self) -> Result<InputEpoch, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "input channel lock poisoned")?;
        let caller = state
            .caller
            .as_ref()
            .ok_or("actual platform input caller absent")?;
        caller.revalidate().map_err(|e| e.to_string())?;
        if state.socket.is_none() || state.generation == 0 {
            return Err("actual platform input channel absent".into());
        }
        Ok(InputEpoch {
            generation: state.generation,
            caller: Arc::clone(caller),
        })
    }
    fn require_ime_epoch(state: &BridgeState, epoch: &InputEpoch) -> Result<(), String> {
        if state.generation != epoch.generation
            || state.socket.is_none()
            || !state
                .caller
                .as_ref()
                .is_some_and(|caller| Arc::ptr_eq(caller, &epoch.caller))
        {
            return Err("original IME platform channel was replaced or retired".into());
        }
        epoch.caller.revalidate().map_err(|e| e.to_string())
    }
    pub(super) fn verify_ime_epoch(&self, epoch: &InputEpoch) -> Result<(), String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "input channel lock poisoned")?;
        Self::require_ime_epoch(&state, epoch)
    }
    /// Only the fixed key vocabulary is accepted. Registry/task ownership and
    /// sequence are checked by the live Composer IME owner before this call.
    /// The unchanged Android adapter resolves the real application token for
    /// each down and keeps that same token for its corresponding up.
    pub(super) fn send_ime_step(
        &self,
        epoch: &InputEpoch,
        task: u64,
        step: droidloom_task_control::ime_fixture::KeyStep,
        original_end_ns: u64,
    ) -> Result<(u64, u64), String> {
        use droidloom_denial_ipc::kernel_owner::monotonic_nanos;
        if task == 0 || task > i32::MAX as u64 {
            return Err("IME task exceeds the actual framework range".into());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "input channel lock poisoned")?;
        let result = (|| {
            Self::require_ime_epoch(&state, epoch)?;
            let mut first = 0;
            let mut last = 0;
            for edge in step.edges() {
                Self::require_ime_epoch(&state, epoch)?;
                let now = monotonic_nanos().map_err(|e| e.to_string())?;
                if now >= original_end_ns {
                    return Err("IME key exceeded its original deadline".into());
                }
                if first == 0 {
                    first = now;
                }
                let record = encode_key(
                    0,
                    task,
                    now,
                    if edge.pressed { 0 } else { 1 },
                    u32::from(edge.evdev),
                    0,
                    now,
                )
                .map_err(|e| e.to_string())?;
                self.send_record(&mut state, &record)?;
                last = now;
            }
            Self::require_ime_epoch(&state, epoch)?;
            if monotonic_nanos().map_err(|e| e.to_string())? >= original_end_ns {
                return Err("IME key bookend exceeded its original deadline".into());
            }
            Ok((first, last))
        })();
        if result.is_err() {
            // An unknown partial edge group is never replayed. Retiring this
            // actual channel also retires the adapter's per-channel key state.
            state.socket = None;
            state.caller = None;
            state.pointer_ids.clear();
        }
        result
    }

    pub(super) fn send(
        &self,
        route_serial: u64,
        android_display: u32,
        task: u64,
        scale_numerator: u32,
        scale_denominator: u32,
        timestamp_nanos: u64,
        event: InputEvent,
    ) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Android framework bridge state lock is poisoned".to_owned())?;
        let record = match event {
            InputEvent::Touch {
                action,
                pointer_id,
                x_fixed,
                y_fixed,
                pressure,
            } => {
                // Wayland reports surface-local logical coordinates. Android's
                // task bounds use the higher-resolution buffer coordinates, so
                // apply the exact scale advertised with the matching configure.
                let x_fixed = scale_fixed_coordinate(x_fixed, scale_numerator, scale_denominator)?;
                let y_fixed = scale_fixed_coordinate(y_fixed, scale_numerator, scale_denominator)?;
                let Some(route) =
                    state
                        .pointer_ids
                        .translate(android_display, pointer_id, task, action)?
                else {
                    return Ok(());
                };
                encode_touch(
                    android_display,
                    route.task,
                    timestamp_nanos,
                    action as u8,
                    route.android_id,
                    x_fixed,
                    y_fixed,
                    pressure,
                )
            }
            InputEvent::Key {
                action,
                keycode,
                repeat,
            } => encode_key(
                android_display,
                task,
                timestamp_nanos,
                action as u8,
                keycode,
                repeat,
                route_serial,
            ),
            InputEvent::Navigation { .. } => {
                return Err("navigation injection is not implemented yet".to_owned());
            }
        };
        let record = record.map_err(|error| error.to_string())?;
        self.send_record(&mut state, &record)
    }

    /// Ask Android to reflow one freeform task to Denial's content size.
    pub(super) fn send_task_bounds(
        &self,
        task: u64,
        android_display: u32,
        width: u32,
        height: u32,
        scale_numerator: u32,
        scale_denominator: u32,
    ) -> Result<(), String> {
        let record = encode_task_bounds(
            task,
            android_display,
            width,
            height,
            scale_numerator,
            scale_denominator,
        )
        .map_err(|error| error.to_string())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Android framework bridge state lock is poisoned".to_owned())?;
        self.send_record(&mut state, &record)
    }

    /// Mirror the host compositor's keyboard focus into Android's task model.
    pub(super) fn send_task_focus(&self, task: u64, focused: bool) -> Result<(), String> {
        let record = encode_task_focus(task, focused).map_err(|error| error.to_string())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Android framework bridge state lock is poisoned".to_owned())?;
        self.send_record(&mut state, &record)
    }

    /// Ask Android to finish and remove one host-closed task.
    pub(super) fn send_task_close(&self, task: u64) -> Result<(), String> {
        let record = encode_task_close(task).map_err(|error| error.to_string())?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "Android framework bridge state lock is poisoned".to_owned())?;
        self.send_record(&mut state, &record)
    }

    fn send_record(&self, state: &mut BridgeState, record: &[u8]) -> Result<(), String> {
        let result = (|| {
            let caller = state
                .caller
                .as_ref()
                .ok_or_else(|| "authenticated input caller is absent".to_owned())?;
            caller.revalidate().map_err(|e| e.to_string())?;
            state
                .socket
                .as_ref()
                .ok_or_else(|| "authenticated platform input channel is not attached".to_owned())?
                .send_record(record, &[])
                .map_err(|error| format!("send Android framework record: {error}"))?;
            caller.revalidate().map_err(|e| e.to_string())
        })();
        if result.is_err() {
            state.socket = None;
            state.caller = None;
            state.pointer_ids.clear();
        }
        result
    }
}

fn scale_fixed_coordinate(value: i32, numerator: u32, denominator: u32) -> Result<i32, String> {
    if numerator == 0 || denominator == 0 {
        return Err(format!(
            "invalid logical-to-buffer input scale {numerator}/{denominator}"
        ));
    }
    let product = i128::from(value) * i128::from(numerator);
    let half = i128::from(denominator / 2);
    let rounded = if product >= 0 {
        (product + half) / i128::from(denominator)
    } else {
        (product - half) / i128::from(denominator)
    };
    i32::try_from(rounded).map_err(|_| "scaled input coordinate overflowed".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractional_output_scale_maps_logical_input_to_android_pixels() {
        assert_eq!(scale_fixed_coordinate(240 << 16, 132, 120), Ok(264 << 16));
        assert_eq!(scale_fixed_coordinate(400 << 16, 3, 2), Ok(600 << 16));
    }

    #[test]
    fn opaque_host_touch_slots_are_mapped_to_android_ids() {
        let mut ids = PointerIds::default();
        assert_eq!(
            ids.translate(0, i32::MAX as u32, 29, TouchAction::Down),
            Ok(Some(PointerRoute {
                android_id: 0,
                task: 29
            }))
        );
        assert_eq!(
            ids.translate(0, i32::MAX as u32, 99, TouchAction::Motion),
            Ok(Some(PointerRoute {
                android_id: 0,
                task: 29
            }))
        );
        assert_eq!(
            ids.translate(0, i32::MAX as u32, 99, TouchAction::Up),
            Ok(Some(PointerRoute {
                android_id: 0,
                task: 29
            }))
        );
    }

    #[test]
    fn pointer_ids_are_scoped_to_android_display() {
        let mut ids = PointerIds::default();
        assert_eq!(
            ids.translate(0, 8, 29, TouchAction::Down)
                .unwrap()
                .unwrap()
                .android_id,
            0
        );
        assert_eq!(
            ids.translate(0, 9, 29, TouchAction::Down)
                .unwrap()
                .unwrap()
                .android_id,
            1
        );
        assert_eq!(
            ids.translate(4, 8, 29, TouchAction::Down)
                .unwrap()
                .unwrap()
                .android_id,
            0
        );
        assert_eq!(
            ids.translate(0, 8, 29, TouchAction::Up)
                .unwrap()
                .unwrap()
                .android_id,
            0
        );
        assert_eq!(
            ids.translate(0, 10, 29, TouchAction::Down)
                .unwrap()
                .unwrap()
                .android_id,
            0
        );
    }
}
