# R31 actual duplex: missing implementation and missing real peer capability

This is a read-only source review. Current `W/source` remains R31
`34f4dbe04326a196d903928c509b092adba80acd` plus the nine frozen, separately
reviewed R32 fixture/label files. No source, service, call, audio stream or
working owner was changed or started for this review.

## Finding

The current production Dialer case has no reachable `dialer.call` success
join. A real, non-silent local four-lane PCM observation can complete. It
does not provide independently observed far-end audio, and the family join
credits only `dialer.history`. Supplying a number or even completing a real
ordinary call cannot close this code gap.

The existing `complete_audio_accepted=false` protocol boundary is correct:
that protocol carries comparison data, not business authority. Flipping it
to true is not the fix; its validator deliberately rejects true. The missing
implementation is a separate original-owner duplex observation and the
same-call complete-data join which can consume it.

### Current production evidence

Five complete current files were read directly from `ai395` in one
`read_multiple_files` call; their original bytes and hashes are in
`CURRENT-SOURCE-MANIFEST.json` and `current/`. The two R31-modified originals
are `family_dialer_case.rs` (25,279 bytes,
`2ede9f3eb1f5a42fe719e1796e169b638bf033101226f0962e2d4e2f127cb6b0`)
and `native_application_ui_telephone.rs` (64,110 bytes,
`1034937d6981d0a4daac0e4fe1d1f2263a5e9f8a0893b18e0163670920cb9076`).
The actual current protocol, PCM collector and communication schema also
match the prior complete source copies. Full relevant production blocks
are retained in `PRODUCTION-BLOCKS.txt`; they are not test examples.

| Actual source boundary | Actual behavior | Consequence |
| --- | --- | --- |
| `family_dialer_case::run_telephone_ui`, 189–292 | One Dial, original Active, `capture_connected`, then immediate ordinary Hangup. There is no audio-verification operation between capture and Hangup. | No successful call path currently waits for or retains duplex evidence. |
| Same function, 237–260; `NativeTelephoneTrip::hangup_after_failure` | R31 preserves the non-Clone Active and the original failure. Only an eligible original Captured call with no prior Hangup attempt gets the one cleanup attempt. Even successful cleanup returns failure. | R31 is useful cleanup, not duplex acceptance. It must not promote Connected to Captured. |
| `DialerCaseObservation::guard_immutable`, 326–346 | Local completed gates are empty or exactly `dialer.ui`. | Local UI cannot independently grant a call gate. |
| `DialerCaseObservation::joined_history`, 348–392 | Actual same-subject history/data/permission joins can append `dialer.history`. It never appends `dialer.call`; the returned comparison explicitly leaves it pending. | This remains incomplete even with a real number and complete CallLog. |
| `native_phone_observation_protocol::Reply::from_observation` / `validate`, 503–538 | Constructor sets both business/audio flags false; validation rejects either true. | A decoded reply cannot manufacture accepted call/audio authority. Preserve this contract. |
| `call_pcm_observation::PcmObservation`, collector and `seal` | Four real lanes, original registration/window/call/epoch, private PCM bytes, hardware/graph capture/playback bounds, clearing of PCM on Drop. | These are useful live local facts. There is no remote/session challenge verifier in this object. |
| `native_communication_contract::TelephoneCallFixture`, 48–54 / 165–172 | Exactly schema, package and `recipient_e164`, with unknown fields rejected. | No peer identity, controlled endpoint interface, audio capability, or execution permission is supplied by this schema. |

The current collector has a **five-second admission/completion bound**, not
five seconds of accepted conversation. It retains roughly one second per
output lane plus the existing FIR input context; its source explicitly
bounds the four lane allocation to 320,432 bytes. The Main issues its one
arm at Active, with the end fixed from the original Active timestamp and
the original window. UI capture can outlast that observation. Re-arming
after an expensive UI capture would violate the present one-arm contract.

The complete prior current-source blocks for `physical_acceptance.rs` and
`family_observation.rs` were recovered from the original retained readback,
not fetched again or reconstructed. They remain in `PRIOR-CURRENT-FLOW.json`.
The final production expression at physical_acceptance 3144–3149 requires
all fixed cases, final Main, native store, every gate and every package.
Thus this missing call gate prevents a true final qualification; it is not
merely an explanatory report flag.

## What a real minimum implementation must do

The following are design boundaries and proposed type roles, **not existing
implemented evidence types**. A success branch is only meaningful when its
concrete far-end factory can actually construct the required live session.

1. **Prepare the actual peer before the sole Dial.** A source-defined
   concrete peer adapter must bind the selected recipient, independently
   controlled endpoint, authenticated live control/audio session and a
   finite operation budget. Missing permission, endpoint capability or
   readiness fails before Dial. A JSON `ready`, `audio_pass`, URL, saved
   recording, or token-shaped struct is not that constructor.
2. **Use the existing original call.** The original Main/window, MM owner,
   caller PIDFD, unique active Call ID, registration nonce, stream epoch,
   mute/transmit/flush gate and original end remain mandatory. Select the
   distinct duplex observation mode before Dial; its unique actual Active
   arm starts the bounded work. Existing local-only observation keeps its
   present meaning. Do not re-arm it or renew the original deadline.
3. **Verify content where real PCM is held.** Actual PCM stays in
   `droidloom-audio-output`, where `PcmLaneObservation::pcm()` exposes it
   internally and Drop clears it. The verifier must observe fresh causal
   content crossing each actual telephone direction and bind it to the
   real peer/session. The Main currently receives hashes, energy and
   hardware comparisons; it cannot derive this proof from those values.
   Keep PCM out of logs and ordinary fixture JSON.
4. **Distinguish real directions and physical claims.** An unchanged echo,
   prerecorded signal, silence, stream counters or a replayed remote
   response must fail. Fresh observations must be bound to both endpoints
   and the same call, with causal ordering rather than comparison of raw
   monotonic timestamps on different machines. If microphone/speaker
   acoustic traversal is required, the actual stimulus/observer must cross
   those physical boundaries. Direct modem-uplink injection does not prove
   the microphone; a speaker cursor alone does not prove human audibility.
5. **Collect after actual Captured, before ordinary Hangup.** The async
   audio work starts at the unique Active arm, while the original UI capture
   proceeds. After `capture_connected` returns, collect the same admitted
   duplex result before the existing `trip.hangup`. Retain the original
   non-Clone Active throughout. A failed audio operation uses R31's eligible
   one-time failure Hangup/Ended/return path inside the original `trip_end`,
   and retains the failure. A capture failure must not invent Captured.
6. **Join only retained real evidence.** A private, non-Deserialize,
   non-publicly-constructible duplex observation is created from the actual
   owned local session and actual owned peer session. Carry it through the
   existing Ended/Returned/permission/provider/dialer-data interval joins.
   Append `dialer.call` only after all those objects prove the same original
   subject, call, endpoint and interval. Failed or absent duplex evidence
   never supplies that gate. Keep the existing readonly Reply flags false.

The intended success path is therefore:

`real peer prepared → one Dial → same Active/one audio arm → actual Captured
→ sealed real two-direction content → one Hangup → same Ended/Returned
→ complete original permission and data join → dialer.call`.

This can use the existing original Phone/Main authenticated observation
channel for the local token's observation: authority comes from the held
original caller/Main/session, not from decoding a new success bit. It does
**not** supply a far-end adapter by itself. A remote process lifetime and its
actual capture/transmit owners still need an independently authenticated,
bounded connection under the concrete adapter.

## Minimum missing real input; no invented endpoint

The minimum input is a technical capability choice as well as a fixture:

- The actual user-controlled receiving endpoint and E.164 number, with
  explicit permission for the one bounded call and its chosen audio
  stimulus/observation. Neither the old fixture nor a source change grants
  that action permission.
- The actual endpoint platform/interface already available to answer that
  call, independently observe its received audio, return fresh audio over
  the same call, and stop within a bound. Its authenticated identity,
  original process/device lifetime and permitted control route must be
  known. A number alone is insufficient.
- The required physical claim (PCM/cellular directions and, if required,
  acoustic microphone/speaker traversal), so the stimulus, capture and
  comparison can be implemented against real device boundaries.

No such concrete endpoint interface or live peer capability was found in
the current schemas or reviewed owner modules. No available controlled peer
has been selected in this task. Choosing an arbitrary phone, host, network
echo URL, fake audio or human acknowledgement would invent the missing
capability. This is separate from the 22 application-account fixtures.

## Smallest source scope after the concrete interface is known

| Source area | Necessary actual change | Boundary retained |
| --- | --- | --- |
| `native_communication_contract.rs` | Closed description of the selected concrete peer operation/identity; missing scope remains non-authorizing. | No arbitrary command/path adapter and no success booleans. |
| `production_phone_observation_window.rs` + existing phone observation/PCM request modules | Select a distinct bounded duplex mode before the original Active arm and bind it to the actual live peer. | One arm, original caller/Main/Call/epoch/gate, original end. |
| `production_frontend_phone_pcm.rs`, `production_phone_pcm_host.rs`, `call_pcm_observation.rs` and actual call owner | Execute/retain content verification in the real PCM owner and join a real peer result. | Existing stream/clock/hardware constraints and private PCM disposal. |
| Concrete peer adapter, at its actual existing transport boundary | Real owner-backed Ready/capture/transmit/retirement implementation. | No mocked production provider or uninhabited success constructor. |
| `native_telephone_observation.rs`, `native_application_ui_telephone.rs`, `family_dialer_case.rs` | Carry the private actual duplex evidence through existing same-call lifecycle/data joins and append `dialer.call` only there. | Unique Dial, Captured eligibility, R31 failure cleanup, no uncertain-effect replay. |
| Existing generated source budget/MAC/publication inputs, only where actual new operations require it | Derive finite command/retention/time limits and the exact least permitted endpoint resources from that implementation before any owner is born. | No runtime deadline renewal, permissive network rule, or receipt bypass. |

### Six core files

The design does not require changing BootOwner, original Main admission,
production-commit identity or the qualified-owner/core-hash checks. All six
current R32 core pins remain unchanged in this review. In particular,
`native_working_contract::WorkingSchedule::selected_source` derives the
schedule from `native_store_current_budget::current()` and verifies the
selected unit limits; it is not a legitimate place to extend a live owner's
deadline. If the concrete adapter cannot fit the existing source-defined
case window, its finite budget must be derived and reviewed for the new
generation before birth. That is not permission to edit the current six
core files or bypass their comparisons.

### What can honestly be implemented now

The original R31 failure-cleanup gap was a concrete endpoint-independent
defect and is already implemented and tested. The current four-lane local
capture, non-silence/shape validation, hardware/frame chronology and one-arm
retirement paths are also real implementations. This review did not find a
missing local statement whose insertion alone creates true duplex proof.

A generic `Peer` trait with no real implementer, a private success type with
no real factory, or an unused challenge codec would leave the same
unreachable success path. Adding one and reporting the blocker closed would
be incorrect. The next production candidate therefore needs the concrete
peer capability/interface above. Once that choice is real, the listed
owner/PCM/join work can be implemented without waiting for unrelated account
logins or making any call during development. At that point it must become
an explicitly new source candidate with an expanded exact path list and
actual focused tests; the frozen nine-file R32 guards cannot admit it by
exception.

Required focused validation for that candidate includes missing peer/fixture
before Dial, same-call success with the actual private observing constructor,
stale/swapped/one-way/echo evidence rejection, original-deadline and single-arm
rejection, and Captured audio failure retaining the original error through
the sole eligible R31 cleanup. Counterexample tests may exercise pure
comparison logic but cannot manufacture a production owner or physical pass.

Actual qualification still requires the real authorized endpoint and real
device/audio observations. No call, sound, new test or source edit was made
by this review.
