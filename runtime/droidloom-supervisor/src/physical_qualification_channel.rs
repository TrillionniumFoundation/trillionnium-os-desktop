//! Owned physical qualification channel. It carries current execution facts,
//! never a saved report or a caller-supplied permission to qualify.
//!
//! The installed applications ELF owns both endpoints. The child still mints
//! Complete only inside its normal application factory; the parent retains a
//! different capture object, conditional on exact child exit and retirement.
use super::{BoundProcess, bounded_text, current_cgroup_parent, open_at, same_file};
use crate::control::application_probe::RuntimeEpoch;
use crate::main_custody::RuntimeMainCustody;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "physical_qualification_capture.rs"]
mod capture;
#[path = "working_qualification_preparation_channel.rs"]
mod preparation;
#[path = "physical_qualification_socket.rs"]
mod socket;
use super::application_leaf_unit::qualification::{ChildPeer, KernelProfile};
pub(crate) use capture::PreparationHistory;
pub(crate) use capture::capture_working_physical_run;
pub use capture::dispatch_fixed_production_entry;
pub use capture::{
    CapturedCompleteApplicationRun, capture_installed_physical_run, capture_prepared_working_run,
};
pub use preparation::{PreparedWorkingPlan, WorkingPreparationChannel, WorkingPreparationDocument};

#[path = "physical_qualification_budget.rs"]
pub mod budget;
pub use budget::{
    CASE_COUNT, FAMILY_CASE_COUNT, NATIVE_CASE_COUNT, NOFILE_LIMIT, PHOTO_CASE_COUNT,
    RETIREMENT_SECONDS, SERVICE_SECONDS, SETTINGS_CASE_COUNT, SUITE_SECONDS,
};
pub const SUMMARY_LIMIT: usize = 16 * 1024 * 1024;
pub const BINDING_LIMIT: usize = 128 * 1024;
pub(super) const EXE: &str = "/usr/bin/droidloom-applications";
pub(super) const TEMPLATE_NAME: &str = "droidloom-physical-qualification@.service";
pub(super) const TEMPLATE: &str =
    include_str!("../../../packaging/systemd/system/droidloom-physical-qualification@.service");

fn error(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}
pub(super) fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(super) fn digest_ok(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn monotonic_ns() -> io::Result<u64> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: time points to correctly sized writable timespec storage.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let time = unsafe { time.assume_init() };
    u64::try_from(i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec))
        .map_err(|_| error("monotonic time is outside its normal range"))
}
fn end_ns(end: Instant) -> io::Result<u64> {
    let clock = monotonic_ns()?;
    let remaining = end
        .checked_duration_since(Instant::now())
        .ok_or_else(|| error("original qualification deadline exhausted"))?;
    clock
        .checked_add(
            u64::try_from(remaining.as_nanos())
                .map_err(|_| error("qualification deadline overflow"))?,
        )
        .ok_or_else(|| error("qualification deadline overflow"))
}
pub(super) fn instant_until(ns: u64, ceiling: Instant) -> io::Result<Instant> {
    let instant = Instant::now();
    let now = monotonic_ns()?;
    let remaining = ns
        .checked_sub(now)
        .filter(|v| *v > 0)
        .ok_or_else(|| error("original monotonic qualification deadline exhausted"))?;
    instant
        .checked_add(Duration::from_nanos(remaining))
        .map(|end| end.min(ceiling))
        .ok_or_else(|| error("qualification instant overflow"))
}
pub(super) fn plan_path(digest: &str) -> io::Result<PathBuf> {
    if !digest_ok(digest) {
        return Err(error("exact physical plan digest required"));
    }
    Ok(PathBuf::from(format!(
        "/var/lib/droidloom-qualification/physical-{digest}/PLAN.json"
    )))
}
pub(super) fn unit_name(digest: &str) -> io::Result<String> {
    plan_path(digest)?;
    Ok(format!("droidloom-physical-qualification@{digest}.service"))
}
pub(super) fn parent_argv(digest: &str) -> Vec<String> {
    vec![
        EXE.into(),
        "--owned-physical-plan-sha256".into(),
        digest.into(),
    ]
}
pub(super) fn child_argv(digest: &str) -> io::Result<Vec<String>> {
    Ok(vec![
        EXE.into(),
        "--physical-application-plan".into(),
        plan_path(digest)?.to_string_lossy().into_owned(),
        "--expect-physical-plan-sha256".into(),
        digest.into(),
    ])
}

/// Source-owned case order. This is not parsed from an external action string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QualificationCase {
    CalendarCore,
    CalendarReminder,
    CameraPhoto,
    ContactsSearch,
    ClockTimerPair,
    ClockAlarm,
    DocumentsSaf,
    DocumentsSearchSort,
    GalleryRotation,
    GalleryVideo,
    GallerySeek,
    GalleryAlbum,
    SettingsSupportedPages,
    IhgLondon,
    FamilyHyatt,
    FamilyMobileTicket,
    FamilyAmazon,
    FamilyDialer,
    FamilyMessaging,
    FamilyQuickSearch,
    FamilyBestBuy,
    FamilyNational,
    FamilyGoogleServices,
    FamilyHertz,
    FamilyHilton,
    FamilyJingdong,
    FamilyBeike,
    FamilyMarriott,
    FamilyAirChina,
    FamilyChinaEastern,
    FamilyMeituan,
    FamilyDidi,
    FamilyDouyin,
    FamilySzzc,
    FamilyTaobao,
    FamilyWeChat,
    FamilyUnited,
    FamilyPinduoduo,
    FamilyZhubajie,
    FamilyStreetEasy,
    FamilyCtrip,
    FamilyAna,
    FamilyFcitx,
    FamilyFirefox,
    FamilyBilibili,
    FamilyFeishu,
    FamilyToutiao,
    // Supplementary native cases follow all thirty-three Family cases.
    CameraPhotoCaptureReopen,
    SettingsPermissionInterfaces,
}
impl QualificationCase {
    pub(super) fn ordinal(self) -> u8 {
        self as u8
    }
    pub(super) fn from_ordinal(value: u8) -> io::Result<Self> {
        const ALL: [QualificationCase; CASE_COUNT] = [
            QualificationCase::CalendarCore,
            QualificationCase::CalendarReminder,
            QualificationCase::CameraPhoto,
            QualificationCase::ContactsSearch,
            QualificationCase::ClockTimerPair,
            QualificationCase::ClockAlarm,
            QualificationCase::DocumentsSaf,
            QualificationCase::DocumentsSearchSort,
            QualificationCase::GalleryRotation,
            QualificationCase::GalleryVideo,
            QualificationCase::GallerySeek,
            QualificationCase::GalleryAlbum,
            QualificationCase::SettingsSupportedPages,
            QualificationCase::IhgLondon,
            QualificationCase::FamilyHyatt,
            QualificationCase::FamilyMobileTicket,
            QualificationCase::FamilyAmazon,
            QualificationCase::FamilyDialer,
            QualificationCase::FamilyMessaging,
            QualificationCase::FamilyQuickSearch,
            QualificationCase::FamilyBestBuy,
            QualificationCase::FamilyNational,
            QualificationCase::FamilyGoogleServices,
            QualificationCase::FamilyHertz,
            QualificationCase::FamilyHilton,
            QualificationCase::FamilyJingdong,
            QualificationCase::FamilyBeike,
            QualificationCase::FamilyMarriott,
            QualificationCase::FamilyAirChina,
            QualificationCase::FamilyChinaEastern,
            QualificationCase::FamilyMeituan,
            QualificationCase::FamilyDidi,
            QualificationCase::FamilyDouyin,
            QualificationCase::FamilySzzc,
            QualificationCase::FamilyTaobao,
            QualificationCase::FamilyWeChat,
            QualificationCase::FamilyUnited,
            QualificationCase::FamilyPinduoduo,
            QualificationCase::FamilyZhubajie,
            QualificationCase::FamilyStreetEasy,
            QualificationCase::FamilyCtrip,
            QualificationCase::FamilyAna,
            QualificationCase::FamilyFcitx,
            QualificationCase::FamilyFirefox,
            QualificationCase::FamilyBilibili,
            QualificationCase::FamilyFeishu,
            QualificationCase::FamilyToutiao,
            QualificationCase::CameraPhotoCaptureReopen,
            QualificationCase::SettingsPermissionInterfaces,
        ];
        ALL.get(value as usize)
            .copied()
            .ok_or_else(|| error("unknown qualification case"))
    }
    /// Complete original case budget; resource acknowledgements consume this window.
    pub fn window_seconds(self) -> u64 {
        if self == Self::CameraPhotoCaptureReopen {
            budget::CAMERA_PHOTO_CASE_SECONDS
        } else if self == Self::SettingsPermissionInterfaces {
            budget::SETTINGS_PERMISSION_CASE_SECONDS
        } else if self == Self::FamilyCtrip {
            budget::CTRIP_CASE_SECONDS
        } else if matches!(
            self,
            Self::FamilyHyatt
                | Self::FamilyMobileTicket
                | Self::FamilyNational
                | Self::FamilyHertz
                | Self::FamilyHilton
                | Self::FamilyMarriott
                | Self::FamilyAirChina
                | Self::FamilyChinaEastern
                | Self::FamilySzzc
                | Self::FamilyUnited
                | Self::FamilyAna
        ) {
            budget::TRAVEL_CASE_SECONDS
        } else if self == Self::FamilyFeishu {
            budget::COLLABORATION_CASE_SECONDS
        } else if self == Self::FamilyToutiao {
            budget::NEWS_CASE_SECONDS
        } else if matches!(self, Self::FamilyBeike | Self::FamilyStreetEasy) {
            budget::HOUSING_CASE_SECONDS
        } else if self == Self::FamilyZhubajie {
            budget::SERVICES_CASE_SECONDS
        } else if self == Self::FamilyFirefox {
            budget::BROWSER_CASE_SECONDS
        } else if self == Self::FamilyDialer {
            budget::DIALER_CASE_SECONDS
        } else if self == Self::FamilyMeituan {
            budget::DELIVERY_START_CASE_SECONDS
        } else if self==Self::FamilyFcitx {
            budget::IME_CASE_SECONDS
        } else if self == Self::FamilyBilibili {
            budget::VIDEO_SEARCH_CASE_SECONDS
        } else if matches!(
            self,
            Self::FamilyAmazon
                | Self::FamilyBestBuy
                | Self::FamilyJingdong
                | Self::FamilyTaobao
                | Self::FamilyPinduoduo
        ) {
            budget::RETAIL_CASE_SECONDS
        } else {
            budget::NATIVE_CASE_WINDOWS
                .get(self as usize)
                .copied()
                .unwrap_or(budget::FAMILY_CASE_SECONDS)
        }
    }
    /// Only these compiled selected packages have a family case. No caller
    /// ordinal, profile, command, or budget is admitted through this lookup.
    pub fn for_family(package: &str) -> io::Result<Self> {
        match package {
            "com.Hyatt.hyt" => Ok(Self::FamilyHyatt),
            "com.MobileTicket" => Ok(Self::FamilyMobileTicket),
            "com.amazon.mShop.android.shopping" => Ok(Self::FamilyAmazon),
            "com.android.dialer" => Ok(Self::FamilyDialer),
            "com.android.messaging" => Ok(Self::FamilyMessaging),
            "com.android.quicksearchbox" => Ok(Self::FamilyQuickSearch),
            "com.bestbuy.android" => Ok(Self::FamilyBestBuy),
            "com.ehi.national.mobile" => Ok(Self::FamilyNational),
            "com.google.android.gms" => Ok(Self::FamilyGoogleServices),
            "com.hertz.android.digital" => Ok(Self::FamilyHertz),
            "com.hilton.android.hhonors" => Ok(Self::FamilyHilton),
            "com.jingdong.app.mall" => Ok(Self::FamilyJingdong),
            "com.lianjia.beike" => Ok(Self::FamilyBeike),
            "com.marriott.mrt" => Ok(Self::FamilyMarriott),
            "com.rytong.airchina" => Ok(Self::FamilyAirChina),
            "com.rytong.ceair" => Ok(Self::FamilyChinaEastern),
            "com.sankuai.meituan.takeoutnew" => Ok(Self::FamilyMeituan),
            "com.sdu.didi.psnger" => Ok(Self::FamilyDidi),
            "com.ss.android.ugc.aweme" => Ok(Self::FamilyDouyin),
            "com.szzc" => Ok(Self::FamilySzzc),
            "com.taobao.taobao" => Ok(Self::FamilyTaobao),
            "com.tencent.mm" => Ok(Self::FamilyWeChat),
            "com.united.mobile.android" => Ok(Self::FamilyUnited),
            "com.xunmeng.pinduoduo" => Ok(Self::FamilyPinduoduo),
            "com.zhubajie.client" => Ok(Self::FamilyZhubajie),
            "com.zillow.android.streeteasy" => Ok(Self::FamilyStreetEasy),
            "ctrip.android.view" => Ok(Self::FamilyCtrip),
            "jp.co.ana.android.tabidachi" => Ok(Self::FamilyAna),
            "org.fcitx.fcitx5.android" => Ok(Self::FamilyFcitx),
            "org.mozilla.firefox" => Ok(Self::FamilyFirefox),
            "tv.danmaku.bili" => Ok(Self::FamilyBilibili),
            "com.ss.android.lark" => Ok(Self::FamilyFeishu),
            "com.ss.android.article.news" => Ok(Self::FamilyToutiao),
            _ => Err(error("package has no compiled physical family case")),
        }
    }
    pub(super) fn package(self) -> &'static str {
        match self {
            Self::CalendarCore => "com.android.calendar",
            Self::CalendarReminder => "com.android.calendar",
            Self::CameraPhoto | Self::CameraPhotoCaptureReopen => "com.android.camera2",
            Self::ContactsSearch => "com.android.contacts",
            Self::ClockTimerPair => "com.android.deskclock",
            Self::ClockAlarm => "com.android.deskclock",
            Self::DocumentsSaf => "com.android.documentsui",
            Self::DocumentsSearchSort => "com.android.documentsui",
            Self::GalleryRotation => "com.android.gallery3d",
            Self::GalleryVideo => "com.android.gallery3d",
            Self::GallerySeek => "com.android.gallery3d",
            Self::GalleryAlbum => "com.android.gallery3d",
            Self::SettingsSupportedPages | Self::SettingsPermissionInterfaces => {
                "com.android.settings"
            }
            Self::IhgLondon => "com.ihg.apps.android",
            Self::FamilyHyatt => "com.Hyatt.hyt",
            Self::FamilyMobileTicket => "com.MobileTicket",
            Self::FamilyAmazon => "com.amazon.mShop.android.shopping",
            Self::FamilyDialer => "com.android.dialer",
            Self::FamilyMessaging => "com.android.messaging",
            Self::FamilyQuickSearch => "com.android.quicksearchbox",
            Self::FamilyBestBuy => "com.bestbuy.android",
            Self::FamilyNational => "com.ehi.national.mobile",
            Self::FamilyGoogleServices => "com.google.android.gms",
            Self::FamilyHertz => "com.hertz.android.digital",
            Self::FamilyHilton => "com.hilton.android.hhonors",
            Self::FamilyJingdong => "com.jingdong.app.mall",
            Self::FamilyBeike => "com.lianjia.beike",
            Self::FamilyMarriott => "com.marriott.mrt",
            Self::FamilyAirChina => "com.rytong.airchina",
            Self::FamilyChinaEastern => "com.rytong.ceair",
            Self::FamilyMeituan => "com.sankuai.meituan.takeoutnew",
            Self::FamilyDidi => "com.sdu.didi.psnger",
            Self::FamilyDouyin => "com.ss.android.ugc.aweme",
            Self::FamilySzzc => "com.szzc",
            Self::FamilyTaobao => "com.taobao.taobao",
            Self::FamilyWeChat => "com.tencent.mm",
            Self::FamilyUnited => "com.united.mobile.android",
            Self::FamilyPinduoduo => "com.xunmeng.pinduoduo",
            Self::FamilyZhubajie => "com.zhubajie.client",
            Self::FamilyStreetEasy => "com.zillow.android.streeteasy",
            Self::FamilyCtrip => "ctrip.android.view",
            Self::FamilyAna => "jp.co.ana.android.tabidachi",
            Self::FamilyFcitx => "org.fcitx.fcitx5.android",
            Self::FamilyFirefox => "org.mozilla.firefox",
            Self::FamilyBilibili => "tv.danmaku.bili",
            Self::FamilyFeishu => "com.ss.android.lark",
            Self::FamilyToutiao => "com.ss.android.article.news",
        }
    }
    pub(super) fn native_route(self) -> Option<&'static str> {
        match self {
            Self::CalendarCore => Some("calendar_core"),
            Self::CalendarReminder => Some("calendar_reminder"),
            Self::CameraPhoto => Some("camera_photo"),
            Self::ContactsSearch => Some("contacts_search"),
            Self::ClockTimerPair => Some("clock_timer_pair"),
            Self::ClockAlarm => Some("clock_alarm"),
            Self::DocumentsSaf => Some("documents_saf"),
            Self::DocumentsSearchSort => Some("documents_search_sort"),
            Self::GalleryRotation => Some("gallery_rotation"),
            Self::GalleryVideo => Some("gallery_video"),
            Self::GallerySeek => Some("gallery_seek"),
            Self::GalleryAlbum => Some("gallery_album"),
            Self::SettingsSupportedPages => Some("settings_supported_pages"),
            Self::IhgLondon => Some("ihg_london"),
            _ => None,
        }
    }
    pub(super) fn profile(self) -> KernelProfile {
        if self == Self::CalendarReminder {
            KernelProfile::Calendar
        } else {
            KernelProfile::Standard
        }
    }
}

fn f9(file: &File) -> io::Result<[u64; 9]> {
    let m = file.metadata()?;
    let ns = |s: i64, n: i64| {
        u64::try_from(i128::from(s) * 1_000_000_000 + i128::from(n))
            .map_err(|_| error("negative qualification input timestamp"))
    };
    Ok([
        m.dev(),
        m.ino(),
        m.mode() as u64,
        m.uid() as u64,
        m.gid() as u64,
        m.nlink(),
        m.len(),
        ns(m.mtime(), m.mtime_nsec())?,
        ns(m.ctime(), m.ctime_nsec())?,
    ])
}

pub(super) struct Plan {
    pub path: PathBuf,
    pub file: File,
    pub pin: [u64; 9],
    pub digest: String,
    parents: Vec<(PathBuf, File, [u64; 9])>,
}
impl Plan {
    pub fn open(digest: &str) -> io::Result<Self> {
        let path = plan_path(digest)?;
        if path.canonicalize()? != path {
            return Err(error("physical plan path has an alias"));
        }
        let mut parents = Vec::new();
        for p in path
            .parent()
            .ok_or_else(|| error("physical plan parent absent"))?
            .ancestors()
        {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(p)?;
            let pin = f9(&file)?;
            if pin[3..5] != [0, 0]
                || pin[2] & 0o022 != 0
                || (Some(p) == path.parent() && pin[2] & 0o7777 != 0o700)
            {
                return Err(error("root protected physical stage parent required"));
            }
            parents.push((p.into(), file, pin));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let pin = f9(&file)?;
        if pin[2] != u64::from(libc::S_IFREG | 0o400)
            || pin[3..6] != [0, 0, 1]
            || pin[6] == 0
            || pin[6] > 4 * 1024 * 1024
        {
            return Err(error("root immutable regular physical plan required"));
        }
        let result = Self {
            path,
            file,
            pin,
            digest: digest.into(),
            parents,
        };
        result.guard()?;
        Ok(result)
    }
    pub fn bytes(&self) -> io::Result<Vec<u8>> {
        let mut raw = vec![0; self.pin[6] as usize];
        self.file.read_exact_at(&mut raw, 0)?;
        if self.file.read_at(&mut [0; 1], self.pin[6])? != 0 || sha(&raw) != self.digest {
            return Err(error("actual whole physical plan differs"));
        }
        Ok(raw)
    }
    pub fn guard(&self) -> io::Result<()> {
        for (p, file, pin) in &self.parents {
            let named = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(p)?;
            if f9(file)?[..5] != pin[..5] || f9(&named)?[..5] != pin[..5] {
                return Err(error("held physical stage parent changed"));
            }
        }
        let named = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)?;
        if f9(&self.file)? != self.pin || f9(&named)? != self.pin {
            return Err(error("held physical plan changed"));
        }
        self.bytes()?;
        if f9(&self.file)? != self.pin || f9(&named)? != self.pin {
            return Err(error("physical plan changed during whole read"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Hello {
    pub plan_bytes: u64,
    pub plan_sha256: String,
    pub epoch: RuntimeEpoch,
    pub suite_seconds: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CompleteHeader {
    pub summary_bytes: u64,
    pub summary_sha256: String,
    pub binding_bytes: u64,
    pub binding_sha256: String,
    pub selected_applications: u32,
    pub required_gates: u32,
}

/// The child-side private connection. It cannot be made from a saved receipt.
pub struct ChildChannel {
    socket: Option<socket::Socket>,
    peer: ChildPeer,
    plan: Plan,
    epoch: RuntimeEpoch,
    end: Instant,
    wire_end: u64,
    next_case: u8,
    sequence: u32,
    complete: bool,
}
impl ChildChannel {
    /// Called only by the normal physical factory after it reads its whole plan.
    pub fn acquire(
        path: &Path,
        bytes: u64,
        digest: &str,
        epoch: &RuntimeEpoch,
        original_end: Instant,
    ) -> io::Result<Self> {
        let plan = Plan::open(digest)?;
        if path != plan.path || bytes != plan.pin[6] {
            return Err(error(
                "child physical plan is not the exact parent-selected input",
            ));
        }
        let peer = ChildPeer::capture(digest)?;
        let socket = socket::Socket::inherited()?;
        let wire_end = end_ns(original_end)?;
        let hello = Hello {
            plan_bytes: bytes,
            plan_sha256: digest.into(),
            epoch: epoch.clone(),
            suite_seconds: SUITE_SECONDS,
        };
        let mut result = Self {
            socket: Some(socket),
            peer,
            plan,
            epoch: epoch.clone(),
            end: original_end,
            wire_end,
            next_case: 0,
            sequence: 0,
            complete: false,
        };
        let ack = result.exchange(1, 255, wire_end, serde_json::to_vec(&hello)?, original_end)?;
        if ack.end_ns > wire_end {
            return Err(error("parent attempted to extend the suite window"));
        }
        result.wire_end = ack.end_ns;
        result.end = instant_until(ack.end_ns, original_end)?;
        Ok(result)
    }
    pub fn deadline(&self) -> Instant {
        self.end
    }
    fn exchange(
        &mut self,
        kind: u8,
        case: u8,
        wire_end: u64,
        payload: Vec<u8>,
        end: Instant,
    ) -> io::Result<socket::Packet> {
        self.peer.guard()?;
        self.plan.guard()?;
        if self.complete || end > self.end {
            return Err(error("qualification channel is closed or extended"));
        }
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| error("qualification channel was cancelled"))?;
        let packet = socket::Packet {
            sequence: self.sequence,
            kind,
            case,
            end_ns: wire_end,
            payload,
        };
        socket.send(&packet, end)?;
        let ack = socket.receive(self.peer.parent_pid(), end)?;
        ack.require_sequence(self.sequence)?;
        if ack.kind != 5 || ack.case != case || !ack.payload.is_empty() {
            self.socket.take();
            return Err(error(
                "qualification acknowledgement differs from this exact request",
            ));
        }
        self.peer.guard()?;
        self.plan.guard()?;
        if Instant::now() >= end {
            return Err(error(
                "qualification acknowledgement exceeded original deadline",
            ));
        }
        self.sequence += 1;
        Ok(ack)
    }
    /// Begin exactly the next compiled case after the original case_end exists.
    pub fn begin_case(
        &mut self,
        case: QualificationCase,
        case_end: Instant,
    ) -> io::Result<CaseGuard<'_>> {
        if case.ordinal() != self.next_case
            || case_end > self.end
            || case_end
                .checked_duration_since(Instant::now())
                .is_none_or(|d| d > Duration::from_secs(case.window_seconds()))
        {
            return Err(error("qualification case order or original window differs"));
        }
        let wire = end_ns(case_end)?.min(self.wire_end);
        let ack = self.exchange(2, case.ordinal(), wire, Vec::new(), case_end)?;
        if ack.end_ns != wire {
            return Err(error("case resource ACK changed its original deadline"));
        }
        Ok(CaseGuard {
            channel: self,
            case,
            end: case_end,
            wire_end: wire,
            finished: false,
        })
    }
    /// The caller retains its actual Complete/source/results until this ACK.
    /// This method never reconstructs Complete from the serialized comparison.
    pub fn complete(
        &mut self,
        summary: &[u8],
        binding: &RuntimeMainCustody,
        end: Instant,
    ) -> io::Result<()> {
        if self.next_case as usize != CASE_COUNT
            || summary.is_empty()
            || summary.len() > SUMMARY_LIMIT
            || end > self.end
            || binding.epoch != self.epoch
        {
            return Err(error(
                "complete qualification requires all exact case boundaries and same Main",
            ));
        }
        binding.validate(&self.epoch).map_err(|e| error(&e))?;
        let body = serde_json::to_vec(binding)?;
        if body.len() > BINDING_LIMIT {
            return Err(error("complete Main comparison body exceeds bound"));
        }
        let header = CompleteHeader {
            summary_bytes: summary.len() as u64,
            summary_sha256: sha(summary),
            binding_bytes: body.len() as u64,
            binding_sha256: sha(&body),
            selected_applications: 41,
            required_gates: 401,
        };
        let mut payload = serde_json::to_vec(&header)?;
        payload.push(b'\n');
        payload.extend_from_slice(&body);
        let ack = self.exchange(4, 255, self.wire_end, payload, end)?;
        if ack.end_ns != self.wire_end {
            return Err(error("Complete ACK changed the suite deadline"));
        }
        self.complete = true;
        self.socket.take();
        Ok(())
    }
}

/// Drop cancels the private connection. It never fabricates a completed case.
pub struct CaseGuard<'a> {
    channel: &'a mut ChildChannel,
    case: QualificationCase,
    end: Instant,
    wire_end: u64,
    finished: bool,
}
impl CaseGuard<'_> {
    /// Call only after consuming the original case's successful historical seal.
    pub fn finish_after_history(mut self, original_case_end: Instant) -> io::Result<()> {
        if original_case_end != self.end {
            return Err(error("case end cannot be replaced"));
        }
        let ack =
            self.channel
                .exchange(3, self.case.ordinal(), self.wire_end, Vec::new(), self.end)?;
        if ack.end_ns != self.wire_end {
            return Err(error("case retirement ACK changed its end"));
        }
        self.channel.next_case += 1;
        self.finished = true;
        Ok(())
    }
}
impl Drop for CaseGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.channel.socket.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_case_order_and_window_preserve_all_original_budgets() {
        let mut total = 0;
        for n in 0..14 {
            let c = QualificationCase::from_ordinal(n).unwrap();
            assert_eq!(c.ordinal(), n);
            total += c.window_seconds();
            assert_eq!(
                c.profile(),
                if n == 1 {
                    KernelProfile::Calendar
                } else {
                    KernelProfile::Standard
                }
            );
        }
        // Six real late-born helper intervals each consume 1,707 seconds.
        assert_eq!(total, 33_200 + 6 * 1_707);
        assert_eq!(total, 43_442);
        assert_eq!(total, budget::NATIVE_SECONDS);
        assert_eq!(
            total
                + budget::FAMILY_SECONDS
                + budget::CAMERA_PHOTO_CASE_SECONDS
                + budget::SETTINGS_PERMISSION_CASE_SECONDS
                + 140
                + 120,
            SUITE_SECONDS
        );
        assert_eq!(SUITE_SECONDS, 717_694);
        assert_eq!(budget::TRAVEL_CASE_COUNT, 11);
        assert_eq!(budget::CTRIP_CASE_COUNT, 1);
        assert_eq!(budget::TRAVEL_ADDITIONAL_SECONDS, 18_330);
        assert_eq!(budget::CTRIP_ADDITIONAL_SECONDS, 41_610);
        assert_eq!(QualificationCase::FamilyUnited.window_seconds(), 25_490);
        assert_eq!(QualificationCase::FamilyCtrip.window_seconds(), 48_770);
        assert_eq!(CASE_COUNT, 49);
        assert_eq!(budget::RETAIL_CASE_COUNT, 5);
        assert_eq!(budget::RETAIL_ADDITIONAL_SECONDS, 8_090);
        assert_eq!(budget::COLLABORATION_CASE_COUNT, 1);
        assert_eq!(budget::COLLABORATION_ADDITIONAL_SECONDS, 15_620);
        assert_eq!(QualificationCase::FamilyFeishu.window_seconds(), 22_780);
        assert_eq!(budget::NEWS_CASE_COUNT, 1);
        assert_eq!(budget::NEWS_ADDITIONAL_SECONDS, 27_460);
        assert_eq!(QualificationCase::FamilyToutiao.window_seconds(), 34_620);
        assert_eq!(budget::BROWSER_CASE_COUNT, 1);
        assert_eq!(budget::BROWSER_ADDITIONAL_SECONDS, 34_835);
        assert_eq!(QualificationCase::FamilyFirefox.window_seconds(), 41_995);
        assert_eq!(budget::DIALER_CASE_COUNT, 1);
        assert_eq!(budget::DIALER_ADDITIONAL_SECONDS, 19_155);
        assert_eq!(QualificationCase::FamilyDialer.window_seconds(), 26_315);
        assert_eq!(budget::DELIVERY_START_CASE_COUNT, 1);
        assert_eq!(budget::DELIVERY_START_ADDITIONAL_SECONDS, 4_925);
        assert_eq!(QualificationCase::FamilyMeituan.window_seconds(), 12_085);
        assert_eq!(budget::VIDEO_SEARCH_CASE_COUNT, 1);
        assert_eq!(budget::VIDEO_SEARCH_ADDITIONAL_SECONDS, 3_955);
        assert_eq!(QualificationCase::FamilyBilibili.window_seconds(), 11_115);
        assert_eq!(budget::SERVICES_CASE_COUNT, 1);
        assert_eq!(budget::SERVICES_ADDITIONAL_SECONDS, 4_925);
        assert_eq!(QualificationCase::FamilyZhubajie.window_seconds(), 12_085);
        assert_eq!(budget::HOUSING_CASE_COUNT, 2);
        assert_eq!(budget::HOUSING_ADDITIONAL_SECONDS, 12_170);
        assert_eq!(QualificationCase::FamilyBeike.window_seconds(), 19_330);
        assert_eq!(QualificationCase::FamilyStreetEasy.window_seconds(), 19_330);
        assert_eq!(QualificationCase::FamilyAmazon.window_seconds(), 15_250);
        assert_eq!(QualificationCase::FamilyQuickSearch.window_seconds(), 7_160);
        assert_eq!(SETTINGS_CASE_COUNT, 1);
        assert_eq!(PHOTO_CASE_COUNT, 1);
        assert_eq!(QualificationCase::CameraPhoto.ordinal(), 2);
        assert_eq!(QualificationCase::CameraPhoto.window_seconds(), 1_810);
        assert_eq!(QualificationCase::FamilyBilibili.ordinal(), 44);
        let photo = QualificationCase::from_ordinal(47).unwrap();
        assert_eq!(photo, QualificationCase::CameraPhotoCaptureReopen);
        assert_eq!(photo.package(), "com.android.camera2");
        assert_eq!(photo.window_seconds(), 250 + 4_935);
        assert_eq!(photo.profile(), KernelProfile::Standard);
        assert!(photo.native_route().is_none());
        assert!(QualificationCase::for_family(photo.package()).is_err());
        let settings = QualificationCase::from_ordinal(48).unwrap();
        assert_eq!(settings, QualificationCase::SettingsPermissionInterfaces);
        assert_eq!(settings.package(), "com.android.settings");
        assert_eq!(settings.window_seconds(), 250 + 6_050);
        assert_eq!(settings.profile(), KernelProfile::Standard);
        assert!(settings.native_route().is_none());
        assert!(QualificationCase::for_family(settings.package()).is_err());
        assert!(QualificationCase::from_ordinal(CASE_COUNT as u8).is_err());
        assert!(plan_path("../caller").is_err());
    }
    #[test]
    fn physical_family_channel_rejects_foreign_native_and_reordered_cases() {
        let mut selected = std::collections::BTreeSet::new();
        for ordinal in NATIVE_CASE_COUNT..NATIVE_CASE_COUNT + FAMILY_CASE_COUNT {
            let case = QualificationCase::from_ordinal(ordinal as u8).unwrap();
            assert_eq!(case.ordinal() as usize, ordinal);
            assert_eq!(QualificationCase::for_family(case.package()).unwrap(), case);
            assert!(case.native_route().is_none());
            assert_eq!(
                case.window_seconds(),
                if matches!(
                    case,
                    QualificationCase::FamilyAmazon
                        | QualificationCase::FamilyBestBuy
                        | QualificationCase::FamilyJingdong
                        | QualificationCase::FamilyTaobao
                        | QualificationCase::FamilyPinduoduo
                ) {
                    15_250
                } else if case == QualificationCase::FamilyCtrip {
                    48_770
                } else if matches!(
                    case,
                    QualificationCase::FamilyHyatt
                        | QualificationCase::FamilyMobileTicket
                        | QualificationCase::FamilyNational
                        | QualificationCase::FamilyHertz
                        | QualificationCase::FamilyHilton
                        | QualificationCase::FamilyMarriott
                        | QualificationCase::FamilyAirChina
                        | QualificationCase::FamilyChinaEastern
                        | QualificationCase::FamilySzzc
                        | QualificationCase::FamilyUnited
                        | QualificationCase::FamilyAna
                ) {
                    25_490
                } else if case == QualificationCase::FamilyFcitx {
                    14_482
                } else if case == QualificationCase::FamilyFeishu {
                    22_780
                } else if case == QualificationCase::FamilyToutiao {
                    34_620
                } else if matches!(
                    case,
                    QualificationCase::FamilyBeike | QualificationCase::FamilyStreetEasy
                ) {
                    19_330
                } else if case == QualificationCase::FamilyZhubajie {
                    12_085
                } else if case == QualificationCase::FamilyFirefox {
                    41_995
                } else if case == QualificationCase::FamilyDialer {
                    26_315
                } else if case == QualificationCase::FamilyMeituan {
                    12_085
                } else if case == QualificationCase::FamilyBilibili {
                    11_115
                } else {
                    7_160
                }
            );
            assert_eq!(case.profile(), KernelProfile::Standard);
            assert!(selected.insert(case.package()));
        }
        assert_eq!(selected.len(), FAMILY_CASE_COUNT);
        for ordinal in 0..NATIVE_CASE_COUNT {
            let case = QualificationCase::from_ordinal(ordinal as u8).unwrap();
            assert!(QualificationCase::for_family(case.package()).is_err());
            assert!(case.native_route().is_some());
        }
        for package in [
            "",
            "../caller",
            "com.android.permissioncontroller",
            "org.droidloom.qa.editorcontract",
            "com.Hyatt.hyt ",
            "com.hyatt.hyt",
            "caller.package",
        ] {
            assert!(QualificationCase::for_family(package).is_err(), "{package}");
        }
        assert_eq!(QualificationCase::FamilyHyatt.ordinal(), 14);
        assert_eq!(QualificationCase::FamilyBilibili.ordinal(), 44);
        assert_eq!(QualificationCase::FamilyFeishu.ordinal(), 45);
        assert_eq!(QualificationCase::FamilyToutiao.ordinal(), 46);
    }

    #[test]
    fn physical_family_template_and_shared_budget_preserve_the_fixed_owner_bounds() {
        let lines: std::collections::BTreeSet<_> = TEMPLATE.lines().collect();
        for line in [
            format!("RuntimeMaxSec={}s", SERVICE_SECONDS),
            format!("TimeoutStopSec={}s", RETIREMENT_SECONDS),
            format!("LimitNOFILE={NOFILE_LIMIT}"),
        ] {
            assert!(lines.contains(line.as_str()), "{line}");
        }
        assert_eq!(NOFILE_LIMIT, 262_144);
        assert_eq!(SERVICE_SECONDS, 717_874);
        assert!(lines.contains("MemoryMax=2147483648"));
        assert!(lines.contains("MemorySwapMax=0"));
        assert!(lines.contains("CPUQuota=200%"));
        assert!(lines.contains("TasksMax=64"));
    }

    #[test]
    fn ime_material_and_retained_case_fit_the_existing_case_cap() {
        use super::budget::resources::{
            CASE_AUX_DESCRIPTORS, IME_AUX_DESCRIPTORS, IME_FIXED_MATERIAL_DESCRIPTORS,
            REVIEWED_FAMILY_AUX_DESCRIPTORS,
        };
        use crate::prebuilt_native_helpers::{HelperKind, MEMBERS};
        let kind = HelperKind::Ime;
        let members: Vec<_> = MEMBERS.iter().filter(|member| member.kind == kind).collect();
        let mut inner = std::collections::BTreeSet::new();
        for member in &members {
            let parts: Vec<_> = member.relative.split('/').collect();
            for end in 1..parts.len() {
                inner.insert(parts[..end].join("/"));
            }
        }
        let actual = 1 + kind.root().trim_start_matches('/').split('/').count()
            + inner.len() + members.len();
        assert_eq!(IME_FIXED_MATERIAL_DESCRIPTORS, actual);
        assert_eq!(IME_AUX_DESCRIPTORS, 86);
        assert!(IME_AUX_DESCRIPTORS <= REVIEWED_FAMILY_AUX_DESCRIPTORS);
        assert!(IME_AUX_DESCRIPTORS <= CASE_AUX_DESCRIPTORS);
    }
}
