//! Whole physical-suite descriptor accounting. These are capacity bounds, not
//! execution authority. Actual input owners enforce their respective finite caps.
//! Retained native engine PIDFDs and source/case OFDs are not closed to make a
//! family-only resource estimate appear sufficient.
pub const NATIVE_ENGINE_OBSERVATIONS: usize = 4096;
pub const UI_JOURNAL_MEMBERS: usize = 4096;
pub const SOURCE_INPUT_DESCRIPTORS: usize = 256;
pub const CASE_INPUT_DESCRIPTORS: usize = 256;
pub const PLAN_DOCUMENTS: usize = 128;
pub const PLAN_DOCUMENT_DESCRIPTORS: usize = 32;
pub const SOURCE_CHAIN_DESCRIPTORS: usize = 6; // fixed four ancestors + / + file
// One held successor exists only between the real CURRENT rename and the
// source-lock adoption. The caller drops that proof before retaining Publication.
pub const SOURCE_CAS_SUCCESSOR_DESCRIPTORS: usize = 1;
pub const FAMILY_JOURNAL_DESCRIPTORS: usize = 32_800 + 30_288 + 3_644 + 558 + 432 + 4_138 + 2_050 + 558 + 183 + (3_646 - 1_270);
// Original four-history family case: four UI journal roots (5 each), four
// engine PIDFDs, two permission journal roots (5 each), twelve permission/
// AppOps/account PIDFDs, one 26-FD resource fence, two exit observations,
// four common and forty business scoped-image owners (2 FDs each), the
// original APK interval peer, outer pre-PM PIDFD, and the actual PM PIDFD
// retained by one source-owned fixture helper. IdentityObservation and
// NativeInspectionPeer have only comparison values, with no descriptors.
// Each image owner holds its own PNG and cloned directory even when the
// finished journal separately retains PNG/comparison members. Count both.
// The family common bound already includes four original pixel descriptors;
// counting all eight here conservatively duplicates four, without dropping
// live owners. This original case uses 165 FDs; the News case below uses 175,
// leaving 17 FDs within the unchanged 192-per-case bound.
pub const MAX_BUSINESS_SCOPED_CAPTURES: usize = 40;
pub const NATIVE_FIXTURE_HELPER_PM_DESCRIPTORS: usize = 1;
pub const REVIEWED_FAMILY_AUX_DESCRIPTORS: usize = 4 * 5
    + 4
    + 2 * 5
    + 2 * 6
    + 26
    + 2
    + 4 * 2
    + MAX_BUSINESS_SCOPED_CAPTURES * 2
    + 1
    + 1
    + NATIVE_FIXTURE_HELPER_PM_DESCRIPTORS;
// News keeps the same four actual UI roots and two permission intervals, but
// its two business histories retain 45 actual images. Account this real case
// separately; combining another family's extra roots with these images would
// describe a route that does not execute.
pub const NEWS_BUSINESS_SCOPED_CAPTURES: usize = 45;
pub const NEWS_AUX_DESCRIPTORS: usize = 4 * 5
    + 4
    + 2 * 5
    + 2 * 6
    + 26
    + 2
    + 4 * 2
    + NEWS_BUSINESS_SCOPED_CAPTURES * 2
    + 1
    + 1
    + NATIVE_FIXTURE_HELPER_PM_DESCRIPTORS;
// Dialer retains five UI histories, three permission intervals, nine business
// images, three fresh Main/PM owners and four CP2 snapshot peer PIDFDs. Its
// temporary Contacts baseline has ten metadata FDs (proc/process/pidfd/userns,
// root/data/four leaves) and eight fixed /usr/bin program-chain FDs. Count it
// here even though it is dropped before the returned fixture is retained.
pub const DIALER_AUX_DESCRIPTORS: usize =
    5 * 5 + 5 + 3 * 5 + 3 * 6 + 26 + 2 + 4 * 2 + 9 * 2 + 1 + 1 + 1 + 3 + 4 + 18;
// Browser: common pair + document + navigation/reopen are five UI histories,
// three permission intervals and seventeen business scoped-image owners. All
// genuine roots, Engine PIDFDs, common fence and original peers remain held.
pub const BROWSER_AUX_DESCRIPTORS: usize =
    5 * 5 + 5 + 3 * 5 + 3 * 6 + 26 + 2 + 4 * 2 + 17 * 2 + 1 + 1;
// IME retains one real UI/permission interval and its normal fixed receiver:
// eight bundle members, / plus seven fixed ancestors, three inner source
// directories (19 FDs), ten held receiver metadata FDs, the fixture peer and
// actual helper PM PIDFD. Sixteen callback frames contain comparisons only.
// Count the common resource fence, exit observations, original pixels/APK/PM
// owners as well. Transient normal query children use the existing reserve.
pub const IME_FIXED_MATERIAL_DESCRIPTORS: usize = 8 + 8 + 3;
pub const IME_AUX_DESCRIPTORS: usize =
    5 + 1 + 5 + 6 + 26 + 2 + 4 * 2 + 1 + 1 + IME_FIXED_MATERIAL_DESCRIPTORS + 10 + 1 + 1;
pub const CASE_AUX_DESCRIPTORS: usize = 192;
// One source witness/parent/Boot, control peer, channel, published material
// documents, plan root, and fixed inherited standard descriptors.
pub const SHARED_DESCRIPTORS: usize = 512;
// Temporary directory/name bookends and one in-flight normal RPC/source
// acquisition. Each Inputs/CaseInputs owner separately enforces <=256.
pub const TRANSIENT_DESCRIPTORS: usize = 1024;
// The metadata round borrows this existing transient reserve. Its peak is
// two named CE/DE O_PATH descriptions, held and final named host userns,
// broker stream/PIDFD, and private helper channel/PIDFD. The four original
// directory owners remain in the caller's retained baseline accounting.
pub const LEAF_METADATA_ROUND_TRANSIENT_DESCRIPTORS: usize = 8;
pub const fn retained_and_transient_bound(native_cases: usize, cases: usize) -> usize {
    let native_intervals = native_cases + 1; // Clock pair retains two intervals
    native_intervals * NATIVE_ENGINE_OBSERVATIONS
        + (native_cases + 1) * (SOURCE_INPUT_DESCRIPTORS + 2 * SOURCE_CHAIN_DESCRIPTORS + 1)
        // Clock also retains its independent pair-request CaseInputs.
        + (native_cases + 2) * CASE_INPUT_DESCRIPTORS
        + PLAN_DOCUMENTS * PLAN_DOCUMENT_DESCRIPTORS
        + FAMILY_JOURNAL_DESCRIPTORS
        + 3 * UI_JOURNAL_MEMBERS // Camera first/reopen and Settings
        + cases * CASE_AUX_DESCRIPTORS
        + SHARED_DESCRIPTORS
        + TRANSIENT_DESCRIPTORS
        + SOURCE_CAS_SUCCESSOR_DESCRIPTORS
}
pub const fn nofile_limit(native_cases: usize, cases: usize) -> u64 {
    retained_and_transient_bound(native_cases, cases).next_power_of_two() as u64
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whole_suite_bound_includes_native_pidfds_and_minimal_power_of_two_limit() {
        let peak = retained_and_transient_bound(14, 49);
        assert_eq!(peak, 173_927);
        assert_eq!(SOURCE_CHAIN_DESCRIPTORS, 6);
        assert_eq!(SOURCE_CAS_SUCCESSOR_DESCRIPTORS, 1);
        assert_eq!(FAMILY_JOURNAL_DESCRIPTORS, 77_027);
        assert_eq!(NATIVE_FIXTURE_HELPER_PM_DESCRIPTORS, 1);
        assert_eq!(REVIEWED_FAMILY_AUX_DESCRIPTORS, 165);
        assert_eq!(NEWS_AUX_DESCRIPTORS, 175);
        assert_eq!(NEWS_BUSINESS_SCOPED_CAPTURES, 45);
        assert!(NEWS_AUX_DESCRIPTORS <= CASE_AUX_DESCRIPTORS);
        assert_eq!(DIALER_AUX_DESCRIPTORS, 145);
        assert_eq!(BROWSER_AUX_DESCRIPTORS, 135);
        assert!(BROWSER_AUX_DESCRIPTORS <= REVIEWED_FAMILY_AUX_DESCRIPTORS);
        assert!(DIALER_AUX_DESCRIPTORS <= REVIEWED_FAMILY_AUX_DESCRIPTORS);
        assert_eq!(CASE_AUX_DESCRIPTORS - REVIEWED_FAMILY_AUX_DESCRIPTORS, 27);
        assert_eq!(LEAF_METADATA_ROUND_TRANSIENT_DESCRIPTORS, 8);
        assert!(LEAF_METADATA_ROUND_TRANSIENT_DESCRIPTORS <= TRANSIENT_DESCRIPTORS);
        let limit = nofile_limit(14, 49);
        assert_eq!(limit, 262_144);
        assert!(FAMILY_JOURNAL_DESCRIPTORS > 32_768);
        assert!(15 * NATIVE_ENGINE_OBSERVATIONS > 32_768);
        assert!(peak as u64 <= limit && peak as u64 > limit / 2);
    }
}
