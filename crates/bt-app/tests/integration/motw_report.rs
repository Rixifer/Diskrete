//! Regression tests (`bt-app`): Mark-of-the-Web stamping failures recorded by `bt-disk` are
//! surfaced by the daemon instead of staying in an unread counter.

use bt_app::daemon::motw_failure_warning;
use bt_disk::MotwStats;

fn stats(failed: u64, last_failure: Option<&str>) -> MotwStats {
    MotwStats {
        applied: 7,
        unsupported: 3,
        failed,
        last_failure: last_failure.map(str::to_owned),
    }
}

#[test]
fn no_warning_while_nothing_failed_or_nothing_new_failed() {
    assert_eq!(motw_failure_warning(0, &stats(0, None)), None);
    assert_eq!(
        motw_failure_warning(4, &stats(4, Some("a.exe: denied"))),
        None,
        "failures that were already reported must not be reported again"
    );
    // A counter that went backwards (new engine instance) is never reported as new failures.
    assert_eq!(motw_failure_warning(9, &stats(2, None)), None);
}

#[test]
fn new_failures_are_reported_with_counts_and_the_latest_cause() {
    let Some(first) = motw_failure_warning(0, &stats(2, Some("movie.exe: access denied"))) else {
        panic!("two new failures must produce a warning");
    };
    assert!(first.starts_with("2 downloaded file(s)"), "{first}");
    assert!(first.contains("Mark-of-the-Web"), "{first}");
    assert!(first.contains("2 in total"), "{first}");
    assert!(first.contains("movie.exe: access denied"), "{first}");

    // Only the growth since the last report is counted; the total keeps accumulating.
    let Some(second) = motw_failure_warning(2, &stats(5, Some("setup.msi: disk full"))) else {
        panic!("three more failures must produce a warning");
    };
    assert!(second.starts_with("3 downloaded file(s)"), "{second}");
    assert!(second.contains("5 in total"), "{second}");
    assert!(second.contains("setup.msi: disk full"), "{second}");

    let Some(no_detail) = motw_failure_warning(0, &stats(1, None)) else {
        panic!("a failure without detail must still be reported");
    };
    assert!(
        no_detail.contains("no failure detail recorded"),
        "{no_detail}"
    );
}
