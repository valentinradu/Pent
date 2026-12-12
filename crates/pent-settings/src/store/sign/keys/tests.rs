//! The lines of the allowed signers.

use super::*;

const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFx+lOVm7O/5BcnaPGUatoP7so5Khl6PyhsuISWD0cUdM291u2ryx5maU6J7Uh0gwjJjxmM858d4FhHEwoIv/2I=";

/// 2023-11-14 22:13:20 UTC.
const NOW: u64 = 1_700_000_000;

fn count(options: &str) -> usize {
    parse_signers(&format!("me {options} {ED} comment\n"), NOW).len()
}

#[test]
fn the_times_of_a_line_limit_it() {
    assert_eq!(option_time("20231114221320"), Some(NOW));
    assert_eq!(option_time("\"20231114221320Z\""), Some(NOW));
    assert_eq!(
        option_time("20231114"),
        Some(NOW - 22 * 3600 - 13 * 60 - 20)
    );
    assert_eq!(option_time("19700101"), Some(0));
    assert_eq!(option_time("2023111"), None);
    assert_eq!(option_time("20231314"), None);
    assert_eq!(option_time("2023-11-14"), None);
    assert_eq!(count("valid-after=20231114"), 1);
    assert_eq!(count("valid-after=20231115"), 0);
    assert_eq!(count("valid-before=20231115"), 1);
    assert_eq!(count("valid-before=20231114221320"), 0);
    assert_eq!(
        count("namespaces=\"git,pent-policy\",valid-after=20200101,valid-before=20300101"),
        1
    );
}

#[test]
fn a_certificate_authority_or_an_unknown_option_is_skipped() {
    assert_eq!(count("cert-authority"), 0);
    assert_eq!(count("cert-authority,namespaces=\"pent-policy\""), 0);
    assert_eq!(count("no-touch-required"), 0);
    assert_eq!(count("valid-after=soon"), 0);
    assert_eq!(skip_of("cert-authority", NOW), Some(Skip::CertAuthority));
    assert_eq!(
        skip_of("namespaces=\"git\"", NOW),
        Some(Skip::OtherNamespace)
    );
    assert_eq!(skip_of("", NOW), None);
}

/// A line that pent cannot read never hides the other lines.
#[test]
fn a_key_that_pent_cannot_read_skips_only_its_line() {
    let text =
        format!("me {ECDSA}\nyou,them {ED}\n# a comment\n\nbroken line\nx ssh-ed25519 AAAA\n");
    let signers = parse_signers(&text, NOW);
    assert_eq!(signers.len(), 1);
    assert_eq!(signers[0].principals, "you,them");
}
