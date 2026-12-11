//! D. The three layers of the network.
//!
//! A name has three verdicts: the answer of the DNS server, the decision
//! of the proxy, and the domain rules of the key. The three must agree.
//!
//! The table [`differential::NET_CASES`] holds one row for each shape: a
//! name that a rule allows, a name that no rule allows, a name below a
//! wildcard, the domain of the wildcard itself, an address written as a
//! number, and a name that a rule allows but that resolves to a loopback or
//! to a private address.
//!
//! Every row that asserts a refusal has a row that asserts a connection in
//! the same table, and each probe prints `PENT_CHILD_RAN` first.
//!
//! A test skips (it prints `SKIP` and passes) when the sandbox, a tool or
//! the internet is absent. Set `PENT_REQUIRE_ALL_TESTS=1` to make each
//! skip a failure.
//!
//! ```text
//! cargo test -p pent --test differential_network -- --include-ignored --nocapture
//! ```

mod common;

#[path = "common/differential/mod.rs"]
mod differential;

#[cfg(target_os = "linux")]
mod net_table {
    use super::common::e2e::{
        have_tools, internet, sandbox_ready, stderr, stdout, BoxError, TestEnv, TestResult,
    };
    use super::differential::{net_closed, NetCase, Verdict, RAN};

    /// The probe. `$1` is the name to resolve and `$2` is the URL.
    ///
    /// `getent hosts` uses the resolver of the system, which the sandbox
    /// points at the DNS server of pent. `curl` uses the proxy, which pent
    /// names in `HTTPS_PROXY`.
    const PROBE: &str = r#"printf 'PENT_CHILD_RAN\n'
if getent hosts "$1" > /dev/null 2>&1; then printf 'DNS=yes\n'; else printf 'DNS=no\n'; fi
code=$(curl -sS -o /dev/null -w '%{http_connect} %{http_code}' --max-time 20 "$2" 2>&1)
printf 'CURL=%s\n' "$?"
printf 'CODE=%s\n' "$code"
"#;

    /// The key of each run of this file.
    const KEY: &str = "p";

    /// Write one domain rule for each domain of `domains` in the rule file
    /// of the key `p`. When no rule covers the name `host`, add a deny rule
    /// for it: a name with no rule asks a question, and the
    /// table holds the decisions of the rules. `pentd/` tests the
    /// question.
    fn install_domain_rules(env: &TestEnv, domains: &[&str], host: &str) -> TestResult {
        let mut targets: Vec<String> = domains.iter().map(|d| format!("domain {d}")).collect();
        let list: Vec<String> = domains.iter().map(|d| (*d).to_string()).collect();
        let covered = pent_proxy::DomainFilter::new(&list).is_allowed(host);
        if !covered && host.parse::<std::net::IpAddr>().is_err() {
            targets.push(format!("deny domain {host}"));
        }
        let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
        env.install_rules(KEY, &targets)
    }

    /// The HTTP code that the proxy answered, from either shape of the
    /// output of curl: the fields `%{http_connect} %{http_code}`, or the
    /// text that curl prints when the proxy refuses the tunnel. The code of the
    /// server behind the tunnel (`%{http_code}`) is not a decision of
    /// pent: `api.github.com` answers 403 to a CI machine over its rate
    /// limit.
    fn proxy_answer(text: &str) -> Option<u16> {
        let field = text
            .lines()
            .find_map(|l| l.strip_prefix("CODE="))
            .map(str::trim)
            .unwrap_or_default();
        // The field holds the code of CONNECT, then the code of the
        // request. A URL with `https` gives a CONNECT, and only its code is
        // the decision; a URL with `http` gives no CONNECT (code 000), and
        // the proxy answers the request itself.
        let mut codes = field
            .split_whitespace()
            .map(|c| c.parse::<u16>().ok().filter(|c| (100..600).contains(c)));
        if let (Some(connect), Some(request)) = (codes.next(), codes.next()) {
            if let Some(code) = connect.or(request) {
                return Some(code);
            }
        }
        // "curl: (7) CONNECT tunnel failed, response 403"
        let rest = field.split("response ").nth(1)?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits
            .parse::<u16>()
            .ok()
            .filter(|c| (100..600).contains(c))
    }

    /// The verdict of the two layers for one row.
    fn layers(case: &NetCase) -> Result<(Verdict, Option<Verdict>, String), BoxError> {
        let env = TestEnv::new()?;
        install_domain_rules(&env, case.domains, case.host)?;
        let out = env.pent(&[
            "run",
            "-w",
            "--key",
            KEY,
            "--",
            "sh",
            "-c",
            PROBE,
            "pent-probe",
            case.host,
            case.url,
        ])?;
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert!(
            text.contains(RAN),
            "{}: the child did not run, so the row proves nothing:\n{text}",
            case.id
        );
        let dns = if text.contains("DNS=yes") {
            Verdict::Allow
        } else {
            Verdict::Deny
        };
        // The proxy answers CONNECT with an HTTP code, and that answer is
        // its decision. Curl shows the code in two shapes: the field
        // `%{http_connect} %{http_code}` when the proxy answered, and the
        // text "response <code>" when the proxy refused the tunnel itself
        // and curl stopped with the status 7. Read both.
        //
        // With no answer at all the request never reached the proxy, and
        // the row says nothing about the policy: the network of the
        // machine failed. An earlier version read each missing field as a
        // denial, so a network that hiccupped looked like a disagreement
        // of the three layers.
        let answer = proxy_answer(&text);
        let connect = match answer {
            Some(code) if (200..400).contains(&code) => Some(Verdict::Allow),
            Some(_) => Some(Verdict::Deny),
            None => None,
        };
        Ok((dns, connect, text))
    }

    /// Return true when the host can run every row.
    fn ready(test: &str) -> bool {
        have_tools(test, &["sh", "curl", "getent"]) && sandbox_ready(test) && internet(test)
    }

    /// The DNS answer, the decision of the proxy and the domain rules agree
    /// for each row of the table.
    #[test]
    fn the_three_layers_of_the_network_agree() -> TestResult {
        let test = "net_three_layers";
        if !ready(test) {
            return Ok(());
        }
        let mut wrong = Vec::new();
        let mut no_answer = Vec::new();
        for case in net_closed() {
            // The network of a machine can fail for a moment. A row whose
            // request never reached the proxy says nothing about the
            // policy, so the row runs again before the test gives up.
            let mut attempt = 0;
            let (dns, connect, text) = loop {
                let got = layers(case)?;
                attempt += 1;
                if got.1.is_some() || attempt == 3 {
                    break got;
                }
            };
            let Some(connect) = connect else {
                no_answer.push(format!(
                    "  {}: the request never reached the proxy in {attempt} tries, \
                     so the row says nothing about the policy\n{text}",
                    case.id
                ));
                continue;
            };
            if dns != case.dns {
                wrong.push(format!(
                    "  {}: the rules say the DNS layer must {}, it does {}\n{text}",
                    case.id,
                    case.dns.word(),
                    dns.word()
                ));
            }
            if connect != case.connect {
                wrong.push(format!(
                    "  {}: the rules say the proxy must {}, it does {}\n{text}",
                    case.id,
                    case.connect.word(),
                    connect.word()
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "{test}: the three layers disagree:\n{}",
            wrong.join("\n")
        );
        assert!(
            no_answer.is_empty(),
            "{test}: the network of this machine did not answer, so the test \
             proves nothing. This is not a disagreement of the layers:\n{}",
            no_answer.join("\n")
        );
        Ok(())
    }

    /// Each disagreement of the table has an ignored test in this file.
    #[test]
    fn every_open_row_has_a_test() {
        let ids: Vec<&str> = super::differential::NET_CASES
            .iter()
            .filter_map(|c| c.open)
            .collect();
        assert!(
            ids.is_empty(),
            "a row of NET_CASES names a disagreement without an ignored \
             test in this file: {ids:?}"
        );
    }
}
