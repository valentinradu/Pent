# Network containment: security audit

This report covers the network containment of `pent run`: the proxy and
the DNS server (`pent-proxy`), the network namespace (`pent-sandbox`), the
loopback of the host, and the inherent limits of a domain allowlist. The
attacker is the program in the sandbox. It wants to send data to, or get
commands from, a host that the rules do not allow, or reach a service on
the host or on the local network.

The allowlist of the proxy holds the flags and the rules of the run. A
request for another name, a DNS query for another name and a port of the
host off the list wait for the chain of deciders, which can ask pentd
(RN-15 to RN-23 in [run.md](run.md)). The end-to-end tests here keep pentd
away, so each refusal comes at once.

A test that passes proves a defense. A test of an open finding keeps the
secure assertion and has the mark `#[ignore = "OPEN VULN NET-<n>: ..."]`.

The test files:

- `crates/pent-proxy/tests/security_network/`: the proxy, with a fake
  upstream DNS server and local listeners. No internet.
- `crates/pent/tests/security_network_e2e.rs`: the real `pent` binary with
  an isolated `HOME` and XDG. A test skips when the sandbox or a host socket
  is absent.

## Findings

| ID | Severity | One line | State | Test |
|----|----------|----------|-------|------|
| NET-1 | Critical | The socket of the Tailscale daemon is not masked; its `ts-dial` call gives full network egress past the proxy. | Fixed | `tailscale_localapi_socket_is_masked` |
| NET-2 | High | The system D-Bus socket is reachable; it resolves names and reaches network services past the proxy. | Fixed | `system_dbus_socket_is_masked` |
| NET-3 | High | One rule path below a private directory brings back the whole subtree above it, with the sibling sockets of the host. | Fixed by `dedaf2e` | `a_rule_path_below_a_private_dir_keeps_its_siblings_hidden` |
| NET-4 | Medium | Pent refuses each address of the Unix family, so a program cannot use its own abstract socket. | Fixed by `bfac3e0` | `child_cannot_reach_a_host_abstract_unix_socket`, `without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays` |
| NET-5 | Medium | When `/etc/resolv.conf` is a link into `/run`, the child reads no resolver, so no name resolves in the sandbox. | Fixed | `child_sees_proxy_resolv_conf`, `test_proxy_only_passes_the_listeners`, `test_resolv_bind_makes_the_chain_inside_the_tmpfs` |

### NET-1 — the Tailscale daemon socket gives full egress

**The attack.** The child connects to `/run/tailscale/tailscaled.sock`,
the Tailscale LocalAPI, and sends one HTTP request with
`Upgrade: ts-dial`, `Dial-Host`, `Dial-Port` and `Dial-Network`. The daemon
opens the TCP connection and joins the two streams. The child reaches each
host on the tailnet, and the internet through an exit node. The proxy
never sees the traffic. The audit confirmed by hand a live answer from
`1.1.1.1:80`.

**The fix.** An empty tmpfs covers `/run` in the mount namespace of the
child (LS-2 in [linux-sandbox.md](linux-sandbox.md)), so the socket is not
there. A fixed list of sockets can never be complete, so pent hides the
directory, not the name. Both paths of the socket are also in
`RESOLVER_SOCKETS` (`crates/pent-rules/src/class.rs`), the mask list for a
network that is not `unrestricted`. Each host daemon with a "dial" or
"proxy" service on a Unix socket is an egress path of the same class.

### NET-2 — the system D-Bus socket

**The attack.** The child connects to `/run/dbus/system_bus_socket`.
`org.freedesktop.resolve1` resolves a name that the allowlist does not
hold (`ResolveHostname`), past the DNS of the proxy, and
`org.freedesktop.NetworkManager` and `org.freedesktop.systemd1` give facts
about the host. The child has no route out, but the bus is a second
resolver and leaks which names exist.

**The fix.** The tmpfs over `/run` removes the socket, and the socket is in
`ESCAPE_SOCKETS`.

### NET-3 — a rule path below a private directory brings back its siblings

**The attack.** A rule for `/run/user/1000/myapp` or `/tmp/build/out`.
`plan_private_dirs` took the traversal paths of each configured path, and
bound the outermost path of each subtree: `/run/user/1000`, with the bus
and the agent sockets in it. NET-1 and NET-2 came back for each such rule.
The test listed the parent and read a sibling:

```
ALLOWED REACHED b'PENT_ALLOWED_BANNER'
VICTIM REACHED b'PENT_VICTIM_SECRET'
```

**The fix.** `bind_back_paths` gives the configured paths themselves, with
no traversal path. The plan binds the named path (a file over a file, a
directory over a directory) and makes the directories above it inside the
tmpfs with `mount_point_parents`.

### NET-4 — pent refused each address of the Unix family

**The finding.** The first fix of LS-1 was too wide. With no socket rule,
the filter refused `socket(AF_UNIX, ...)`, and the supervisor refused each
abstract address. A program could not use its own abstract socket. The
reason was real: a datagram socket sends to a path with `sendto(2)`, with
no `connect(2)` (CT-2 in [containment.md](containment.md)).

**The fix.** The filter permits the family, and the supervisor controls
each call that carries an address:

- `connect(2)`, `sendto(2)` and `sendmsg(2)`: the supervisor performs the
  call for a path on the list. Another path asks for a `connect(2)`
  (RN-20); else it gets `EACCES`.
- `sendmmsg(2)`: one call carries several messages, so the supervisor
  refuses a path address.
- A call with no address, and a socket of another family, run as they
  are. The BPF program tests the address argument of `sendto(2)`, so a
  `send(2)` costs no notification.
- An abstract address follows the network namespace: the supervisor makes
  the call on the socket of the child when the child has its own
  namespace, and the child gets `EACCES` with `--network unrestricted`.

Each decision makes an event, so `pent denials` shows the refusal. The
child hands the seccomp listener over with `pidfd_getfd(2)`, not with
`SCM_RIGHTS`, because the filter traps `sendmsg(2)`.

**The tests.** `child_cannot_reach_a_host_abstract_unix_socket`,
`without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays` and
`an_abstract_address_is_refused_without_a_network_namespace`, and the
unit tests of `linux_watch/tests/` and `linux_unixconn/tests.rs`.

### NET-5 — the `resolv.conf` of the child behind a link

**What pent gives.** In proxy mode pent writes one file with the line
`nameserver 127.0.0.1` in its runtime directory
(`linux_proxynet::resolv_conf`). The child binds it read-only where the C
library reads the resolver, so it reaches only the DNS server of pent on
`127.0.0.1:53`. A program with a fixed resolver (`8.8.8.8`) has no route
out.

**The bug.** On a host with `systemd-resolved` (Ubuntu, Fedora),
`/etc/resolv.conf` is a link into `/run`. The tmpfs over `/run` hid the
target, so no name resolved. NixOS and the Debian image of the tests have
a plain file, so only the first CI run on `ubuntu-latest` found it.

**The fix** (`crates/pent-sandbox/src/linux/resolv.rs`):

1. The parent reads the link chain before the tmpfs hides the target
   (`resolv_link_target`), at most `RESOLV_LINK_LIMIT` (8) links.
2. The child makes the directory chain and an empty file inside the tmpfs
   (mode `0755` and `0644`), and binds the file of pent onto it
   (`resolv_bind`).
3. `add_ruleset_rules` adds a Landlock read rule for that path.

Two states give the child no resolver, each with a warning: a link inside
`/run` or `/tmp` that points out of each private directory, or a chain of
more than 8 links; and a host with no `/etc/resolv.conf`. Pent never puts
the resolver at a host path that it does not own. Each lookup then fails,
which is the closed state.

**The tests.** `test_resolv_target_follows_a_link_into_run`,
`test_resolv_bind_makes_the_chain_inside_the_tmpfs`,
`test_resolv_bind_of_a_plain_file_needs_no_chain`,
`test_resolv_target_follows_two_links_and_keeps_a_limit` and
`test_resolv_target_refuses_a_link_out_of_a_private_dir` give the layout of
the host as data. `test_proxy_only_passes_the_listeners` and
`child_sees_proxy_resolv_conf` read the real file in a real sandbox.

## Verified defenses

Each item has a test that passes and stays as a regression test.

The proxy (`crates/pent-proxy/tests/security_network/`, unless named):

- A name off the list gets `REFUSED`, never `NXDOMAIN`, and does not go
  upstream. (`disallowed_name_gets_refused_and_is_not_forwarded_upstream`)
- A SOCKS5 connection to a refused domain gets "connection not allowed".
  (`socks5_connect_to_disallowed_domain_is_refused`)
- An HTTP CONNECT to a refused domain gets 403.
  (`http_connect_to_disallowed_domain_is_forbidden`)
- A plain HTTP proxy request (an absolute-URI `GET`) gets the checks of a
  tunnel: a name off the list gets 400 or 403. The proxy forwards such a
  request only to an allowed name (DIFF-8 in
  [differential.md](differential.md)).
  (`non_connect_http_proxy_request_is_rejected`)
- An IP literal of the cloud metadata address 169.254.169.254 is blocked.
  (`socks5_ip_literal_to_cloud_metadata_is_blocked`)
- A name that resolves to the loopback is blocked (DNS rebinding).
  (`allowed_name_that_resolves_to_loopback_is_blocked`)
- An IP literal of a private address is blocked.
  (`socks5_ip_literal_to_private_is_blocked`)
- An IPv4-mapped IPv6 loopback literal (`::ffff:127.0.0.1`) is blocked.
  (`socks5_ipv6_mapped_loopback_literal_is_blocked`)
- A public IP literal that no allowed name resolved to is blocked.
  (`socks5_ip_literal_not_in_cache_is_blocked`)
- A decimal IP string (`2130706433`) is a name, which the allowlist
  refuses. (`http_connect_decimal_ip_form_is_not_resolved_to_loopback`)
- One parser (`pent_rules::parse_authority`) reads each `host:port` of a
  CONNECT target, a plain HTTP target, a `Host` header and the URL of the
  advisor. It refuses the port 0, a port with a sign, a port above 65535,
  an IPv6 address without brackets, and brackets around a text that is not
  an IPv6 address. Such a request gets 400 and no event. (`authority::tests`
  in `pent-rules`, `test_parse_http_connect_target_ip_literal`,
  `a_request_that_the_proxy_cannot_forward_is_refused`,
  `test_extract_http_host`)
- The open ports on localhost are one type for the sandbox, the proxy and
  `pent run` (`pent_rules::LocalhostPorts`). A port opens only a target
  that names the loopback itself (`localhost`, a name below it, or a
  loopback address). A domain that resolves to the loopback, and the NAT64
  form of a loopback address, get the rule for private destinations.
  (`test_only_a_loopback_name_or_address_gets_the_port_rule` in
  `crates/pent-proxy/src/proxy/tests/loopback.rs`)

End to end (`crates/pent/tests/security_network_e2e.rs`):

- The child cannot reach a daemon socket of the host below `/run`, `/tmp`
  or `/var/tmp`. The test binds its own socket there, and also probes the
  real socket when the host has one. (`tailscale_localapi_socket_is_masked`,
  `system_dbus_socket_is_masked`)
- The child cannot reach a service on the loopback of the host.
  (`child_cannot_reach_a_host_loopback_service`)
- A port of `network.localhost` or `--localhost` reaches the host with a
  blocking and a non-blocking socket, in proxy mode and in blocked mode. A
  second `connect(2)` on a non-blocking socket keeps the first connection.
  Another port stays out of reach, and an explicit `--network blocked`
  closes the listed port too.
  (`a_listed_localhost_port_reaches_the_host_and_no_other_port`)
- A host port that does not take the connection does not stop the other
  connections: the supervisor waits on a thread of its own.
  (`a_slow_host_port_does_not_stop_other_connections`)
- The child cannot reach an abstract Unix socket of the host, and it
  reaches its own. (`child_cannot_reach_a_host_abstract_unix_socket`)
- With `--network unrestricted` each abstract address gets `EACCES`.
  (`an_abstract_address_is_refused_without_a_network_namespace`)
- With no socket rule the child keeps the Unix family, and each path gets a
  refusal, with `connect` and with a datagram `sendto`.
  (`without_a_socket_rule_a_path_is_refused_but_the_unix_family_stays`)
- A rule path below a private directory does not bring back its siblings.
  (`a_rule_path_below_a_private_dir_keeps_its_siblings_hidden`)
- The child has no raw UDP egress. (`child_has_no_raw_udp_egress`)
- The child cannot bind the proxy port again, with or without
  `SO_REUSEPORT`. (`child_cannot_steal_the_proxy_port_with_reuseport`)
- `/etc/resolv.conf` of the child names only the loopback proxy, on a
  host with a plain file and on a host with a link into `/run`.
  (`child_sees_proxy_resolv_conf`)

The audit also confirmed by hand that the child cannot make an ICMP
socket, and that a nested `unshare(CLONE_NEWUSER)` removes no mount and
adds no route.

## Inherent limits

These limits come from the design of a domain allowlist and a TLS proxy.
Pent cannot fix them. Each one with a test has the prefix `inherent_`.

- **Data in a subdomain.** A wildcard rule such as `*.example.com` lets the
  child put data in the labels of a name. The query goes upstream, where an
  attacker reads it. (`inherent_dns_subdomain_exfil_under_allowed_wildcard`)
- **A TXT record is a receive channel.** The answer of a TXT query for an
  allowed name comes back.
  (`inherent_txt_record_for_allowed_name_is_a_receive_channel`)
- **No check of the host on ports other than 443 and 80.** The proxy reads
  the TLS SNI or the HTTP `Host` header only on those ports. On another
  port of an allowed domain the child sends any bytes, but only to the
  resolved address of that domain.
  (`inherent_ports_other_than_443_and_80_get_no_host_inspection`)
- **Domain fronting inside TLS.** The child sends an allowed SNI and
  another `Host` header inside the encrypted session. No test.
- **Encrypted Client Hello.** ECH hides the real SNI behind a public name
  of the CDN. No test.

## What stays open

Each finding of this report is fixed. These limits stay:

- `sendmmsg(2)` with a path address gets `EACCES`, also for a path on the
  list. Use `sendto(2)`, `sendmsg(2)`, or a `connect(2)` and a send with no
  address.
- A message with ancillary data (`SCM_RIGHTS`, `SCM_CREDENTIALS`) to a
  named path on a datagram socket gets `EOPNOTSUPP`: the supervisor sends
  the message itself and cannot pass the descriptors or the credentials. A
  stream socket is not affected.
- A performed send comes from a socket of the supervisor, which has no
  name, so an answer of the server reaches nobody.
- A port of `network.localhost` is a grant to each service that listens on
  that port of the host. A known control port (`pent_rules::CONTROL_PORTS`)
  is sensitive (CL-4 in [rules.md](rules.md)), but another port can also
  run code on the host. For example, `opencode serve --service` lets the
  program give its work to a service with all the rights of the user.
- The supervisor compares the address with the listening sockets of the
  child. A socket on `::` with `IPV6_V6ONLY` looks like a socket that takes
  IPv4 too, so a connection to `127.0.0.1` on that port stays in the
  namespace of the child.
- The supervisor checks the listening sockets of the child and then
  connects, in two steps. A program that connects to its own server before
  the server listens reaches the port of the host, when the policy opens
  that port.
- Only TCP reaches the loopback of the host. A UDP socket stays in the
  namespace of the child.
