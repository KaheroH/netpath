# netpath

Where does a packet from this host actually go, and why? netpath answers that in the terminal. It lists every socket, and for the selected one it walks the same decisions the kernel makes: `ip rule` in priority order, the longest-prefix match in each table it consults, the next hop and its neighbour entry, the output device and its qdisc. It then asks the kernel the same question (`RTM_GETROUTE`) and shows whether the two answers agree.

With capture on, it also records every packet's headers, and the Packets screen sorts them by the socket they belong to. NAT is followed through the conntrack entry, so a socket's packets after source NAT still count as its own.

Every stage holds the raw entry it matched or skipped, in the format `ip(8)` prints, plus the man page or kernel source to read next. It doesn't explain the entries. It shows them.

## Running it

```sh
netpath                       # the TUI
netpath trail 1.1.1.1 tcp dport 443 mark 0x80000   # one trail, headless (ip route get words)
netpath --ring 200000         # the TUI, keeping up to 200000 captured packets (default 50000)
netpath capture 20 --write x.pcap   # 20 packets, tcpdump-style, saved as a pcap
netpath dump                  # every table, ip-style, plus sockets and conntrack
netpath screen 200x50 "2i"    # render one frame after replaying keys, for debugging
```

Logs go to `$XDG_STATE_HOME/netpath/logs/*.jsonl`, never the terminal. `NETPATH_LOG` takes an EnvFilter (default `info,netpath=debug`).

## Screens

Each screen is three panes that read left to right, from the whole down to the part, and all of them follow one cursor. From 150 columns all three panes show, from 100 the focused pane and its neighbour, and below that one pane at a time.

- `1` Flows: sockets and typed queries › the selected flow's trail › the selected stage's entry, fields and rate history.
- `2` Map: processes › devices › next hops › remotes, with the selected node's paths drawn › that node's facts › the flows through it.
- `3` Tables: links, addresses, rules, routes per table, neighbours, qdiscs, conntrack and the rtnetlink change log › one table › one entry's fields.
- `4` Packets: scopes (all packets, packets no socket claims, each socket with its count) › the scope's packets, one line each in `tcpdump -i any -S` form › the selected packet's layers, each with its fields and byte range, over a hex dump coloured by layer.
- `T` telemetry: netpath's own components and logs (flowmap).

Keys are classic Colemak: `h` `n` `e` `i` (or the arrows) move left, down, up and right, `N`/`E` move a page and `g`/`G` go to the top and bottom, Enter and Esc go in and out a pane, `t` traces a typed destination (a name works too), `/` filters, `d` flips between the outbound and the reply direction, `s` hides skipped rules, `a` shows listeners, `o` opens a stage's entry on the Tables screen, `x` drops a query, `c` starts or stops the capture, `r` re-reads the tables, `q` quits. On the Packets screen the packet list follows the newest packet until you move up, and `G` follows again. `w` writes the scope's packets to `$XDG_STATE_HOME/netpath/captures/<time>-<scope>.pcap`, and `C` empties the ring.

The Flows trail of a connected socket includes a conntrack stage. Going out, it sits after the route lookup and before the next hop (LOCAL_OUT, then POST_ROUTING). Coming in, it sits after the input device and before the rules (PRE_ROUTING). The stage holds the entry's `conntrack -L` line, both tuples, status bits, timeout, mark, zone and counters. Counters and start times appear only when `net.netfilter.nf_conntrack_acct` and `nf_conntrack_timestamp` are on.

## Capture

Capture is off until `c`. It opens one AF_PACKET socket on every interface, and a one-instruction BPF filter (`ret #192`) makes the kernel copy only the first 192 bytes of each packet. That holds the Ethernet, IP and TCP headers with their options, plus a DNS question, and no payload beyond. The ring holds the newest `--ring` packets. The header shows packets seen and held, plus drops by the kernel when the socket's buffer was full (`PACKET_STATISTICS`). Each packet has the kernel's receive timestamp (`SO_TIMESTAMPNS`) and its length on the wire (`PACKET_AUXDATA`).

A packet belongs to a socket when its tuple is the socket's, in either direction, or either tuple of the socket's conntrack entry. An ICMP error belongs to the connection whose header it quotes. Unconnected sockets (a UDP listener) claim packets to or from their port. Over loopback a packet belongs to both of its sockets.

Saved files are nanosecond pcap with LINKTYPE_LINUX_SLL2 headers, which keep the interface index and direction. `tcpdump -r` and Wireshark read them.

## Where the data comes from

| Data | Source |
|---|---|
| links, addresses, rules, routes, neighbours, qdiscs | rtnetlink dumps (rtnetlink(7)) |
| changes to all of the above | rtnetlink multicast groups (`ip monitor`) |
| the kernel's own route lookup | `RTM_GETROUTE`, with and without `fibmatch` |
| sockets, tcp_info, marks | sock_diag (sock_diag(7), what `ss` uses) |
| socket owners | `/proc/<pid>/fd` |
| forwarding, rp_filter, linkdown handling | `/proc/sys/net/*` |
| connection tracking and NAT | ctnetlink (NETLINK_NETFILTER, what `conntrack -L` reads) |
| packets | AF_PACKET (packet(7)), with a classic BPF snap filter |

## Capabilities

As a normal user netpath sees most of this, but not all of it. The NixOS module (`programs.netpath.enable`) installs `/run/wrappers/bin/netpath` with `cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon,cap_sys_ptrace`. The header shows which ones the running process holds. Without `cap_net_admin`, ctnetlink refuses the conntrack dump (EPERM), and the conntrack stage and table say so. Without `cap_net_raw`, `c` reports EPERM and nothing is captured. On a host without `nf_conntrack` loaded, netpath doesn't ask, since asking would make the kernel load the modules. Without `cap_net_admin`, sock_diag also omits socket marks, and the trail assumes 0 (which matters for Tailscale's own sockets, marked 0x80000). Without `cap_sys_ptrace`, a socket owned by another user shows only its uid, since reading `/proc/<pid>/fd` needs ptrace access. That capability also lets netpath read any process's memory, so `programs.netpath.capabilities` can drop it.

## Developing

`nix develop` (or direnv, via `.envrc`) gives the Rust toolchain pinned in `flake.lock`. Use it rather than rustup: a Nix GC can delete the glibc a rustup toolchain was patched against.

## Status

Milestones 1 (host stack, trails, sockets, map, tables) and 2 (packet capture, conntrack and NAT) are in. Still to come: LAN, tailnet and container discovery plus TTL probes (3); eBPF tracing through netfilter and the stack (4).
