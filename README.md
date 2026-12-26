# netpath

Where does a packet from this host actually go, and why? netpath answers that in the terminal. It lists every socket, and for the selected one it walks the same decisions the kernel makes: `ip rule` in priority order, the longest-prefix match in each table it consults, the next hop and its neighbour entry, the output device and its qdisc. It then asks the kernel the same question (`RTM_GETROUTE`) and shows whether the two answers agree.

With capture on, it also records every packet's headers, and the Packets screen sorts them by the socket they belong to. NAT is followed through the conntrack entry, so a socket's packets after source NAT still count as its own.

Past this host, it sends traffic only when asked: a TTL probe of a flow or host, or an ARP, NDP or mDNS sweep of a LAN. Every packet a run sends and receives is kept and shown. It also lists the LAN's neighbours, the tailnet's peers from tailscaled, and every network namespace a process is in.

Every stage holds the raw entry it matched or skipped, in the format `ip(8)` prints, plus the man page or kernel source to read next. It doesn't explain the entries. It shows them.

## Running it

```sh
netpath                       # the TUI
netpath trail 1.1.1.1 tcp dport 443 mark 0x80000   # one trail, headless (ip route get words)
netpath --ring 200000         # the TUI, keeping up to 200000 captured packets (default 50000)
netpath capture 20 --write x.pcap   # 20 packets, tcpdump-style, saved as a pcap
netpath probe 1.1.1.1 tcp 443 # TTL probes, traceroute style (icmp | udp [PORT] | tcp PORT, max N)
netpath sweep wlp10s0         # ARP and NDP on one device's link
netpath mdns wlp10s0          # DNS-SD browse on one device's link
netpath hosts                 # neighbours, tailnet peers, network namespaces
netpath trace tcp 1.1.1.1 443 # nf_tables verdicts and drops for packets to or from it (--for SECS, default 10)
netpath dump                  # every table, ip-style, plus sockets and conntrack
netpath screen 200x50 "2i"    # render one frame after replaying keys (⏸ waits a second), for debugging
```

Logs go to `$XDG_STATE_HOME/netpath/logs/*.jsonl`, never the terminal. `NETPATH_LOG` takes an EnvFilter (default `info,netpath=debug`).

## Screens

Each screen is three panes that read left to right, from the whole down to the part, and all of them follow one cursor. From 150 columns all three panes show, from 100 the focused pane and its neighbour, and below that one pane at a time.

- `1` Flows: sockets and typed queries › the selected flow's trail › the selected stage's entry, fields and rate history.
- `2` Map: processes › devices › next hops › remotes, with the selected node's paths drawn › that node's facts › the flows through it.
- `3` Tables: links, addresses, rules, routes per table, neighbours, qdiscs, conntrack and the rtnetlink change log › one table › one entry's fields.
- `4` Packets: scopes (all packets, packets no socket claims, each socket with its count) › the scope's packets, one line each in `tcpdump -i any -S` form › the selected packet's layers, each with its fields and byte range, over a hex dump coloured by layer.
- `5` Hosts: scopes (each LAN device, the tailnet, the network namespaces) › the scope's hosts › one host's facts from each source that knows it, the probes of it and the flows to or through it.
- `6` Probes: every run netpath started, newest first › the run's facts and its hops (or the hosts it found) › the selected row's packets, sent and received, decoded over their bytes.
- `7` Kernel: every kernel trace, newest first › the trace's facts and its events (chain runs and drops, oldest first, following the newest until you move up) › the selected event's fields, the nf_tables expressions it reached or its kernel stack, and the packet as the program read it.
- `T` telemetry: netpath's own components and logs (flowmap).

The header line holds the screen tabs, the clock, where the cursor is, and short capture, probe and capability states, dropping the short states first when the terminal is narrow. The collector's cycle time, table generation, socket count and unreadable /proc entries are on Tables › netpath (this process).

Keys are classic Colemak: `h` `n` `e` `i` (or the arrows) move left, down, up and right, `N`/`E` move a page and `g`/`G` go to the top and bottom, Enter and Esc go in and out a pane, `t` traces a typed destination (a name works too), `/` filters, `d` flips between the outbound and the reply direction, `s` hides skipped rules, `a` shows listeners, `o` opens a stage's entry on the Tables screen, `x` drops a query, `c` starts or stops the capture, `r` re-reads the tables, `q` quits. On the Packets screen the packet list follows the newest packet until you move up, and `G` follows again. `w` writes the scope's packets to `$XDG_STATE_HOME/netpath/captures/<time>-<scope>.pcap`, and `C` empties the ring. `p` probes the selected flow or host and `P` asks for the method first. On the Hosts screen `s` sweeps the selected LAN (ARP and NDP) and `m` browses its mDNS. On the Probes screen `p` runs the selected run again. `b` on a flow traces its packets in the kernel, and `b` again stops; on the Kernel screen `b` stops the selected trace or starts it again with the same tuples.

The Flows trail of a connected socket includes a conntrack stage. Going out, it sits after the route lookup and before the next hop (LOCAL_OUT, then POST_ROUTING). Coming in, it sits after the input device and before the rules (PRE_ROUTING). The stage holds the entry's `conntrack -L` line, both tuples, status bits, timeout, mark, zone and counters. Counters and start times appear only when `net.netfilter.nf_conntrack_acct` and `nf_conntrack_timestamp` are on.

## Capture

Capture is off until `c`. It opens one AF_PACKET socket on every interface, and a one-instruction BPF filter (`ret #192`) makes the kernel copy only the first 192 bytes of each packet. That holds the Ethernet, IP and TCP headers with their options, plus a DNS question, and no payload beyond. The ring holds the newest `--ring` packets. The header shows whether it's on and how many packets it holds. Tables › netpath (this process) has the rest: packets seen, pushed out of the ring, and dropped by the kernel when the socket's buffer was full (`PACKET_STATISTICS`). Each packet has the kernel's receive timestamp (`SO_TIMESTAMPNS`) and its length on the wire (`PACKET_AUXDATA`).

A packet belongs to a socket when its tuple is the socket's, in either direction, or either tuple of the socket's conntrack entry. An ICMP error belongs to the connection whose header it quotes. Unconnected sockets (a UDP listener) claim packets to or from their port. Over loopback a packet belongs to both of its sockets.

Saved files are nanosecond pcap with LINKTYPE_LINUX_SLL2 headers, which keep the interface index and direction. `tcpdump -r` and Wireshark read them.

## Probes and sweeps

Nothing here runs until a key starts it, and each run keeps every packet it sent and received.

A probe sends three packets at each TTL from 1 to 30 (`max N` changes the top), 15 ms apart, and stops raising the TTL once the destination answers. The method defaults to the flow's own: TCP SYN or UDP to its destination port, with one source port for every probe, so routers that balance load by the 5-tuple (ECMP) send every probe down the flow's path (the Paris traceroute technique). A host or a query without a port gets ICMP echo, with a padding word that keeps the checksum constant. `P` picks another: `icmp`, `udp` (classic 33434 + n), `udp PORT` or `tcp PORT`. A TCP probe is half-open: the kernel resets the SYN-ACK, since no socket is connected on that port. A probe of a marked socket carries the mark (SO_MARK), so policy routing treats it like the flow. Each responder's name comes from the system resolver (PTR). The hops also appear at the end of the flow's outbound trail. Routers rate-limit their ICMP errors (Linux's `net.ipv4.icmp_ratelimit`), so probes run back to back can find a hop silent.

An ARP sweep asks for every address of the device's IPv4 subnets (up to a /22). An NDP sweep sends one echo to ff02::1. mDNS browsing runs DNS-SD in three rounds as a legacy unicast querier: service types, then instances, then the SRV, TXT and address records still missing. Its replies come from each responder's own address, which a stateful firewall's conntrack entry for the query (to 224.0.0.251) doesn't cover. With `cap_net_raw`, an AF_PACKET tap reads them before netfilter does.

## Kernel tracing

`b` loads eBPF programs that report, for the flow's packets only, what the kernel did to them. A packet belongs to the flow when its tuple matches the socket's or either of its conntrack entry's (so NAT is followed), in either direction. A listener matches anything to or from its port.

- Each nf_tables base chain the packet ran through: the hook, family, table and chain, the verdict `nft_do_chain` returned, and the chain's policy. With it, every expression the packet reached, in order, with the chain and handle of its rule (`nft -a list chain …` shows the rule). Immediates show the verdict they set, so a jump, the accept or the drop that ended the run is visible. On 6.x kernels a dropping chain frees the packet itself and returns `stolen`, and the drop appears as its own event.
- Each drop (skb:kfree_skb): the reason from `enum skb_drop_reason`, the dropping function and the kernel stack, formatted in the kernel (`%pS`), so `kptr_restrict` doesn't hide them.

The trail shows the newest traced packet's chain runs and drop beside the conntrack stage, and `o` opens one on the Kernel screen. The kernel structs the programs read (`sk_buff`, `nft_chain`, `nft_rule_dp`, …) are located from `/sys/kernel/btf`, so they follow the running kernel. Comparisons and payload loads that nf_tables inlines (`cmp` and `payload` fast paths, `bitwise`) never call an eval function, so they don't appear among the expressions reached. Packets whose network header isn't set yet (drops in a driver, say) can't be matched to a flow. The programs are detached when the last trace stops.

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
| tailnet peers, their paths (direct or DERP) | tailscaled's local API, `/localapi/v0/status` (what `tailscale status --json` reads) |
| other network namespaces | `/proc/<pid>/ns/net`, then `/proc/<pid>/net/{dev,fib_trie,if_inet6,route,ipv6_route,arp,tcp,udp}`; `RTM_GETNSID` for the id a veth's `link-netnsid` names |
| probes | raw sockets (raw(7)): IPv4 with IP_HDRINCL, IPv6 with IPV6_CHECKSUM and IPV6_UNICAST_HOPS |
| sweeps | AF_PACKET for ARP, an ICMPv6 ping socket for NDP, UDP to 224.0.0.251:5353 for mDNS |
| hop names | getnameinfo(3), so whatever nsswitch and the resolver say |
| chain runs, verdicts, rules reached | kprobe and kretprobe on `nft_do_chain`, kprobes on every nf_tables expression eval function in the loaded modules' BTF |
| drops | raw tracepoint `skb:kfree_skb` |
| kernel struct layouts, drop reason names | BTF, `/sys/kernel/btf/vmlinux` and the nf_tables modules' split BTF |

## Capabilities

As a normal user netpath sees most of this, but not all of it. The NixOS module (`programs.netpath.enable`) installs `/run/wrappers/bin/netpath` with `cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon,cap_sys_ptrace`. The header shows how many of the five the running process holds (`caps 5/5`), and Tables › netpath (this process) names each one with what it unlocks. Without `cap_net_admin`, ctnetlink refuses the conntrack dump (EPERM), and the conntrack stage and table say so. Without `cap_net_raw`, `c` reports EPERM and nothing is captured, probes and ARP sweeps report EPERM, and mDNS reads only its UDP socket. NDP sweeps need no capability, only a group in `net.ipv4.ping_group_range`. Other namespaces are read without entering them, so their policy rules, other routing tables and nftables stay unseen (setns(2) would need `cap_sys_admin`). Another user's namespaces need `cap_sys_ptrace` to read. Kernel tracing needs `cap_bpf` (loading the programs) and `cap_perfmon` (kprobes, and reading kernel memory from them); without them `b` reports EPERM. On a host without `nf_conntrack` loaded, netpath doesn't ask, since asking would make the kernel load the modules. Without `cap_net_admin`, sock_diag also omits socket marks, and the trail assumes 0 (which matters for Tailscale's own sockets, marked 0x80000). Without `cap_sys_ptrace`, a socket owned by another user shows only its uid, since reading `/proc/<pid>/fd` needs ptrace access. That capability also lets netpath read any process's memory, so `programs.netpath.capabilities` can drop it.

## Developing

`nix develop` (or direnv, via `.envrc`) gives the Rust toolchain pinned in `flake.lock`. Use it rather than rustup: a Nix GC can delete the glibc a rustup toolchain was patched against.

The eBPF programs (`ebpf/`, sharing their types with netpath through `common/`) need a nightly toolchain for `-Z build-std=core` on `bpfel-unknown-none`, plus bpf-linker. The dev shell sets `NETPATH_BPF_CARGO` to the flake's pinned nightly, and `build.rs` builds `ebpf/` with it. The package builds the object in `ebpf.nix` and passes it in as `NETPATH_EBPF_OBJ`. `nix build .#checks.x86_64-linux.trace` boots two VMs, traces an accepted and a dropped connection through the stock NixOS firewall as an ordinary user through the wrapper, and checks the output.

## Status

All four milestones are in: 1 (host stack, trails, sockets, map, tables), 2 (packet capture, conntrack and NAT), 3 (LAN, tailnet and namespace discovery, TTL probes and sweeps) and 4 (eBPF tracing of nf_tables verdicts and drops).
