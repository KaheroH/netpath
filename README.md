# netpath

Where does a packet from this host actually go, and why? netpath answers that in the terminal. It lists every socket, and for the selected one it walks the same decisions the kernel makes: `ip rule` in priority order, the longest-prefix match in each table it consults, the next hop and its neighbour entry, the output device and its qdisc. It then asks the kernel the same question (`RTM_GETROUTE`) and shows whether the two answers agree.

Every stage holds the raw entry it matched or skipped, in the format `ip(8)` prints, plus the man page or kernel source to read next. It doesn't explain the entries. It shows them.

## Running it

```sh
netpath                       # the TUI
netpath trail 1.1.1.1 tcp dport 443 mark 0x80000   # one trail, headless (ip route get words)
netpath dump                  # every table, ip-style, plus sockets
netpath screen 200x50 "2l"    # render one frame after replaying keys, for debugging
```

Logs go to `$XDG_STATE_HOME/netpath/logs/*.jsonl`, never the terminal. `NETPATH_LOG` takes an EnvFilter (default `info,netpath=debug`).

## Screens

Each screen is three panes that read left to right, from the whole down to the part, and all of them follow one cursor. From 150 columns all three panes show, from 100 the focused pane and its neighbour, and below that one pane at a time.

- `1` Flows: sockets and typed queries › the selected flow's trail › the selected stage's entry, fields and rate history.
- `2` Map: processes › devices › next hops › remotes, with the selected node's paths drawn › that node's facts › the flows through it.
- `3` Tables: links, addresses, rules, routes per table, neighbours, qdiscs and the rtnetlink change log › one table › one entry's fields.
- `T` telemetry: netpath's own components and logs (flowmap).

Keys: `hjkl` or the arrows move, Enter and Esc go in and out a pane, `t` traces a typed destination (a name works too), `/` filters, `d` flips between the outbound and the reply direction, `s` hides skipped rules, `a` shows listeners, `o` opens a stage's entry on the Tables screen, `x` drops a query, `r` re-reads the tables, `q` quits.

## Where the data comes from

| Data | Source |
|---|---|
| links, addresses, rules, routes, neighbours, qdiscs | rtnetlink dumps (rtnetlink(7)) |
| changes to all of the above | rtnetlink multicast groups (`ip monitor`) |
| the kernel's own route lookup | `RTM_GETROUTE`, with and without `fibmatch` |
| sockets, tcp_info, marks | sock_diag (sock_diag(7), what `ss` uses) |
| socket owners | `/proc/<pid>/fd` |
| forwarding, rp_filter, linkdown handling | `/proc/sys/net/*` |

## Capabilities

As a normal user netpath sees most of this, but not all of it. The NixOS module (`programs.netpath.enable`) installs `/run/wrappers/bin/netpath` with `cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon,cap_sys_ptrace`. The header shows which ones the running process holds. Without `cap_net_admin`, sock_diag omits socket marks, and the trail assumes 0 (which matters for Tailscale's own sockets, marked 0x80000). Without `cap_sys_ptrace`, a socket owned by another user shows only its uid, since reading `/proc/<pid>/fd` needs ptrace access. That capability also lets netpath read any process's memory, so `programs.netpath.capabilities` can drop it.

## Developing

`nix develop` (or direnv, via `.envrc`) gives the Rust toolchain pinned in `flake.lock`. Use it rather than rustup: a Nix GC can delete the glibc a rustup toolchain was patched against.

## Status

Milestone 1 (host stack, trails, sockets, map, tables) is in. Still to come: packet capture and conntrack/NAT (2); LAN, tailnet and container discovery plus TTL probes (3); eBPF tracing through netfilter and the stack (4).
