# NixOS module: installs netpath as a capability wrapper (/run/wrappers/bin/netpath), so it runs
# as the invoking user, with their XDG dirs and theme, but can read what the kernel only shows to
# privileged callers. Each capability and what it unlocks:
#
#   cap_net_admin  socket marks from sock_diag, conntrack/NAT, SO_MARK on a marked flow's probes
#   cap_net_raw    packet capture (AF_PACKET), TTL probes (raw sockets), ARP sweeps, and the
#                  AF_PACKET tap that reads mDNS replies the firewall would drop
#   cap_bpf        loading the eBPF programs (kernel tracing, `b`)
#   cap_perfmon    attaching them to kfree_skb and the nf_tables kprobes, which read kernel memory
#   cap_sys_ptrace reading other users' /proc/<pid>/fd and /proc/<pid>/net, to name the process
#                  behind each socket and to see other users' network namespaces.
#                  It also lets netpath read any process's memory; drop it from
#                  `capabilities` to trade the names for that.
#
# netpath's header shows how many it holds (`caps 5/5`); Tables › netpath (this process) names them.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.programs.netpath;
in
{
  options.programs.netpath = {
    enable = lib.mkEnableOption "netpath, with a capability wrapper";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "netpath.packages.\${system}.default";
      description = "The netpath package the wrapper runs.";
    };

    capabilities = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "cap_net_admin" "cap_net_raw" "cap_bpf" "cap_perfmon" "cap_sys_ptrace" ];
      description = ''
        Capabilities the wrapper grants (see capabilities(7)). Without cap_sys_ptrace, sockets
        owned by other users show only their uid.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    security.wrappers.netpath = {
      source = lib.getExe cfg.package;
      owner = "root";
      group = "root";
      capabilities = "${lib.concatStringsSep "," cfg.capabilities}+ep";
      permissions = "u+rx,g+x,o+x";
    };
  };
}
