# netpath trace in two VMs. The server runs the stock NixOS firewall (iptables-nft, so rules
# are nf_tables chains with compat match and target expressions) with 8080 open; the client
# connects to 8080 (accepted) and 9999 (dropped by nixos-fw-refuse). The trace runs as an
# ordinary user through the capability wrapper, as it would on a real host.
{ pkgs, self }:

pkgs.testers.runNixOSTest {
  name = "netpath-trace";

  nodes = {
    server = { ... }: {
      imports = [ self.nixosModules.default ];
      programs.netpath.enable = true;
      networking.firewall = {
        enable = true;
        allowedTCPPorts = [ 8080 ];
      };
      users.users.alice.isNormalUser = true;
      environment.systemPackages = [ pkgs.netcat ];
      documentation.enable = false;
      virtualisation.memorySize = 768;
    };
    client = { ... }: {
      environment.systemPackages = [ pkgs.netcat ];
      documentation.enable = false;
      virtualisation.memorySize = 384;
    };
  };

  testScript = ''
    start_all()
    server.wait_for_unit("multi-user.target")
    client.wait_for_unit("multi-user.target")
    server.succeed("nc -lk 8080 >/dev/null 2>&1 &")
    server.wait_for_open_port(8080)
    client_ip = client.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").strip()

    server.succeed(f"su - alice -c '/run/wrappers/bin/netpath trace --for 10 tcp {client_ip}' > /tmp/trace.txt 2>&1 &")
    server.wait_until_succeeds("grep -q 'programs:' /tmp/trace.txt", timeout=60)
    client.succeed("nc -z -w 2 server 8080")
    client.fail("nc -z -w 2 server 9999")
    server.wait_until_succeeds("grep -q 'chain runs,' /tmp/trace.txt", timeout=60)
    out = server.succeed("cat /tmp/trace.txt")
    print(out)
    assert "attached" in out, "the programs didn't attach"
    assert "→ accept" in out, "no accepted chain run"
    # Since 6.x nft_do_chain frees a dropped packet itself (kfree_skb_reason, NETFILTER_DROP)
    # and returns NF_STOLEN; older kernels return NF_DROP and nf_hook_slow frees it.
    assert "→ stolen" in out or "→ drop" in out, "no chain run that dropped"
    assert "dropped NETFILTER_DROP at nft_do_chain" in out, "no kfree_skb drop"
    assert "in nixos-fw-refuse: immediate drop" in out, "no rule trail to the drop"
    assert "immediate jump nixos-fw-accept" in out, "no rule trail to the accept"
  '';
}
