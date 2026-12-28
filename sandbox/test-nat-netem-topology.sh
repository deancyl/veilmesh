#!/bin/sh
# VeilMesh Real Linux Kernel Sandbox Test: Dual-NAT + WAN tc netem + Policy Routing + /dev/net/tun
# Topology:
#   vm_a (10.10.1.2) <-> vm_nat_a (10.10.1.1 | 198.51.100.2, nft masquerade)
#     <-> vm_wan (198.51.100.1 | 203.0.113.1, tc netem delay 40ms 10ms loss 3%)
#     <-> vm_nat_b (203.0.113.2 | 10.20.1.1, nft masquerade)
#     <-> vm_b (10.20.1.2)
set -eu

NS_A="vm_a"
NS_NATA="vm_nat_a"
NS_WAN="vm_wan"
NS_NATB="vm_nat_b"
NS_B="vm_b"

PASS=0
FAIL=0

cleanup() {
    for ns in "$NS_A" "$NS_NATA" "$NS_WAN" "$NS_NATB" "$NS_B"; do
        ip netns del "$ns" >/dev/null 2>&1 || true
    done
    # Remove any stray host-side veths if setup aborted mid-way
    for v in veth_a veth_na_lan veth_na_wan veth_wan_a veth_wan_b veth_nb_wan veth_nb_lan veth_b; do
        ip link del "$v" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

ok() {
    PASS=$((PASS + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

printf '=== VeilMesh Dual-NAT + netem + Policy Routing Kernel Sandbox ===\n'
printf 'Kernel: %s\n' "$(uname -r)"

# Clean slate
cleanup

# 1. Verify /dev/net/tun exists and is accessible
if [ -c /dev/net/tun ] && [ -r /dev/net/tun ] && [ -w /dev/net/tun ]; then
    ok "/dev/net/tun character device exists and is rw accessible ($(ls -l /dev/net/tun))"
else
    fail "/dev/net/tun missing or not rw accessible"
fi

# 2. Create namespaces
for ns in "$NS_A" "$NS_NATA" "$NS_WAN" "$NS_NATB" "$NS_B"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ok "Created 5 isolated netns: $NS_A, $NS_NATA, $NS_WAN, $NS_NATB, $NS_B"

# 3. Wire veth pairs
ip link add veth_a type veth peer name veth_na_lan
ip link set veth_a netns "$NS_A"
ip link set veth_na_lan netns "$NS_NATA"

ip link add veth_na_wan type veth peer name veth_wan_a
ip link set veth_na_wan netns "$NS_NATA"
ip link set veth_wan_a netns "$NS_WAN"

ip link add veth_wan_b type veth peer name veth_nb_wan
ip link set veth_wan_b netns "$NS_WAN"
ip link set veth_nb_wan netns "$NS_NATB"

ip link add veth_nb_lan type veth peer name veth_b
ip link set veth_nb_lan netns "$NS_NATB"
ip link set veth_b netns "$NS_B"

# 4. Configure IPs, routes, forwarding
ip netns exec "$NS_A" ip addr add 10.10.1.2/24 dev veth_a
ip netns exec "$NS_A" ip link set veth_a up
ip netns exec "$NS_A" ip route add default via 10.10.1.1

ip netns exec "$NS_NATA" ip addr add 10.10.1.1/24 dev veth_na_lan
ip netns exec "$NS_NATA" ip link set veth_na_lan up
ip netns exec "$NS_NATA" ip addr add 198.51.100.2/24 dev veth_na_wan
ip netns exec "$NS_NATA" ip link set veth_na_wan up
ip netns exec "$NS_NATA" ip route add default via 198.51.100.1
ip netns exec "$NS_NATA" sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "$NS_WAN" ip addr add 198.51.100.1/24 dev veth_wan_a
ip netns exec "$NS_WAN" ip link set veth_wan_a up
ip netns exec "$NS_WAN" ip addr add 203.0.113.1/24 dev veth_wan_b
ip netns exec "$NS_WAN" ip link set veth_wan_b up
ip netns exec "$NS_WAN" sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "$NS_NATB" ip addr add 203.0.113.2/24 dev veth_nb_wan
ip netns exec "$NS_NATB" ip link set veth_nb_wan up
ip netns exec "$NS_NATB" ip addr add 10.20.1.1/24 dev veth_nb_lan
ip netns exec "$NS_NATB" ip link set veth_nb_lan up
ip netns exec "$NS_NATB" ip route add default via 203.0.113.1
ip netns exec "$NS_NATB" sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "$NS_B" ip addr add 10.20.1.2/24 dev veth_b
ip netns exec "$NS_B" ip link set veth_b up
ip netns exec "$NS_B" ip route add default via 10.20.1.1
ok "Wired dual-NAT WAN topology with forwarding enabled"

# 5. Load nftables masquerade on vm_nat_a and vm_nat_b (with counters)
ip netns exec "$NS_NATA" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade
    }
}
EOF
ip netns exec "$NS_NATB" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade
    }
}
EOF
ok "Loaded nftables masquerade rules on vm_nat_a and vm_nat_b"

# 6. Apply tc netem impairment on vm_wan (delay 40ms 10ms loss 3%)
if ip netns exec "$NS_WAN" tc qdisc add dev veth_wan_b root netem delay 40ms 10ms loss 3%; then
    TC_OUT="$(ip netns exec "$NS_WAN" tc qdisc show dev veth_wan_b)"
    ok "Applied tc netem on vm_wan/veth_wan_b: $TC_OUT"
else
    fail "Failed to apply tc netem on vm_wan/veth_wan_b"
fi

# 7. Send real packets from vm_a -> 203.0.113.2 (vm_nat_b WAN) across vm_nat_a masquerade + vm_wan netem
PING_OUT="$(ip netns exec "$NS_A" ping -c 8 -W 2 -i 0.1 203.0.113.2 2>&1 || true)"
printf '%s\n' "$PING_OUT" | sed 's/^/  /'
if printf '%s\n' "$PING_OUT" | grep -qE '[1-8] received'; then
    ok "Real ICMP packets traversed vm_a -> vm_nat_a(NAT) -> vm_wan(netem) -> vm_nat_b"
else
    fail "ICMP ping vm_a -> 203.0.113.2 failed completely"
fi

# Verify masquerade counter incremented on vm_nat_a
NATA_NFT="$(ip netns exec "$NS_NATA" nft list table inet nat)"
if printf '%s\n' "$NATA_NFT" | grep -qE 'packets [1-9][0-9]*'; then
    PKT_LINE="$(printf '%s\n' "$NATA_NFT" | grep 'masquerade' | tr -s ' ')"
    ok "vm_nat_a masquerade actively translated packets: $PKT_LINE"
else
    fail "vm_nat_a masquerade counter remained 0"
fi

# 8. Also confirm reverse NAT path vm_b -> 198.51.100.2
PING_B="$(ip netns exec "$NS_B" ping -c 5 -W 2 -i 0.1 198.51.100.2 2>&1 || true)"
if printf '%s\n' "$PING_B" | grep -qE '[1-5] received'; then
    ok "Reverse ICMP packets traversed vm_b -> vm_nat_b(NAT) -> vm_wan -> vm_nat_a"
else
    fail "Reverse ICMP ping vm_b -> 198.51.100.2 failed"
fi

# 9. Verify policy routing: ip rule add fwmark 0x564d lookup 100
ip netns exec "$NS_NATA" ip rule add fwmark 0x564d lookup 100
ip netns exec "$NS_NATA" ip route add default via 198.51.100.1 dev veth_na_wan table 100
RULE_OUT="$(ip netns exec "$NS_NATA" ip rule list)"
ROUTE_GET="$(ip netns exec "$NS_NATA" ip route get 1.1.1.1 mark 0x564d 2>&1 || true)"
if printf '%s\n' "$RULE_OUT" | grep -qE 'fwmark 0x564d lookup 100' && printf '%s\n' "$ROUTE_GET" | grep -q 'via 198.51.100.1'; then
    ok "Policy routing verified: fwmark 0x564d -> table 100 ($ROUTE_GET)"
else
    fail "Policy routing check failed: rule='$RULE_OUT' get='$ROUTE_GET'"
fi

printf 'SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
