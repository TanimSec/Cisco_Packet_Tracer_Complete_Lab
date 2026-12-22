"""Build the three enterprise labs as .pkt files plus a plain-text config per device.

Usage: python build_networks.py      (then: python ptcheck.py ../t11_zagato_fashions.pkt)
"""
import os
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ptlib import Net  # noqa: E402

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
M24, M30, M29 = "255.255.255.0", "255.255.255.252", "255.255.255.248"
G = "GigabitEthernet0/"
F = "FastEthernet0/"
# Lab-only credential: the well-known Packet Tracer hash of "cisco"
CISCO = "5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0"
SERVERS, DMZ, WIFI, MGMT = 40, 50, 60, 99

NETWORKS = [
    dict(file="t11_zagato_fashions", title="ZAGATO FASHIONS", site="HEAD OFFICE", o=20, asn=65020, cores=1,
         domain="zagato.lab", ssid="ZAGATO", ot="SEWING FLOOR (OT)", branch="SHOWROOM",
         vlans={10: "MERCHANDISING", 20: "ACCOUNTS"},
         access=[("ACC-OFFICE", [10, 20], True)],
         ot_hosts=["LINE1-HMI", "LINE2-HMI"]),
    dict(file="t12_soteks_label_technologies", title="SOTEKS LABEL TECHNOLOGIES LIMITED", site="HEAD OFFICE", o=10,
         asn=65010, cores=2, domain="soteks.lab", ssid="SOTEKS", ot="LABEL PRINT PLANT (OT)", branch="SALES OFFICE",
         vlans={10: "ADMIN", 20: "DESIGN", 30: "PRODUCTION"},
         access=[("ACC-ADMIN", [10, 10], True), ("ACC-DESIGN", [20, 20], False), ("ACC-PRODUCTION", [30, 30], True)],
         ot_hosts=["PRESS1-HMI", "PRESS2-HMI", "DIECUT-HMI"]),
    dict(file="t13_campus", title="CAMPUS NETWORK", site="MAIN CAMPUS", o=30, asn=65030, cores=2,
         domain="campus.lab", ssid="CAMPUS", ot="BUILDING MANAGEMENT (OT)", branch="CITY CAMPUS",
         vlans={10: "ADMIN", 20: "FACULTY", 30: "LABS", 35: "LIBRARY", 37: "HOSTEL"},
         access=[("ACC-ADMIN", [10, 10, 10], True), ("ACC-FACULTY", [20, 20, 20], True), ("ACC-LAB-A", [30, 30, 30], False),
                 ("ACC-LAB-B", [30, 30, 30], False), ("ACC-LIBRARY", [35, 35, 35], True), ("ACC-HOSTEL", [37, 37, 37], True)],
         ot_hosts=["HVAC-HMI", "CCTV-HMI", "POWER-HMI"]),
]


def head(name, domain):
    return ["!", "no service password-encryption", "!", "hostname " + name, "!", "enable secret " + CISCO, "!",
            "username admin secret " + CISCO, "!", "no ip domain-lookup", "ip domain-name " + domain, "!"]


def tail(log=None):
    lines = ["logging " + log, "ntp server " + log, "!"] if log else []
    return lines + ["line con 0", " logging synchronous", "!", "line vty 0 4", " login local", " transport input ssh", "!", "end"]


def intf(name, *cmds):
    return ["interface " + name] + [" " + c for c in cmds] + ["!"]


def ip(addr, mask):
    return "ip address %s %s" % (addr, mask)


def services(dev, on, records=()):
    """Turn exactly the named services on; everything else (incl. the template's DHCP pool) goes off."""
    eng = dev.el.find("ENGINE")
    paths = {"http": "HTTP_SERVER/ENABLED", "https": "HTTPS_SERVER/HTTPSENABLED", "dns": "DNS_SERVER/ENABLED",
             "ftp": "FTP_SERVER/ENABLED", "ntp": "NTP_SERVER/ENABLED", "syslog": "SYSLOG_SERVER/ENABLED"}
    for key, path in paths.items():
        eng.find(path).text = "1" if key in on else "0"
    for e in eng.findall("DHCP_SERVERS/ASSOCIATED_PORTS/ASSOCIATED_PORT/DHCP_SERVER/ENABLED"):
        e.text = "0"
    db = eng.find("DNS_SERVER/NAMESERVER-DATABASE")
    for name, addr in records:
        rr = ET.SubElement(db, "RESOURCE-RECORD")
        for tag, val in (("TYPE", "A-REC"), ("NAME", name), ("TTL", "86400"), ("IPADDRESS", addr)):
            ET.SubElement(rr, tag).text = val


class Site:
    def __init__(self, spec, seed):
        self.s, self.net, self.cfg, self.ips = spec, Net(spec["title"], seed=seed), {}, set()

    def a(self, vlan, host):
        return "10.%d.%d.%d" % (self.s["o"], vlan, host)

    def claim(self, addr):
        assert addr not in self.ips, "duplicate IP " + addr
        self.ips.add(addr)

    def device(self, key, name, x, y, lines, ports_ip=None, vlans=None):
        for addr, _ in (ports_ip or {}).values():
            self.claim(addr)
        self.cfg[name] = lines
        return self.net.add(key, name, x, y, config=lines, ports_ip=ports_ip, vlans=vlans)

    def host(self, key, name, x, y, addr, gw, dns):
        self.claim(addr)
        return self.net.add(key, name, x, y, ip=(addr, M24, gw, dns, False))

    def wifi(self, name, ssid, x, y, sw, port):
        ap = self.net.add("ap", "AP-" + name, x, y)
        lap = self.net.add("laptop", "LAPTOP-" + name, x, y + 90, ip=("", "", "", "", True))
        for d in (ap, lap):
            for e in d.el.iter("SSID"):
                if e.text == "DigiDev":  # the name both templates were saved with
                    e.text = ssid
        self.net.connect(sw, port, ap, "Port 0")


def build(spec, seed):
    t = Site(spec, seed)
    n, a, dom, asn = t.net, t.a, spec["domain"], spec["asn"]
    log = dns = a(SERVERS, 10)
    vlans = {**spec["vlans"], SERVERS: "SERVERS", DMZ: "DMZ", WIFI: "GUEST-WIFI", MGMT: "MANAGEMENT"}
    two = spec["cores"] == 2
    lan = "10.%d.0.0" % spec["o"]

    # --- Internet: two providers, eBGP between them -------------------------------------------
    def isp(name, x, local_as, ports, peers):
        c = head(name, "isp.lab")
        for p, (addr, mask, desc) in ports.items():
            c += intf(p, "description " + desc, ip(addr, mask), "duplex auto", "speed auto")
        c += ["router bgp %d" % local_as, " bgp log-neighbor-changes", " no synchronization"]
        c += [" neighbor %s remote-as %d" % p for p in peers]
        for addr, mask, _ in ports.values():
            net = ".".join(addr.split(".")[:3] + [str(int(addr.split(".")[3]) // 4 * 4 if mask == M30 else 0)])
            c.append(" network %s mask %s" % (net, mask))
        return t.device("r2911", name, x, 90, c + ["!", "ip classless", "!"] + tail(), {p: v[:2] for p, v in ports.items()})

    isp1 = isp("ISP1", 480, 65001, {G + "0": ("203.0.113.1", M30, "TO EDGE1"), G + "1": ("192.0.2.1", M30, "TO ISP2"),
                                    G + "2": ("8.8.8.1", M24, "INTERNET SERVICES")},
               [("203.0.113.2", asn), ("192.0.2.2", 65002)])
    isp2 = isp("ISP2", 760, 65002, {G + "0": ("198.51.100.1", M30, "TO EDGE2"), G + "1": ("192.0.2.2", M30, "TO ISP1"),
                                    G + "2": ("198.51.100.5", M30, "TO BRANCH")},
               [("198.51.100.2", asn), ("192.0.2.1", 65001)])
    www = t.host("server", "INTERNET-SRV", 300, 90, "8.8.8.8", "8.8.8.1", "8.8.8.8")
    services(www, {"http", "https", "dns"}, [("www.internet.lab", "8.8.8.8"), ("www." + dom, "203.0.113.9")])
    n.connect(isp1, G + "1", isp2, G + "1")
    n.connect(isp1, G + "2", www, "FastEthernet0")

    # --- Edge routers: eBGP + OSPF + NAT; EDGE2 also ends the GRE tunnel from the branch ---------
    def edge(num, x, wan, peer, peer_as, core_ip, cross):
        c = head("EDGE%d" % num, dom)
        c += intf(G + "0", "description WAN TO ISP%d" % num, ip(wan, M30), "ip nat outside", "duplex auto", "speed auto")
        c += intf(G + "1", "description LAN TO CORE", ip(core_ip, M30), "ip nat inside", "duplex auto", "speed auto")
        c += intf(G + "2", "description TO OTHER EDGE", ip(cross, M30), "ip nat inside", "duplex auto", "speed auto")
        if num == 2:
            c += intf("Tunnel0", "description GRE TO BRANCH", ip(a(254, 13), M30), "ip nat inside",
                      "tunnel source " + G + "0", "tunnel destination 198.51.100.6")
        c += ["router ospf 1", " router-id %d.%d.%d.%d" % ((num,) * 4), " log-adjacency-changes",
              " network %s 0.0.0.255 area 0" % a(254, 0), " default-information originate", "!"]
        c += ["router bgp %d" % asn, " bgp log-neighbor-changes", " no synchronization",
              " neighbor %s remote-as %d" % (peer, peer_as)]
        if num == 1:
            c.append(" network 203.0.113.8 mask " + M29)
        c += ["!", "ip nat inside source list 1 interface %s0 overload" % G]
        if num == 1:
            c.append("ip nat inside source static %s 203.0.113.9" % a(DMZ, 10))
        c += ["ip classless", "ip route 0.0.0.0 0.0.0.0 " + peer]
        if num == 1:
            c.append("ip route 203.0.113.8 %s Null0" % M29)
        c += ["!", "access-list 1 permit %s 0.0.255.255" % lan, "!"]
        return t.device("r2911", "EDGE%d" % num, x, 210, c + tail(log),
                        {G + "0": (wan, M30), G + "1": (core_ip, M30), G + "2": (cross, M30)})

    e1 = edge(1, 480, "203.0.113.2", "203.0.113.1", 65001, a(254, 1), a(254, 9))
    e2 = edge(2, 760, "198.51.100.2", "198.51.100.1", 65002, a(254, 5), a(254, 10))
    n.connect(isp1, G + "0", e1, G + "0")
    n.connect(isp2, G + "0", e2, G + "0")
    n.connect(e1, G + "2", e2, G + "2")

    # --- Core: SVIs (HSRP when there are two), DHCP, OSPF, zone ACLs ----------------------------
    acc = spec["access"]
    downlinks = [F + str(i + 1) for i in range(len(acc))]

    def core(num, x):
        c = head("CORE%d" % num, dom)
        if num == 1:
            c += ["ip dhcp excluded-address %s %s" % (a(v, 1), a(v, 50)) for v in vlans]
            for v in list(spec["vlans"]) + [WIFI]:
                c += ["ip dhcp pool " + vlans[v], " network %s %s" % (a(v, 0), M24), " default-router " + a(v, 1),
                      " dns-server " + dns]
        c += ["!", "ip routing", "!", "spanning-tree mode rapid-pvst",
              "spanning-tree vlan %s priority %d" % (",".join(map(str, vlans)), 24576 if num == 1 else 28672), "!"]
        trunk = ["switchport trunk encapsulation dot1q", "switchport trunk native vlan %d" % MGMT, "switchport mode trunk"]
        if two:
            c += intf("Port-channel1", *trunk)
        for i, p in enumerate(downlinks):
            c += intf(p, "description TO " + acc[i][0], *trunk)
        c += intf(F + "19", "description TO DC-SW", *trunk)
        routed = {}
        if num == 1:
            c += intf(F + "20", "description TO OT FIREWALL", "no switchport", ip(a(254, 17), M30), "duplex auto", "speed auto")
            routed[F + "20"] = (a(254, 17), M30)
        if two:
            for p in ("23", "24"):
                c += intf(F + p, "description CORE INTERCONNECT", *trunk, "channel-group 1 mode active")
        up = [(G + "1", a(254, 2) if num == 1 else a(254, 6))]
        if not two:
            up.append((G + "2", a(254, 6)))
        for i, (p, addr) in enumerate(up):
            # EDGE1 owns the DMZ static NAT, so a single core must prefer it for return traffic
            cost = ["ip ospf cost 50"] if i else []
            c += intf(p, "description TO EDGE", "no switchport", ip(addr, M30), *cost, "duplex auto", "speed auto")
            routed[p] = (addr, M30)
        for v in vlans:
            acl = {DMZ: ["ip access-group DMZ-IN in"], WIFI: ["ip access-group GUEST-IN in"]}.get(v, [])
            own = a(v, 1 + num) if two else a(v, 1)
            t.claim(own)
            hsrp = ["standby %d ip %s" % (v, a(v, 1)), "standby %d priority %d" % (v, 110 if num == 1 else 100),
                    "standby %d preempt" % v] if two else []
            c += intf("Vlan%d" % v, "description " + vlans[v], ip(own, M24), *acl, *hsrp)
        c += ["router ospf 1", " router-id %d.%d.%d.%d" % ((10 + num,) * 4), " log-adjacency-changes"]
        c += [" passive-interface Vlan%d" % v for v in vlans if v != MGMT]
        if num == 1:
            c.append(" redistribute static subnets")
        c += [" network %s 0.0.0.255 area 0" % a(v, 0) for v in list(vlans) + [254]]
        c += ["!", "ip classless"]
        if num == 1:
            c.append("ip route %s %s %s" % (a(70, 0), M24, a(254, 18)))
        c += ["!", "ip access-list extended DMZ-IN", " permit tcp host %s eq www any" % a(DMZ, 10),
              " permit tcp host %s eq 443 any" % a(DMZ, 10), " permit icmp any any echo-reply",
              " deny ip any %s 0.0.255.255" % lan, " permit ip any any",
              "ip access-list extended GUEST-IN", " permit udp any any eq bootps",
              " permit udp any host %s eq domain" % dns, " deny ip any 10.0.0.0 0.255.255.255", " permit ip any any", "!"]
        return t.device("sw3560", "CORE%d" % num, x, 340, c + tail(log), routed, vlans)

    cores = [core(1, 480)] + ([core(2, 760)] if two else [])
    n.connect(e1, G + "1", cores[0], G + "1")
    n.connect(e2, G + "1", cores[-1], G + ("1" if two else "2"))
    if two:
        for p in ("23", "24"):
            n.connect(cores[0], F + p, cores[1], F + p)

    # --- Access layer --------------------------------------------------------------------------
    def access(name, x, y, ports, mgmt):
        c = head(name, dom) + ["ip dhcp snooping", "ip dhcp snooping vlan " + ",".join(map(str, vlans)),
                               "no ip dhcp snooping information option", "!", "spanning-tree mode rapid-pvst", "!"]
        for p, v in ports.items():
            sec = [] if v == WIFI else ["switchport port-security", "switchport port-security maximum 2",
                                        "switchport port-security violation restrict"]
            c += intf(p, "switchport access vlan %d" % v, "switchport mode access", *sec,
                      "spanning-tree portfast", "spanning-tree bpduguard enable")
        for i in range(len(cores)):
            c += intf(G + str(i + 1), "description UPLINK TO CORE%d" % (i + 1), "switchport trunk native vlan %d" % MGMT,
                      "ip dhcp snooping trust", "switchport mode trunk")
        c += intf("Vlan1", "no ip address", "shutdown") + intf("Vlan%d" % MGMT, ip(mgmt, M24))
        t.claim(mgmt)
        return t.device("sw2960", name, x, y, c + ["ip default-gateway " + a(MGMT, 1), "!"] + tail(log), vlans=vlans)

    host_no, x = {}, 60
    for i, (name, pcs, wifi) in enumerate(acc):
        ports = {F + str(j + 1): v for j, v in enumerate(pcs)}
        if wifi:
            ports[F + "10"] = WIFI
        width = 90 * (len(pcs) + wifi)
        sw = access(name, x + width // 2 - 45, 500, ports, a(MGMT, 11 + i))
        for k, co in enumerate(cores):
            n.connect(co, downlinks[i], sw, G + str(k + 1))
        for j, v in enumerate(pcs):
            host_no[v] = host_no.get(v, 10) + 1
            pc = t.host("pc", "%s-PC%d" % (vlans[v], host_no[v] - 10), x + 90 * j, 620, a(v, host_no[v]), a(v, 1), dns)
            n.connect(sw, F + str(j + 1), pc, "FastEthernet0")
        if wifi:
            t.wifi(name[4:], spec["ssid"] + name[3:], x + 90 * len(pcs), 620, sw, F + "10")
        x += width + 40

    # --- Data centre + DMZ -----------------------------------------------------------------------
    dx = max(0, x - 1000)  # keep the data centre and OT zones right of a wide access row
    dc = access("DC-SW", 1060 + dx, 400, {F + "1": SERVERS, F + "2": SERVERS, F + "3": DMZ}, a(MGMT, 30))
    for k, co in enumerate(cores):
        n.connect(co, F + "19", dc, G + str(k + 1))
    names = [("www." + dom, a(DMZ, 10)), ("intranet." + dom, a(SERVERS, 11)), ("ftp." + dom, a(SERVERS, 11)),
             ("scada." + dom, a(70, 10)), ("www.internet.lab", "8.8.8.8")]
    for i, (name, v, h, on, rec) in enumerate([("SRV-DNS-NTP-LOG", SERVERS, 10, {"dns", "ntp", "syslog"}, names),
                                               ("SRV-INTRANET-FTP", SERVERS, 11, {"http", "https", "ftp"}, []),
                                               ("DMZ-WEB", DMZ, 10, {"http", "https"}, [])]):
        sv = t.host("server", name, 1200 + dx, 320 + 90 * i, a(v, h), a(v, 1), dns)
        services(sv, on, rec)
        n.connect(dc, F + str(i + 1), sv, "FastEthernet0")

    # --- OT zone behind the ASA --------------------------------------------------------------------
    ox = 1360 + dx
    c = [": Saved", ":", "ASA Version 8.4(2)", "!", "hostname OT-FW", "names", "!"]
    c += intf("Ethernet0/0", "switchport access vlan 2")
    for i in range(1, 8):
        c += intf("Ethernet0/%d" % i, "switchport access vlan 1")
    c += intf("Vlan1", "nameif inside", "security-level 100", ip(a(70, 1), M24))
    c += intf("Vlan2", "nameif outside", "security-level 0", ip(a(254, 18), M30))
    c += ["route outside 0.0.0.0 0.0.0.0 %s 1" % a(254, 17), "!", "access-list OT-IN extended permit icmp any any",
          "access-list OT-IN extended permit tcp %s %s host %s eq www" % (a(10, 0), M24, a(70, 10)), "!",
          "access-group OT-IN in interface outside", "!", "telnet timeout 5", "ssh timeout 5"]
    t.claim(a(70, 1))
    t.claim(a(254, 18))
    fw = t.device("asa5505", "OT-FW", ox + 140, 220, c)
    c = head("OT-SW", dom) + ["spanning-tree mode rapid-pvst", "!"]
    for i in range(1, 9):
        c += intf("FastEthernet1/%d" % i, "switchport access vlan 70", "switchport mode access",
                  *(["spanning-tree portfast"] if i > 1 else []))
    ot = t.device("ie2000", "OT-SW", ox + 140, 340, c + tail(), vlans={70: "OT"})
    n.connect(cores[0], F + "20", fw, "Ethernet0/0")
    n.connect(fw, "Ethernet0/1", ot, "FastEthernet1/1")
    scada = t.host("server", "SCADA-SRV", ox, 470, a(70, 10), a(70, 1), dns)
    services(scada, {"http", "https"})
    n.connect(ot, "FastEthernet1/2", scada, "FastEthernet0")
    for i, name in enumerate(spec["ot_hosts"]):
        h = t.host("pc", name, ox + 110 + 100 * i, 470, a(70, 11 + i), a(70, 1), dns)
        n.connect(ot, "FastEthernet1/%d" % (i + 3), h, "FastEthernet0")

    # --- Branch: NAT to the Internet, GRE + OSPF to head office -------------------------------------
    c = head("BRANCH", dom) + ["ip dhcp excluded-address %s %s" % (a(200, 1), a(200, 50)), "ip dhcp pool BRANCH",
                               " network %s %s" % (a(200, 0), M24), " default-router " + a(200, 1), " dns-server " + dns, "!"]
    c += intf("Tunnel0", "description GRE TO HEAD OFFICE", ip(a(254, 14), M30), "ip nat inside",
              "tunnel source " + G + "0", "tunnel destination 198.51.100.2")
    c += intf(G + "0", "description WAN TO ISP2", ip("198.51.100.6", M30), "ip nat outside", "duplex auto", "speed auto")
    c += intf(G + "1", "description LAN", ip(a(200, 1), M24), "ip nat inside", "duplex auto", "speed auto")
    c += intf(G + "2", "no ip address", "shutdown")
    c += ["router ospf 1", " router-id 20.20.20.20", " log-adjacency-changes", " passive-interface " + G + "1",
          " network %s 0.0.0.255 area 0" % a(200, 0), " network %s 0.0.0.3 area 0" % a(254, 12), "!",
          "ip nat inside source list 1 interface %s0 overload" % G, "ip classless", "ip route 0.0.0.0 0.0.0.0 198.51.100.5", "!",
          "access-list 1 permit %s 0.0.0.255" % a(200, 0), "!"]
    br = t.device("r2911", "BRANCH", 1060, 90, c + tail(log), {G + "0": ("198.51.100.6", M30), G + "1": (a(200, 1), M24)})
    c = head("BRANCH-SW", dom)
    for i in range(1, 25):
        c += intf(F + str(i), "switchport mode access", "spanning-tree portfast")
    bsw = t.device("sw2960", "BRANCH-SW", 1240, 90, c + tail())
    n.connect(isp2, G + "2", br, G + "0")
    n.connect(br, G + "1", bsw, G + "1")
    for i in range(2):
        pc = t.host("pc", "BRANCH-PC%d" % (i + 1), 1380 + 100 * i, 40, a(200, 11 + i), a(200, 1), dns)
        n.connect(bsw, F + str(i + 1), pc, "FastEthernet0")
    t.wifi("BRANCH", spec["ssid"] + "-BRANCH", 1580, 40, bsw, F + "10")

    for nx, ny, text in ((60, 20, spec["title"]), (60, 180, "WAN EDGE  AS %d" % asn), (60, 320, spec["site"] + " CORE"),
                         (60, 440, "ACCESS LAYER"), (1000 + dx, 320, "DATA CENTRE + DMZ"), (ox + 190, 215, spec["ot"]),
                         (1060, 20, spec["branch"] + " (GRE OVER ISP2)")):
        n.note(nx, ny, text)

    n.save(os.path.join(LAB, spec["file"] + ".pkt"))
    out = os.path.join(LAB, "configs", spec["file"])
    os.makedirs(out, exist_ok=True)
    for name, lines in t.cfg.items():
        with open(os.path.join(out, name + ".txt"), "w", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
    print("%s.pkt: %d devices, %d links" % (spec["file"], len(n.devices), len(n.links)))


if __name__ == "__main__":
    for number, network in enumerate(NETWORKS, start=1):
        build(network, seed=20 + number)
