"""Tiny Packet Tracer topology builder: clones real device templates, wires links, injects configs.

Usage:
    net = Net("Soteks")
    r1 = net.add("r4331", "HQ-R1", 400, 100, config=[...], ports_ip={"GigabitEthernet0/0/0": ("10.0.0.1", "255.255.255.252")})
    net.connect(r1, "GigabitEthernet0/0/1", sw, "GigabitEthernet0/1")
    net.save("out.pkt")
"""
import copy
import os
import random
import re
import sys
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkt_codec  # noqa: E402

TPL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")


# Ordered port names, matching the order of <PORT> elements inside each template.
PORTS = {
    "pc": ["FastEthernet0"],
    "server": ["FastEthernet0"],
    "laptop": [],
    "phone": [],
    "ap": ["Port 0", "Port 1"],
    "lap": ["GigabitEthernet0", "Port 1"],
    "sw2960": ["FastEthernet0/%d" % i for i in range(1, 25)] + ["GigabitEthernet0/1", "GigabitEthernet0/2"],
    "sw3560": ["FastEthernet0/%d" % i for i in range(1, 25)] + ["GigabitEthernet0/1", "GigabitEthernet0/2"],
    "ie2000": ["FastEthernet1/%d" % i for i in range(1, 9)] + ["GigabitEthernet1/1", "GigabitEthernet1/2"],
    "r1941": ["GigabitEthernet0/0", "GigabitEthernet0/1"],
    "r2911": ["GigabitEthernet0/0", "GigabitEthernet0/1", "GigabitEthernet0/2"],
    "r4331": ["GigabitEthernet0/0/0", "GigabitEthernet0/0/1", "GigabitEthernet0/0/2"],
    "asa5505": ["Ethernet0/%d" % i for i in range(8)],
    "wlc": ["Management", "Port 1", "Port 2", "Port 3", "Port 4"],
    "ipphone": ["Switch", "PC"],
    "cloud": [],
}

# Same cable class on both ends -> crossover; mixed -> straight-through
SWITCHLIKE = {"sw2960", "sw3560", "ie2000"}
HOSTLIKE = {"pc", "server", "r1941", "r2911", "r4331", "asa5505"}

# Interfaces whose IP lives in the <PORT> element (routers, L3 ports)
ROUTERS = {"r1941", "r2911", "r4331", "asa5505"}

_NO_CONFIG = {"pc", "server", "laptop", "phone", "ap", "lap", "wlc", "ipphone", "cloud"}


class Dev:
    def __init__(self, net, key, name, x, y, el):
        self.net, self.key, self.name, self.x, self.y, self.el = net, key, name, x, y, el
        self.ref = el.find("ENGINE/SAVE_REF_ID").text
        self.dev_addr = int(el.find("WORKSPACE/LOGICAL/DEV_ADDR").text)

    def port_index(self, port):
        names = PORTS[self.key]
        if port not in names:
            raise ValueError("%s (%s) has no port %r" % (self.name, self.key, port))
        return names.index(port)


class Net:
    def __init__(self, title, seed=1):
        self.title = title
        self.rng = random.Random(seed)
        self.root = ET.parse(os.path.join(TPL, "base.xml")).getroot()
        self.devices = []
        self.links = []
        self.notes = []
        self._mac = 0x00E0F9000000 + seed * 0x10000
        self._mem = 2897000000000 + seed * 100000000
        self._ser = 0
        self._used_ports = set()
        lines = open(os.path.join(TPL, "physical_path.txt")).read().split("\n")
        self.phys, self.phys_parent = lines[0], lines[1]

    # -- helpers ------------------------------------------------------------
    def _next_mem(self):
        self._mem += 8 + self.rng.randrange(0, 4) * 8
        return self._mem

    def _next_mac(self):
        self._mac += 1
        h = "%012X" % self._mac
        return "%s.%s.%s" % (h[0:4], h[4:8], h[8:12])

    @staticmethod
    def _eui64(mac):
        h = mac.replace(".", "")
        b = [int(h[i:i + 2], 16) for i in range(0, 12, 2)]
        b[0] ^= 2
        g = ["%X" % ((b[0] << 8) | b[1]), "%X" % ((b[2] << 8) | 0xFF), "%X" % ((0xFE << 8) | b[3]), "%X" % ((b[4] << 8) | b[5])]
        return "FE80::" + ":".join(g)

    # -- device -------------------------------------------------------------
    def add(self, key, name, x, y, config=None, vlans=None, ip=None, ports_ip=None, port_desc=None):
        """ip=(addr, mask, gateway, dns, dhcp) for hosts; ports_ip={port:(addr,mask)} for L3 devices."""
        el = copy.deepcopy(ET.parse(os.path.join(TPL, key + ".xml")).getroot())
        eng = el.find("ENGINE")
        eng.find("NAME").text = name
        # unique MACs on every port (and EUI-64 link-local derived from them)
        remap = {}
        # Packet Tracer derives SVI MACs from the base MAC's prefix (..0001, ..0002), so each device needs its own prefix
        prefix = (self._mac >> 16) + 1
        self._mac = prefix << 16 | 0x1000
        for p in el.iter("PORT"):
            for tag in ("MACADDRESS", "BIA"):
                t = p.find(tag)
                if t is not None and t.text:
                    remap.setdefault(t.text, self._next_mac())
                    t.text = remap[t.text]
            ll = p.find("IPV6_DEFAULT_LINK_LOCAL")
            m = p.find("MACADDRESS")
            if ll is not None and m is not None and m.text:
                ll.text = self._eui64(m.text)
        # other MAC-looking values inside the engine (bridge/system MACs)
        done = set(remap.values())
        self._mac = prefix << 16 | 0x20F0
        for t in el.iter():
            if t.text and re.fullmatch(r"[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}", t.text.strip()):
                v = t.text.strip()
                if v in done:
                    continue
                remap.setdefault(v, self._next_mac())
                t.text = remap[v]
        uu = {}
        for t in el.iter():
            if t.text and re.fullmatch(r"\{[0-9a-f-]{36}\}", t.text.strip()):
                uu.setdefault(t.text.strip(), "{%s}" % uuid.UUID(int=self.rng.getrandbits(128), version=4))
                t.text = uu[t.text.strip()]
        sn = eng.find("SERIALNUMBER")
        if sn is not None:
            self._ser += 1
            sn.text = "PTT%07d-" % (8100000 + self.rng.randrange(0, 99999) + self._ser)
        ref = "save-ref-id:%d" % self.rng.getrandbits(63)
        sr = eng.find("SAVE_REF_ID")
        if sr is None:
            sr = ET.SubElement(eng, "SAVE_REF_ID")
        sr.text = ref
        # workspace
        ws = el.find("WORKSPACE")
        lg = ws.find("LOGICAL")
        lg.find("X").text, lg.find("Y").text = str(x), str(y)
        lg.find("MEM_ADDR").text = str(self._next_mem())
        lg.find("DEV_ADDR").text = str(self._next_mem())
        ws.find("PHYSICAL").text = self.phys
        pc = ws.find("PHYSICAL_CPUR")
        if pc is not None:
            pc.find("PARENT_PATH").text = self.phys_parent
            pc.find("X_PN").text = "%.4f" % (0.05 + 0.9 * (x % 1400) / 1400)
            pc.find("Y_PN").text = "%.4f" % (0.05 + 0.9 * (y % 900) / 900)
        d = Dev(self, key, name, x, y, el)
        self.devices.append(d)
        if config is not None:
            self._set_config(d, config)
        if vlans:
            self._set_vlans(d, vlans)
        if ip:
            self._set_host_ip(d, *ip)
        if ports_ip:
            self._set_port_ips(d, ports_ip)
        sysn = eng.find("SYS_NAME")
        if sysn is not None:
            sysn.text = name
        return d

    def _set_config(self, d, lines):
        rc = d.el.find("ENGINE/RUNNINGCONFIG")
        for c in list(rc):
            rc.remove(c)
        for ln in lines:
            ET.SubElement(rc, "LINE").text = ln

    def _set_vlans(self, d, vlans):
        v = d.el.find("ENGINE/VLANS")
        have = {x.get("number") for x in v}
        for num, nm in vlans.items():
            if str(num) not in have:
                ET.SubElement(v, "VLAN", {"name": nm, "number": str(num), "rspan": "0"})

    def _set_host_ip(self, d, addr, mask, gw="", dns="", dhcp=False):
        p = d.el.find(".//PORT")
        for tag, val in (("IP", addr), ("SUBNET", mask), ("PORT_GATEWAY", gw), ("PORT_DNS", dns)):
            t = p.find(tag)
            if t is not None:
                t.text = val
        # Packet Tracer routes with these device-level copies; a stale template gateway breaks every off-subnet ping
        d.el.find("ENGINE/GATEWAY").text = gw
        d.el.find("ENGINE/DNS_CLIENT/SERVER_IP").text = dns
        t = p.find("PORT_DHCP_ENABLE")
        if t is not None:
            t.text = "true" if dhcp else "false"
        if dhcp:
            for tag in ("IP", "SUBNET"):
                p.find(tag).text = ""

    def _set_port_ips(self, d, ports_ip):
        plist = d.el.findall(".//PORT")
        for port, (addr, mask) in ports_ip.items():
            p = plist[d.port_index(port)]
            p.find("IP").text, p.find("SUBNET").text = addr, mask

    # -- links --------------------------------------------------------------
    def connect(self, a, pa, b, pb, cable=None):
        for dev, port in ((a, pa), (b, pb)):
            dev.port_index(port)
            k = (dev.name, port)
            if k in self._used_ports:
                raise ValueError("port already used: %s %s" % k)
            self._used_ports.add(k)
        if cable is None:
            same = (a.key in SWITCHLIKE and b.key in SWITCHLIKE) or (a.key in HOSTLIKE and b.key in HOSTLIKE)
            cable = "eCrossOver" if same else "eStraightThrough"
        self.links.append((a, pa, b, pb, cable))

    def note(self, x, y, text):
        self.notes.append((x, y, text))

    # -- output -------------------------------------------------------------
    def to_xml(self):
        root = self.root
        devs = root.find("NETWORK/DEVICES")
        for d in self.devices:
            devs.append(d.el)
        links = root.find("NETWORK/LINKS")
        for a, pa, b, pb, cable in self.links:
            L = ET.SubElement(links, "LINK")
            ET.SubElement(L, "TYPE").text = "eCopper"
            c = ET.SubElement(L, "CABLE")
            for tag, val in (
                ("LENGTH", "1"), ("FUNCTIONAL", "true"),
                ("FROM", a.ref), ("PORT", pa), ("TO", b.ref), ("PORT", pb),
                ("FROM_DEVICE_MEM_ADDR", str(a.dev_addr)), ("TO_DEVICE_MEM_ADDR", str(b.dev_addr)),
                ("FROM_PORT_MEM_ADDR", str(self._next_mem())), ("TO_PORT_MEM_ADDR", str(self._next_mem())),
                ("GEO_VIEW_COLOR", "#6ba72e"), ("IS_MANAGED_IN_RACK_VIEW", "false"), ("TYPE", cable),
            ):
                ET.SubElement(c, tag).text = val
        notes = root.find("PHYSICALWORKSPACE/NOTES")
        for n in list(notes):
            notes.remove(n)
        for x, y, text in self.notes:
            n = ET.SubElement(notes, "NOTE", {"uuid": "{%s}" % uuid.UUID(int=self.rng.getrandbits(128), version=4)})
            for tag, val in (("X", x), ("Y", y), ("Z", 40000), ("NOTECLUSTERID", "1-1"), ("MEM_ADDR", self._next_mem())):
                if tag == "NOTECLUSTERID":
                    ET.SubElement(n, "TEXT", {"translate": "true"}).text = text
                ET.SubElement(n, tag).text = str(val)
        # Root-cause fix: the base file's saved ping PDUs reference device IDs that no longer exist;
        # Packet Tracer then silently refuses to open a window. Drop them.
        for sc in root.findall("SCENARIOSET/SCENARIO"):
            for pdu in sc.findall("PDU"):
                sc.remove(pdu)
        # drop stale per-file state
        for tag in ("COMMAND_LOGS",):
            e = root.find(tag)
            if e is not None:
                for c in list(e):
                    e.remove(c)
        rf = root.find("OPTIONS/RECENT_FILES")
        if rf is not None:
            for c in list(rf):
                rf.remove(c)
        return ET.tostring(root, encoding="utf-8")

    def save(self, path):
        data = pkt_codec.encode_pkt(self.to_xml())
        with open(path, "wb") as f:
            f.write(data)
        return len(data)
