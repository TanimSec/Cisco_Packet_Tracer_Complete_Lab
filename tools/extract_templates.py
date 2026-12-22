"""Extract one real DEVICE element per model from existing .pkt files into tools/templates/.

Sources: the lab's own t*.pkt files plus the examples bundled with Cisco Packet Tracer
(set PT_SAVES if PT is installed elsewhere). Run once; the builders only need templates/.
"""
import os
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(__file__))
import pkt_codec  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
PT_SAVES = os.environ.get("PT_SAVES", r"C:\Program Files\Cisco Packet Tracer 9.0.1\saves")
OUT = os.path.join(HERE, "templates")

# key -> (model, ENGINE/TYPE text, source file)
SOURCES = {
    "pc": ("PC-PT", "Pc", os.path.join(LAB, "t3_router.pkt")),
    "server": ("Server-PT", "Server", os.path.join(LAB, "t9_http.pkt")),
    "laptop": ("Laptop-PT", "Laptop", os.path.join(LAB, "t5_ap_switch.pkt")),
    "phone": ("SMARTPHONE-PT", "Pda", os.path.join(LAB, "t5_ap_switch.pkt")),
    "ap": ("AccessPoint-PT", "AccessPoint", os.path.join(LAB, "t5_ap_switch.pkt")),
    "sw2960": ("2960-24TT", "Switch", os.path.join(LAB, "t3_router.pkt")),
    "r1941": ("1941", "Router", os.path.join(LAB, "t3_router.pkt")),
    "r2911": ("2911", "Router", os.path.join(PT_SAVES, "01 Networking", "IOS_15", "isrg2_devices_licenses.pkt")),
    "r4331": ("ISR4331", "Router", os.path.join(PT_SAVES, "03 Cybersecurity", "DAI", "dai_sample.pkt")),
    "sw3560": ("3560-24PS", "MultiLayerSwitch", os.path.join(PT_SAVES, "01 Networking", "Wireless", "Wireless LAN", "WLC", "wlc_2504_startup_wizard.pkt")),
    "ie2000": ("IE-2000", "Switch", os.path.join(PT_SAVES, "01 Networking", "DHCP", "dhcp_port_based_address_allocation_ie2000.pkt")),
    "asa5505": ("5505", "ASA", os.path.join(PT_SAVES, "03 Cybersecurity", "ASA", "asa_clientless_vpn.pkt")),
    "wlc": ("WLC-2504", "WirelessLanController", os.path.join(PT_SAVES, "01 Networking", "Wireless", "Wireless LAN", "WLC", "wlc_2504_startup_wizard.pkt")),
    "lap": ("LAP-PT", "LightWeightAccessPoint", os.path.join(PT_SAVES, "01 Networking", "Wireless", "Wireless LAN", "WLC", "wlc_pt_simple_wlan_wep_authen.pkt")),
    "ipphone": ("7960", "IpPhone", os.path.join(PT_SAVES, "01 Networking", "VoIP", "voip_local_all_phone_devices.pkt")),
    "cloud": ("Cloud-PT", "Cloud", os.path.join(PT_SAVES, "01 Networking", "EIGRP", "eigrp_fr_no_broadcast_preconfigured.pkt")),
}


def main():
    os.makedirs(OUT, exist_ok=True)
    cache = {}
    for key, (model, typ, src) in SOURCES.items():
        if src not in cache:
            cache[src] = ET.fromstring(pkt_codec.decode_pkt(open(src, "rb").read()))
        root = cache[src]
        for dev in root.find("NETWORK/DEVICES"):
            t = dev.find("ENGINE/TYPE")
            if t is not None and t.get("model") == model and t.text == typ:
                ET.ElementTree(dev).write(os.path.join(OUT, key + ".xml"), encoding="utf-8")
                print("ok  ", key, model)
                break
        else:
            print("MISS", key, model, src)
    # base skeleton: header/options/physical workspace of a known-good 8.0 file, devices+links removed
    base = cache.setdefault(
        os.path.join(LAB, "t3_router.pkt"),
        ET.fromstring(pkt_codec.decode_pkt(open(os.path.join(LAB, "t3_router.pkt"), "rb").read())),
    )
    keep = base.find("NETWORK/DEVICES")[0]  # first PC keeps a valid PHYSICAL path for reuse
    phys = keep.find("WORKSPACE/PHYSICAL").text
    parent = keep.find("WORKSPACE/PHYSICAL_CPUR/PARENT_PATH").text
    open(os.path.join(OUT, "physical_path.txt"), "w").write(phys + "\n" + parent + "\n")
    for el in list(base.find("NETWORK/DEVICES")):
        base.find("NETWORK/DEVICES").remove(el)
    for el in list(base.find("NETWORK/LINKS")):
        base.find("NETWORK/LINKS").remove(el)
    ET.ElementTree(base).write(os.path.join(OUT, "base.xml"), encoding="utf-8")
    print("base ok")


if __name__ == "__main__":
    main()
