# Cisco Packet Tracer Labs

This repository contains a collection of Cisco Packet Tracer (`.pkt`) lab files. These labs are designed to take you from a basic interface overview to advanced network simulations, including routing, wireless configurations, server protocols, and Internet of Things (IoT) integration.

**Contents:** [Learning path](#learning-path) · [Lab files](#lab-scenarios--file-mapping) · [How to use](#how-to-use) · [Enterprise networks](#enterprise-networks-t11---t13)

## Learning path

```mermaid
flowchart LR
  A[Two PCs<br/>t1] --> B[Switch and router<br/>t2, t3] --> C[Wireless<br/>t4, t5] --> D[Services<br/>DHCP, email, FTP, web<br/>t6 to t9] --> E[IoT<br/>t10] --> F[Full company networks<br/>t11 to t13]
```

## Lab Scenarios & File Mapping

| Topic / Lab Scenario | File Name |
| :--- | :--- |
| **Interface Overview** - Exploring the Cisco Packet Tracer interface | `00_interface.pkt` |
| **T1: Basic Connection** - Connection between 2 computers | `t1_pc2pc.pkt` |
| **T2: Switch Topology** - Connection through a switch | `t2_switch.pkt` |
| **T3: Routing** - Connect 2 switches with different IP ranges using a router | `t3_router.pkt` |
| **T4: Wireless Basics** - Wireless connections using an Access Point | `t4_wireless.pkt` |
| **T5: Wireless to Wired** - Connect the Access Point to a switch | `t5_ap_switch.pkt` |
| **T6: DHCP Services** - Simulate DHCP in Cisco Packet Tracer | `t6_dhcp.pkt` |
| **T7: Email Services** - Simulate Email Server in Cisco Packet Tracer | `t7_email.pkt` |
| **T8: FTP Services** - Simulate FTP in Cisco Packet Tracer | `t8_ftp.pkt` |
| **T9: Web Services** - Simulate HTTP in Cisco Packet Tracer | `t9_http.pkt` |
| **T10: IoT Integration** - Simulate IoT in Cisco Packet Tracer | `t10_iot.pkt` |
| **Enterprise (small)** - Zagato Fashions: 1 core, head office, sewing floor, showroom | `t11_zagato_fashions.pkt` |
| **Enterprise (medium)** - Soteks Label Technologies Limited: 2 cores with HSRP, print plant, sales office | `t12_soteks_label_technologies.pkt` |
| **Enterprise (large)** - Campus: 2 cores with HSRP, 6 access blocks, building management, city campus | `t13_campus.pkt` |

## How to Use
1. Ensure you have the required version of **Cisco Packet Tracer** installed.
2. Open the `.pkt` files sequentially to follow along with the networking concepts.
3. Switch between **Realtime** and **Simulation** modes to observe packet traffic for each scenario.

## Enterprise Networks (t11 - t13)
All three share one design at different sizes. This is the shape of the two larger ones:

```mermaid
flowchart TD
  I1[ISP 1] -- eBGP --> E1[Edge router 1]
  I2[ISP 2] -- eBGP --> E2[Edge router 2]
  E1 & E2 -- OSPF --> C1[Core switch 1]
  E1 & E2 -- OSPF --> C2[Core switch 2]
  C1 <-- HSRP and LACP --> C2
  C1 & C2 --> A[Access switches<br/>staff VLANs, guest Wi-Fi]
  C1 & C2 --> S[Data centre and DMZ<br/>DNS, web, FTP, syslog]
  C1 & C2 --> F[ASA firewall] --> O[OT zone<br/>SCADA and HMIs]
  E2 -. GRE tunnel .- B[Branch office]
```


* **WAN:** two ISPs, eBGP from each edge router, NAT/PAT, static NAT for the DMZ web server (`203.0.113.9`)
* **Core:** 3560 L3 switches, OSPF area 0, inter-VLAN routing, DHCP; HSRP and LACP EtherChannel in t12 and t13
* **Access:** 2960 switches, VLANs, Rapid PVST+, port security, BPDU guard, DHCP snooping, guest Wi-Fi
* **Data centre / DMZ:** DNS, NTP, syslog, intranet web, FTP, public web; ACLs isolate DMZ and guests
* **OT zone:** ASA 5505 firewall in front of an IE-2000 industrial switch, SCADA server and HMIs
* **Branch:** GRE tunnel over ISP2 with OSPF

Addressing is `10.<site>.<vlan>.0/24` (Soteks 10, Zagato 20, Campus 30); the gateway is always `.1`.
Login is `admin` / `cisco`, enable secret `cisco`. **Lab use only.** Before using SSH, run `crypto key generate rsa` on the device.
Per-device configurations are in `configs/`.

Wait about a minute after opening for the network to converge; the first few pings on a new path can time out while ARP resolves.
Suggested tests from an office PC: `ping 8.8.8.8`, `ping 10.<site>.200.11` (branch), browse `www.internet.lab`;
on EDGE1 `show ip bgp summary`, `show ip ospf neighbor`, `show ip nat translations`; on CORE1 `show standby brief`.

Rebuild: `pip install twofish`, then `python tools/build_networks.py`. Check a file opens: `python tools/ptcheck.py <file.pkt>`.


## Contact

Made by **Tasnim Rahman Tanim** · [GitHub](https://github.com/TanimSec) · [LinkedIn](https://www.linkedin.com/in/contacttasnimrahmantanim)
