# Sonar

Passive network listening with a live map, for Mac, Linux and Windows. Sonar listens to the announcements every device makes and draws networks, VLANs, routers and devices as it finds them. When you ask, and only then, it also scans: silent devices, names and models, switches, port errors, open ports.

One file, nothing to configure, no account, no cloud: everything stays on your computer.

![Map of the networks, with their gateways and device types](docs/networks.png)

**Contents**: [Download](#download) · [Quick start](#quick-start) · [Features](#features) · [Limits](#limits) · [Use it responsibly](#use-it-responsibly) · [License](#license) · [Build](#build)

The network in these pictures is invented: names, addresses and devices are not real.

## Download

Get the latest files from [Releases](https://github.com/grandir66/sonar/releases/latest).

| File | For |
| --- | --- |
| `Sonar-mac.zip` | Mac with macOS 13 or later, Apple and Intel |
| `sonar-linux-amd64` | Linux on normal PCs and servers |
| `sonar-linux-arm64` | Linux on ARM (Raspberry Pi and similar) |
| `sonar-windows-amd64.exe` | Windows 10 and 11, 64 bit (new, still little tested) |

**Mac**: unzip and drag Sonar to Applications. The app is not signed with an Apple account, so macOS blocks it the first time: allow it in System Settings, Privacy & Security, "Open Anyway". When you press Start, macOS may ask for the administrator password, needed to read network traffic.

**Linux**: needs `tcpdump`. Then:

```bash
chmod +x sonar-linux-amd64 && sudo ./sonar-linux-amd64
```

**Windows**: install [Wireshark](https://www.wireshark.org/download.html) and leave Npcap selected: Sonar uses both. Then double-click `sonar-windows-amd64.exe`. The program is not signed, so SmartScreen may stop it: "More info", "Run anyway". The map opens in the browser; keep the black window open, closing it closes Sonar. Many Windows network cards hide VLAN tags: if tagged VLANs do not show up, use a Mac or Linux.

Sonar prints a local address to open in the browser. The page is only reachable from the same computer.

Optional: `nmap` for service versions and for the Deep scan, Chrome, Edge or Chromium for the PDF report.

## Quick start

1. Choose the network interface and press **Start**. The map fills in while Sonar listens.
2. Press **Scan the network…** to find silent devices, read the switches and more. Each scan says what it sends and waits for your confirmation.
3. Press **Export…** for the report, the drawings and the tables.

## Features

### Listening

- **Passive**: listening never transmits.
- **Two modes**: *Announcements*, on any normal port, and *Everything*, on a mirror (SPAN) port, which also shows who talks to whom and with which service. The content of the traffic is never saved.
- **Networks and VLANs**: tagged and untagged networks, their gateways, and which router serves each one.
- **Devices**: name, addresses, MAC, vendor, protocols and likely type: PCs, servers, switches, access points, printers, cameras, phones, NAS, industrial devices. You can correct the name and the type by hand.
- **Protocols**: ARP, DHCP, mDNS, SSDP, LLMNR, NetBIOS, LLDP, CDP, MNDP, STP, VRRP, HSRP, OSPF, EIGRP and others, with industrial ones such as PROFINET, EtherCAT, EtherNet/IP, Modbus, BACnet, KNX and OPC UA.
- **Captures from elsewhere**: opens `.pcap` and `.pcapng` files.

### Views

**Networks**: every network with its devices as symbols, and the routers that join them (picture above).

**Devices**: select one to see who it talks to, its open ports and the switch port it is plugged into.

![Devices view with a NAS selected and its links to the cameras](docs/devices.png)

**Switches and links**: how switches are connected, with ports and speeds, and the devices under the port they use: virtual machines behind their server, wireless devices behind their access point, and a likely unmanaged switch where several devices share a port.

![Switches view with the devices on each port](docs/switches.png)

**Protocols**: what is spoken on the network, what it is for and which services are unencrypted.

![Protocols view](docs/protocols.png)

**List**: all devices in a table. Filters by VLAN, type and protocol, and a search by IP, name, MAC or vendor.

### Address grid

Click a network to see every address as a cell: seen, gateway, asked for but never heard, used by several devices, not seen.

![Address grid of a network](docs/addresses.png)

### Inventory

One row for each real device: manufacturer, model, serial number, firmware, and how Sonar knows it. Modules and stacked switches are listed under their switch. **Inventory for Excel** adds columns to complete with location, asset tag and warranty. You can correct any value by hand.

![Inventory with manufacturer, model, serial number and firmware](docs/inventory.png)

### Switch ports and cabling

The **Ports** view shows one switch at a time: a drawing of its ports, then for each one what is plugged in, state, speed, VLANs, PoE, and how Sonar knows it. Filters find ports free for 30 days, with several devices, not identified or to check. Click a port to see every address heard there. How much is shown depends on what the switch provides. **Cabling table for Excel** creates a table to complete with patch panel, outlet and room.

![Drawing of the ports of a switch, one of them with errors](docs/ports.png)

### Scans, only when you ask

| Scan | What it does |
| --- | --- |
| **Find devices** | ARP search on the network of this computer and on the tagged VLANs the switch port carries. |
| **Identify devices** | Asks for name, model and services (mDNS, SSDP, NetBIOS, DNS, web page title). Never tries passwords. |
| **Read switches** | Links, ports, errors, VLANs and which port each device is plugged into. From one switch it continues to the neighbours it announces, and adds the networks behind the routers. |
| **Find the port** | For switches that do not say on which port they see each device: sends two short bursts of packets to a device and watches which port counter grows. It works for devices in the same network as this computer, with any brand that provides the standard counters. New, still little tested. |
| **Read product data** | Manufacturer, model, serial number and firmware, with read-only SNMP and with what devices tell without a password: printers (IPP), UPnP, server management (iLO, iDRAC), cameras that allow it (ONVIF). Not every device gives a serial number. New, still little tested. |
| **Check port errors** | Reads the error counters of a switch twice and splits them by type (CRC, collisions, discards…): which are growing now, and the likely cause. |
| **Scan ports** | Open ports, with service versions if `nmap` is installed. |
| **Deep scan** | On up to 10 devices ticked in the list: computer name, domain, Windows version, databases, certificates, likely operating system, weak points, or all 65,535 ports. Needs `nmap`. |
| **Read Proxmox** | The whole cluster, from the address of any node. With the root password, used once and never saved: nodes, virtual machines and containers, snapshots, storage, networks, backups and failed jobs, disk health, ZFS and RAID, temperatures, memory errors, serial numbers. Virtual machines are matched with the devices on the map. Read-only. |
| **Read VMware** | From a vCenter or a single ESXi, with a read-only user: hosts, virtual machines, snapshots, datastores, networks, VMware Tools, alarms, hardware sensors, free space inside the machines. Right-click any device to read it as a hypervisor. |
| **Read Active Directory** | From a domain controller, with a normal user of the domain: who controls the domain and through which groups, unused users and computers, about 60 security checks with what to do, groups, controllers, password rules, policies, trusts, sites and DNS zones. Passwords are never read. Optionally, with a domain administrator, it also checks inside every controller: updates, LDAP and SMB signing, NTLMv1, WDigest, print service, audit, passwords left in the policies. |
| **Find the Internet path** | The routers on the way to the Internet. |

- *Read switches*, *Find the port*, *Check port errors* and the SNMP part of *Read product data* need read-only SNMP v2c. The community is never saved.
- *Find*, *Identify* and *Scan ports* also work inside tagged VLANs. The last two use an address from DHCP or one you type.
- Right-click a switch to continue the scan from there, with another community if needed.
- Tagged VLANs need `sudo setcap cap_net_raw+ep` on the program on Linux, and access to the capture devices on Mac (ChmodBPF, from Wireshark).

### Things to check

Sonar points out what deserves a look: an address used by several devices, an address many devices ask for and nobody answers, Telnet and other unencrypted services, switch ports with errors.

### Sessions

- Every session is saved by itself. Reopen it, continue its scans, or pass its `session.json` to someone else.
- Give each session a **customer** and a **site**, and search the saved ones by customer, site, device name, IP or MAC.
- **Compare** two sessions: devices that are new, missing or changed, with their addresses, switch ports and open ports.

### Upload, only on authorised computers

If your organisation runs its own archive, it can give you an authorisation code. Enter it from **Sessions… → Registration code…** (on the Mac also from the Sonar menu) and an **Upload…** button appears.

- Without a code there is no button and nothing can be sent.
- You choose the customer, see what is sent and where, then confirm. Nothing is uploaded on its own.
- The code is checked with the archive, then tied to that computer: it does not work on any other one. It is never in sessions or exports.
- Every upload is signed with a key that never leaves the computer.

### Export

| File | Content |
| --- | --- |
| `report.pdf`, `report.html` | The full report, with the drawings |
| `map`, `device-map` (PNG and SVG) | The drawings |
| `network ….drawio` | An editable [draw.io](https://www.drawio.com) file with three pages: switches and links, networks, devices. A new file every time, so your changes are not lost |
| `inventory.csv`, `connections.csv` | Devices, and who talks to whom |
| `switch-ports.csv`, `port-errors.csv` | If the switches were read |
| `comparison.csv` | If two sessions were compared |
| `products.csv`, `inventory ….xlsx` | The inventory; the Excel file comes from the button in the Inventory view |
| `cabling ….xlsx` | From the cabling button, in the Ports view |

## Limits

- Device types and the use of each network are likely guesses, based on announcements and network card vendors. Sonar says how it got there.
- "Not seen" does not mean free: an address or a port can belong to something that is switched off.
- On a Wi-Fi connection you usually see one network only. Tagged VLANs need a switch port that carries them.
- Links between switches need SNMP: without it, only the switch you are plugged into is known.
- Port errors, stacked switches and some vendors still have little testing on real equipment. Windows is new and little tested too.

## Use it responsibly

The active scans transmit and ask for confirmation first. Run them only on networks you own or are authorised to test: security systems may report them as an attack. Industrial devices that Sonar recognises are only scanned one at a time, because some PLCs freeze when queried.

Sessions stay on your computer, unless you upload one yourself, and contain details of the network: treat them as confidential.

## License

Free to use, also for business. Modifying the code, reusing parts of it and redistributing it are not allowed: see [LICENSE](LICENSE). The source is public so that you can check what the program does.

## Build

Needs Go 1.27 or later. No external libraries.

```bash
go build -o sonar ./ascolto
```

On a Mac, `bash scripts/costruisci.sh` builds the app and the Linux and Windows files into `dist/` (Apple command line tools needed). Code comments are in Italian.
