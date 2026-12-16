# Sonar

Passive network listening with a live map, for Mac, Linux and Windows. Sonar listens to the announcements every device makes and draws networks, VLANs, routers and devices as it finds them. It also runs a few active scans, only when you ask.

![Map of the networks, with their gateways and device types](docs/networks.png)

## Screenshots

The network in these pictures is invented: names, addresses and devices are not real.

**Devices**: every device with its protocols. Select one to see who it talks to, its open ports and the switch port it is plugged into.

![Devices view with a NAS selected and its links to the cameras](docs/devices.png)

**Switches and links**: how switches are connected and what is plugged into each port.

![Switches view with the port table of one switch](docs/switches.png)

**Protocols**: what is spoken on the network, what it is for and which services are unencrypted.

![Protocols view](docs/protocols.png)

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

Optional: `nmap` for service versions in port scans, Chrome, Edge or Chromium for the PDF report.

## What it does

- **Listen**: passive, never transmits. On a normal port it hears announcements only; on a mirror port it also shows who talks to whom.
- **Find devices**: ARP search on the network this computer is connected to and, with the 802.1Q tag added to its packets, on the VLANs the switch port carries. On Linux tagged VLANs need `sudo setcap cap_net_raw+ep` on the program; on Mac, access to the capture devices (ChmodBPF, from Wireshark).
- **Identify devices**: asks for name, model and services (mDNS, SSDP, NetBIOS, DNS, web page title). Never tries passwords. Like port scans, it can work inside tagged VLANs, with an address from DHCP or one you type.
- **Read switches**: links between switches, ports, errors and which port each device is plugged into. From one switch it continues to the neighbours it announces, and adds the networks behind the routers. Needs read-only SNMP v2c. The community is never saved.
- **Check port errors**: reads the error counters of a switch twice and splits them by type (CRC, collisions, discards…): which ones are growing now, and the likely cause. Needs read-only SNMP v2c.
- **Address grid**: click a network to see every address as a cell: seen, gateway, asked for but never heard, used by several devices, not seen.
- **Switch ports**: a drawing of the ports with what is plugged in, and a cabling table for Excel to complete with patch panel, outlet and room.
- **Customer and site** on every session, and a search across saved sessions by device name, IP or MAC too.
- **Scan ports**: open ports, with versions if `nmap` is installed.
- **Sessions**: every session is saved. Reopen it later, continue its scans or pass its `session.json` to a colleague.
- **Compare**: what is new, missing or changed since an earlier session.
- **Export**: PDF, PNG, HTML, CSV and an editable draw.io file.

Device types are likely guesses, based on announcements and network card vendors.

## Use it responsibly

The active scans transmit and ask for confirmation first. Run them only on networks you own or are authorised to test: security systems may report them as an attack. Industrial devices that Sonar recognises are only scanned one at a time, because some PLCs freeze when queried.

Sessions stay on your computer and contain details of the network: treat them as confidential.

## License

Free to use, also for business. Modifying the code, reusing parts of it and redistributing it are not allowed: see [LICENSE](LICENSE). The source is public so that you can check what the program does.

## Build

Needs Go 1.27 or later. No external libraries.

```bash
go build -o sonar ./ascolto
```

On a Mac, `bash scripts/costruisci.sh` builds the app and the Linux and Windows files into `dist/` (Apple command line tools needed). Code comments are in Italian.
