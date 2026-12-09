"""Pure-stdlib pcap parser: flows + DNS queries from tcpdump captures."""
from __future__ import annotations

import ipaddress
import os
import struct
from collections import defaultdict
from pathlib import Path

from . import collectors


def read_pcap(path):
    """Return (linktype, [(ts, frame), ...])."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        return 1, []
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":      # little-endian, microsecond
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":    # big-endian, microsecond
        endian = ">"
    elif magic == b"\x4d\x3c\xb2\xa1":    # little-endian, nanosecond
        endian = "<"
    elif magic == b"\xa1\xb2\x3c\x4d":    # big-endian, nanosecond
        endian = ">"
    else:
        return 1, []
    try:
        linktype = struct.unpack(endian + "I", data[20:24])[0]
    except Exception:
        linktype = 1
    packets = []
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if incl < 0 or off + incl > len(data):
            break
        packets.append((ts_sec + ts_usec / 1e6, data[off:off + incl]))
        off += incl
    return linktype, packets


def parse_frame(frame: bytes, linktype: int = 1):
    """Return (ethtype, payload offset) for Ethernet / Linux SLL / SLL2 / RAW."""
    if linktype == 276 and len(frame) >= 20:  # Linux SLL2: protocol at offset 0
        return struct.unpack(">H", frame[0:2])[0], 20
    if linktype == 113 and len(frame) >= 16:  # Linux SLL v1: protocol at offset 14
        return struct.unpack(">H", frame[14:16])[0], 16
    if linktype == 101 and frame:  # RAW IP
        v = frame[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), 0
    if len(frame) >= 16 and frame[14:16] in (b"\x08\x00", b"\x86\xdd"):
        ethertype = struct.unpack(">H", frame[14:16])[0]
        return ethertype, 16
    if len(frame) >= 14:
        ethertype = struct.unpack(">H", frame[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            ethertype = struct.unpack(">H", frame[off + 2:off + 4])[0]
            off += 4
        return ethertype, off
    return None, 0


def parse_dns_qname(payload: bytes):
    """Return (qname, qtype) for a DNS question, or None."""
    if len(payload) < 12:
        return None
    try:
        qd = struct.unpack(">H", payload[4:6])[0]
        if qd < 1:
            return None
        pos, labels = 12, []
        while pos < len(payload):
            ln = payload[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:
                return None  # compression pointer in question: give up
            pos += 1
            labels.append(payload[pos:pos + ln].decode(errors="replace"))
            pos += ln
        if pos + 4 > len(payload):
            return None
        qtype = struct.unpack(">H", payload[pos:pos + 2])[0]
        return ".".join(labels), qtype
    except Exception:
        return None


def summarize_packets(packets, linktype: int = 1):
    flows = {}
    dns = []
    for ts, frame in packets:
        ethertype, off = parse_frame(frame, linktype)
        ip_pkt = frame[off:]
        if ethertype == 0x0800 and len(ip_pkt) >= 20:
            ihl = (ip_pkt[0] & 0x0F) * 4
            proto = ip_pkt[9]
            src = str(ipaddress.IPv4Address(ip_pkt[12:16]))
            dst = str(ipaddress.IPv4Address(ip_pkt[16:20]))
            l4 = ip_pkt[ihl:]
        elif ethertype == 0x86DD and len(ip_pkt) >= 40:
            proto = ip_pkt[6]
            if proto not in (6, 17):
                continue
            src = str(ipaddress.IPv6Address(ip_pkt[8:24]))
            dst = str(ipaddress.IPv6Address(ip_pkt[24:40]))
            l4 = ip_pkt[40:]
        else:
            continue
        if len(l4) < 4:
            continue
        sport, dport = struct.unpack(">HH", l4[:4])
        pname = {6: "tcp", 17: "udp"}.get(proto, str(proto))
        # normalize flow direction by sorted endpoints
        a, b = (src, sport), (dst, dport)
        key = (pname, a, b) if a <= b else (pname, b, a)
        f = flows.setdefault(key, {"proto": pname, "a": a, "b": b, "packets": 0,
                                    "bytes": 0, "first": ts, "last": ts})
        f["packets"] += 1
        f["bytes"] += len(frame)
        f["last"] = ts
        if pname == "udp" and (dport == 53 or sport == 53):
            payload = l4[8:]
            q = parse_dns_qname(payload)
            if q and dport == 53:
                dns.append({"ts": ts, "qname": q[0], "qtype": q[1],
                            "src": src, "dst": dst, "sport": sport})
    return list(flows.values()), dns


def collect_captures(store, max_files=3):
    capdir = Path(os.environ.get("ZEITGEIST_CAPTURE_DIR", "/var/lib/zeitgeist/captures"))
    if not capdir.exists():
        alt = Path.home() / ".local/share/zeitgeist/captures"
        capdir = alt if alt.exists() else capdir
    if not capdir.exists():
        return {"parsed": [], "dns_events": 0, "flow_events": 0}
    try:
        parsed_known = set(filter(None, (store.kv_get("captures_parsed") or "").split(",")))
    except Exception:
        parsed_known = set()
    files = sorted(capdir.glob("*.pcap"))
    new_files = [f for f in files if f.name not in parsed_known]
    parsed_now, dns_n, flow_n = [], 0, 0
    for f in new_files[:max_files]:
        try:
            linktype, packets = read_pcap(f)
        except Exception:
            continue
        flows, dns = summarize_packets(packets, linktype)
        for d in dns[:500]:
            store.add_event(source="pcap", category="network", event_type="net.dns",
                            severity="info",
                            actor={"ip": d["src"], "port": d["sport"]},
                            target={"domain": d["qname"], "dst_ip": d["dst"], "qtype": d["qtype"]},
                            details={"capture": f.name}, ts=d["ts"])
            dns_n += 1
        for fl in sorted(flows, key=lambda x: -x["bytes"])[:500]:
            store.add_event(source="pcap", category="network", event_type="net.flow",
                            severity="info",
                            target={"proto": fl["proto"],
                                    "a": f"{fl['a'][0]}:{fl['a'][1]}",
                                    "b": f"{fl['b'][0]}:{fl['b'][1]}"},
                            details={"packets": fl["packets"], "bytes": fl["bytes"],
                                     "capture": f.name},
                            ts=fl["last"])
            flow_n += 1
        parsed_known.add(f.name)
        parsed_now.append(f.name)
    try:
        store.kv_set("captures_parsed", ",".join(sorted(parsed_known)))
    except Exception:
        pass
    return {"parsed": parsed_now, "dns_events": dns_n, "flow_events": flow_n, "packets_files": len(files)}
