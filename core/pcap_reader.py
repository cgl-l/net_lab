"""离线 pcap 文件解析：把每个包翻译成“每包一行摘要”，需要时再展开每一层字段。

这是 mini-Wireshark 的第一步：
- 只读取已经保存好的 pcap 文件，不联网、不发包；
- 支持的常见协议：Ethernet / VLAN / ARP / IPv4 / IPv6 / TCP / UDP / ICMP / DNS / HTTP(明文, 简单识别)。
- 用法见 main.py 的 `pcap` 子命令。
"""
from __future__ import annotations

from pathlib import Path

from scapy.all import (
    ARP, DNS, ICMP, IP, IPv6, TCP, UDP, Dot1Q, Ether, Padding, Raw, rdpcap,
)
from scapy.error import Scapy_Exception
from scapy.layers.inet6 import (
    ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6ND_NA,
    ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6Unknown,
)

# ---------------------------------------------------------------------------
# 协议里数字字段对应的名字，查表显示比裸数字好懂
# ---------------------------------------------------------------------------
IP_PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
ETHER_TYPE_NAMES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "VLAN(802.1Q)", 0x88CC: "LLDP"}
ICMP_TYPE_NAMES = {
    0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench",
    5: "Redirect", 8: "Echo (ping) request", 9: "Router advertisement",
    10: "Router solicitation", 11: "Time-to-live exceeded", 12: "Parameter problem",
    13: "Timestamp request", 14: "Timestamp reply",
}
ICMPV6_TYPE_NAMES = {
    1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded",
    4: "Parameter problem", 128: "Echo (ping) request", 129: "Echo (ping) reply",
    133: "Router solicitation", 134: "Router advertisement",
    135: "Neighbor solicitation", 136: "Neighbor advertisement",
}
DNS_TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 47: "NSEC",
    48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}
DNS_CLASS_NAMES = {1: "IN", 3: "CH", 4: "HS", 255: "ANY"}
DNS_OPCODE_NAMES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE"}
DNS_RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

TCP_FLAG_NAMES = [("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"), ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"), ("N", "NS")]


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _to_text(value) -> str:
    """把 scapy 里可能是 bytes 的字段（比如 qname）变成 str 给 print 用。"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _flag_text(flags) -> str:
    text = str(flags)
    names = [name for letter, name in TCP_FLAG_NAMES if letter in text]
    return ", ".join(names) if names else "无"


def _preview(data: bytes, limit: int = 96) -> str:
    shown = data[:limit]
    body = "".join(chr(b) if 32 <= b < 127 else "." for b in shown)
    more = f" ...(还有 {len(data) - limit} 字节未显示)" if len(data) > limit else ""
    return f"{body}{more}"


def _layer_text(layer) -> str:
    """判断某层属于哪个协议大类。"""
    return layer.__class__.__name__


# ---------------------------------------------------------------------------
# HTTP 简单识别（只认明文 HTTP/1.x 的开头，不解密 HTTPS）
# ---------------------------------------------------------------------------
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def looks_like_http(data: bytes) -> bool:
    return data.startswith(HTTP_METHODS) or data.startswith(b"HTTP/")


def parse_http(data: bytes, max_headers: int = 10) -> dict | None:
    """从一段 TCP 负载里粗略提取 HTTP 起始行 + 头部，返回字典；不像 HTTP 就返回 None。"""
    if not data or not looks_like_http(data):
        return None
    text = data.decode("iso-8859-1", errors="replace")
    head, sep, rest = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    first_line = lines[0]
    headers = lines[1:1 + max_headers]
    return {
        "first_line": first_line,
        "headers": headers,
        "header_count": max(0, len(lines) - 1),
        "body_bytes": len(rest) if sep else 0,
    }


# ---------------------------------------------------------------------------
# 各协议摘要
# ---------------------------------------------------------------------------
def _tcp_payload(pkt, tcp: TCP) -> bytes:
    """拿 TCP 后面的应用层数据（不把以太网 Padding 算进去）。"""
    raw = pkt.getlayer(Raw)
    return bytes(raw.load) if raw is not None else b""


def _dns_questions(dns: DNS) -> list:
    qd = dns.qd
    if qd is None:
        return []
    return list(qd) if isinstance(qd, list) else [qd]


def _dns_records(dns: DNS, attr: str) -> list:
    value = getattr(dns, attr, None)
    if value is None:
        return []
    records = list(value) if isinstance(value, list) else [value]
    return [r for r in records if r is not None and r.__class__.__name__ != "NoPayload"]


def _dns_summary(dns: DNS) -> str:
    parts = []
    is_response = bool(dns.qr)
    parts.append("响应" if is_response else "查询")
    if is_response:
        rcode = int(dns.rcode)
        parts.append(f"rcode={DNS_RCODE_NAMES.get(rcode, str(rcode))}")
    questions = []
    for q in _dns_questions(dns):
        qname = _to_text(q.qname)
        qtype = DNS_TYPE_NAMES.get(int(q.qtype), str(int(q.qtype)))
        qclass = DNS_CLASS_NAMES.get(int(q.qclass), str(int(q.qclass)))
        questions.append(f"{qname} {qtype} {qclass}")
    if questions:
        parts.append("问题: " + "; ".join(questions))
    answers = _dns_records(dns, "an")
    parts.append(f"应答 {len(answers)} 条")
    for a in answers[:5]:
        name = _to_text(a.rrname)
        rtype = DNS_TYPE_NAMES.get(int(a.type), str(int(a.type)))
        rdata = _to_text(a.rdata)
        ttl = getattr(a, "ttl", "?")
        parts.append(f"{name} {rtype} {rdata} TTL={ttl}")
    extra = len(answers) - 5
    if extra > 0:
        parts.append(f"...另 {extra} 条")
    return " | ".join(parts)


def _http_summary(data: bytes) -> str:
    http = parse_http(data)
    if http is None:
        return ""
    return f"HTTP {http['first_line']} (头部 {http['header_count']} 个, 正文 {http['body_bytes']} 字节)"


def _transport_summary(pkt) -> tuple[str, str]:
    """返回 (应用层协议名, 说明)。"""
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        payload = _tcp_payload(pkt, tcp)
        if looks_like_http(payload):
            return "HTTP", _http_summary(payload)
        return "TCP", ""
    if pkt.haslayer(UDP):
        if pkt.haslayer(DNS):
            return "DNS", _dns_summary(pkt[DNS])
        return "UDP", ""
    return "", ""


def extract_fields(pkt) -> dict:
    """从包里抽出摘要需要的字段。"""
    fields = {"proto": "?", "src": "?", "dst": "?", "info": "", "length": len(bytes(pkt))}

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op = int(arp.op)
        if op == 1:
            info = f"Who has {arp.pdst}? Tell {arp.psrc}"
        elif op == 2:
            info = f"{arp.psrc} is-at {arp.hwsrc}"
        else:
            info = f"ARP op={op} {arp.psrc} -> {arp.pdst}"
        fields.update(proto="ARP", src=arp.psrc, dst=arp.pdst, info=info)
        return fields

    is_v6 = pkt.haslayer(IPv6) and not pkt.haslayer(IP)
    if pkt.haslayer(IP):
        ip = pkt[IP]
        proto_name = IP_PROTO_NAMES.get(int(ip.proto), str(int(ip.proto)))
        fields.update(src=ip.src, dst=ip.dst, info=f"TTL={ip.ttl} id={ip.id}")
    elif is_v6:
        ip6 = pkt[IPv6]
        proto_name = IP_PROTO_NAMES.get(int(ip6.nh), str(int(ip6.nh)))
        fields.update(src=ip6.src, dst=ip6.dst, info=f"HopLimit={ip6.hlim}")
    else:
        # 不是 IP 包也不是 ARP（例如 LLDP、未知以太网类型）
        if pkt.haslayer(Ether):
            ether = pkt[Ether]
            fields.update(proto=f"EtherType_0x{int(ether.type):04x}", src=ether.src, dst=ether.dst, info="非 IP 载荷，未展开")
        return fields

    # ---- TCP ----
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        payload = _tcp_payload(pkt, tcp)
        app_proto, app_info = _transport_summary(pkt)
        fields["proto"] = app_proto or "TCP"
        fields["src"] = f"{fields['src']}:{tcp.sport}"
        fields["dst"] = f"{fields['dst']}:{tcp.dport}"
        flags = str(tcp.flags) or "-"
        extra = f"len={len(payload)}"
        if app_info:
            extra = f"{extra} | {app_info}"
        fields["info"] = f"[{flags}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window} {extra}"
        return fields

    # ---- UDP / DNS ----
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        app_proto, app_info = _transport_summary(pkt)
        fields["proto"] = app_proto or "UDP"
        fields["src"] = f"{fields['src']}:{udp.sport}"
        fields["dst"] = f"{fields['dst']}:{udp.dport}"
        fields["info"] = f"len={udp.len} | {app_info}" if app_info else f"len={udp.len}"
        return fields

    # ---- ICMP (IPv4) ----
    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        t = int(icmp.type)
        name = ICMP_TYPE_NAMES.get(t, f"type {t}")
        info = f"{name} code={icmp.code}"
        echo = pkt.getlayer(Raw)
        if t in (0, 8) and hasattr(icmp, "id"):
            info = f"{name} id={icmp.id} seq={icmp.seq}"
            if echo is not None and echo.load:
                info += f" data={len(bytes(echo.load))}字节"
        fields.update(proto="ICMP", info=info)
        return fields

    # ---- ICMPv6 ----
    v6types = (ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6Unknown)
    for cls in v6types:
        layer = pkt.getlayer(cls)
        if layer is None:
            continue
        t = int(layer.type)
        name = ICMPV6_TYPE_NAMES.get(t, f"type {t}")
        info = f"{name} code={layer.code}"
        if cls in (ICMPv6EchoRequest, ICMPv6EchoReply):
            info = f"{name} id={layer.id} seq={layer.seq} data={len(bytes(layer.data))}字节"
        elif cls in (ICMPv6ND_NS, ICMPv6ND_NA):
            info = f"{name} target={layer.tgt}"
        fields.update(proto="ICMPv6", info=info)
        return fields

    # ---- 其他 IP 上层协议 ----
    fields["proto"] = proto_name
    return fields


def summarize_packet(pkt) -> str:
    """一行摘要，类似 Wireshark 的包列表。"""
    f = extract_fields(pkt)
    return f"{f['proto']:<6} {f['src']} -> {f['dst']}  len={f['length']:<5} {f['info']}"


def describe_packet(pkt, verbose: bool = False) -> list[str]:
    """返回一个包要显示的所有行：第一行永远是一行摘要，verbose=True 时再追加每层细节。"""
    lines = [summarize_packet(pkt)]
    if not verbose:
        return lines

    lines.append(f"    原始帧: {len(bytes(pkt))} 字节（含以太网帧头/可能的最小帧填充）")
    # 注意 Scapy 的 `for layer in pkt` 是遍历“字段展开后的多个包变体”，不是逐层！
    # 逐层要用 pkt.iterpayloads()（从最外层协议一层层往里走）。
    for layer in pkt.iterpayloads():
        name = _layer_text(layer)
        if name == "Padding":
            continue   # 以太网最小帧填充，不展开
        if name == "Ether":
            etype = int(layer.type)
            lines.append(f"    以太网: {layer.src} -> {layer.dst}  类型=0x{etype:04x} ({ETHER_TYPE_NAMES.get(etype, '未知')})")
        elif name == "Dot1Q":
            lines.append(f"    VLAN(802.1Q): VLAN ID={layer.vlan} 优先级={layer.prio} 类型=0x{int(layer.type):04x}")
        elif name == "ARP":
            ops = {1: "请求(1)", 2: "应答(2)"}
            lines.append(
                f"    ARP: 操作={ops.get(int(layer.op), layer.op)} "
                f"发送方 MAC={layer.hwsrc} IP={layer.psrc} -> 目标 MAC={layer.hwdst} IP={layer.pdst}"
            )
        elif name == "IP":
            proto = int(layer.proto)
            frag = layer.flags
            lines.append(
                f"    IPv4: {layer.src} -> {layer.dst}  TTL={layer.ttl} 首部长度={layer.ihl * 4} 总长度={layer.len} "
                f"标识=0x{int(layer.id):04x} 标志={frag} 片偏移={layer.frag} 协议={IP_PROTO_NAMES.get(proto, proto)}"
            )
        elif name == "IPv6":
            nh = int(layer.nh)
            lines.append(f"    IPv6: {layer.src} -> {layer.dst}  HopLimit={layer.hlim} 流量类别={layer.tc} 流标签={layer.fl} 负载长度={layer.plen} 下一个首部={IP_PROTO_NAMES.get(nh, nh)}")
        elif name == "TCP":
            payload = _tcp_payload(pkt, layer)
            ck = getattr(layer, "chksum", None)
            ck_text = f"0x{int(ck):04x}" if ck is not None else "（读回时未保留）"
            lines.append(
                f"    TCP: {layer.sport} -> {layer.dport}  Seq={layer.seq} Ack={layer.ack} "
                f"标志=[{layer.flags}] ({_flag_text(layer.flags)}) 窗口={layer.window} "
                f"首部长度={layer.dataofs * 4} 校验和={ck_text} 负载={len(payload)} 字节"
            )
            http = parse_http(payload)
            if http:
                lines.append(f"    HTTP: 起始行: {http['first_line']}")
                for h in http["headers"]:
                    lines.append(f"          {h}")
                if http["header_count"] > len(http["headers"]):
                    lines.append(f"          ...另有 {http['header_count'] - len(http['headers'])} 个头部未显示")
                if http["body_bytes"]:
                    lines.append(f"          正文 {http['body_bytes']} 字节（只统计长度，不解析内容）")
            elif payload:
                lines.append(f"    应用层数据({len(payload)} 字节): {_preview(payload)}")
        elif name == "UDP":
            data_len = len(bytes(layer.payload))
            ck = getattr(layer, "chksum", None)
            ck_text = f"0x{int(ck):04x}" if ck is not None else "（读回时未保留）"
            lines.append(f"    UDP: {layer.sport} -> {layer.dport} 长度={layer.len} 校验和={ck_text} 负载={data_len} 字节")
        elif name == "DNS":
            _describe_dns(layer, lines)
        elif name == "ICMP":
            t = int(layer.type)
            ck = getattr(layer, "chksum", None)
            ck_text = f"0x{int(ck):04x}" if ck is not None else "（读回时未保留）"
            lines.append(f"    ICMP: type={t} ({ICMP_TYPE_NAMES.get(t, '未知')}) code={layer.code} 校验和={ck_text}")
            if t in (0, 8):
                lines.append(f"          id=0x{int(layer.id):04x} ({layer.id}) seq={layer.seq}")
        elif name in ("ICMPv6EchoRequest", "ICMPv6EchoReply"):
            kinds = {"ICMPv6EchoRequest": "Echo 请求(128)", "ICMPv6EchoReply": "Echo 应答(129)"}
            ck = getattr(layer, "chksum", None)
            ck_text = f"0x{int(ck):04x}" if ck is not None else "（读回时未保留）"
            lines.append(f"    ICMPv6: {kinds[name]} code={layer.code} 校验和={ck_text} id=0x{int(layer.id):04x} seq={layer.seq} 数据={len(bytes(layer.data))}字节")
        elif name in ("ICMPv6ND_NS", "ICMPv6ND_NA"):
            lines.append(f"    ICMPv6 邻居发现: {layer.__class__.__name__} type={int(layer.type)} code={layer.code} 目标地址={layer.tgt}")
        elif name in ("ICMPv6ND_RS", "ICMPv6ND_RA"):
            lines.append(f"    ICMPv6 路由器发现: {layer.__class__.__name__} type={int(layer.type)} code={layer.code}")
        elif name == "Raw":
            data = bytes(layer.load)
            if not looks_like_http(data):
                lines.append(f"    原始数据({len(data)} 字节): {_preview(data)}")
        elif name == "NoPayload":
            continue
        elif name == "DNSQR":
            continue   # DNS 内部结构已经在 DNS 层显示
        elif name == "DNSRR":
            continue
        else:
            lines.append(f"    未专门展开的层: {name}")
    return lines


def _describe_dns(dns: DNS, lines: list[str]) -> None:
    opcode = int(dns.opcode)
    rcode = int(dns.rcode)
    lines.append(
        f"    DNS: 事务ID=0x{int(dns.id):04x} {'响应' if dns.qr else '查询'} "
        f"opcode={DNS_OPCODE_NAMES.get(opcode, opcode)} 递归期望(rd)={int(dns.rd)} 递归可用(ra)={int(dns.ra)} "
        f"权威(aa)={int(dns.aa)} rcode={DNS_RCODE_NAMES.get(rcode, rcode)} "
        f"问题数={int(dns.qdcount)} 应答数={int(dns.ancount)} 授权数={int(dns.nscount)} 附加数={int(dns.arcount)}"
    )
    for q in _dns_questions(dns):
        qname = _to_text(q.qname)
        qt = int(q.qtype)
        qc = int(q.qclass)
        lines.append(f"          问题: {qname} 类型={DNS_TYPE_NAMES.get(qt, qt)}({qt}) 类={DNS_CLASS_NAMES.get(qc, qc)}({qc})")
    for label, attr in (("应答", "an"), ("授权", "ns"), ("附加", "ar")):
        for r in _dns_records(dns, attr):
            rname = _to_text(r.rrname)
            rt = int(r.type)
            rc = int(r.rclass)
            lines.append(
                f"          {label}: {rname} 类型={DNS_TYPE_NAMES.get(rt, rt)}({rt}) 类={DNS_CLASS_NAMES.get(rc, rc)} "
                f"TTL={getattr(r, 'ttl', '?')} 数据={_to_text(r.rdata)}"
            )


# ---------------------------------------------------------------------------
# 对外入口
# ---------------------------------------------------------------------------
def load_pcap(path) -> list:
    """读取 pcap 文件，返回数据包列表；读不了就抛出带中文说明的 ValueError。"""
    path = Path(path)
    if not path.exists():
        raise ValueError(f"找不到 pcap 文件：{path}")
    if not path.is_file():
        raise ValueError(f"不是文件：{path}")
    try:
        packets = rdpcap(str(path))
    except Scapy_Exception as e:
        raise ValueError(f"无法按 pcap 格式读取 {path.name}：{e}") from e
    except Exception as e:
        raise ValueError(f"读取 {path.name} 失败：{type(e).__name__}: {e}") from e
    return list(packets)


def analyze_pcap(path, verbose: bool = False, limit: int | None = None) -> dict:
    """读取并分析 pcap，返回 {'path', 'total', 'shown', 'lines', 'protocol_counts', 'error'}。

    limit: 最多显示多少个包（None 表示全部）。
    """
    result = {"path": str(path), "total": 0, "shown": 0, "lines": [], "protocol_counts": {}, "error": None, "packets": []}
    try:
        packets = load_pcap(path)
    except ValueError as e:
        result["error"] = str(e)
        return result

    result["packets"] = packets
    result["total"] = len(packets)
    counts: dict[str, int] = {}
    lines = []
    first_ts = None
    to_show = packets if limit is None or limit <= 0 else packets[:limit]
    for idx, pkt in enumerate(to_show, start=1):
        ts = float(pkt.time)
        if first_ts is None:
            first_ts = ts
        proto = extract_fields(pkt)["proto"]
        counts[proto] = counts.get(proto, 0) + 1
        detail = describe_packet(pkt, verbose=verbose)
        lines.append(f"{idx:>4}  {ts - first_ts:>10.6f}s  {detail[0]}")
        if verbose:
            lines.extend(detail[1:])
    # 协议统计按全部包来算，而不只是显示出来的前 limit 个
    if len(to_show) < len(packets):
        counts = {}
        for pkt in packets:
            proto = extract_fields(pkt)["proto"]
            counts[proto] = counts.get(proto, 0) + 1
    result["lines"] = lines
    result["shown"] = len(to_show)
    result["protocol_counts"] = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    result["first_timestamp"] = first_ts
    return result
