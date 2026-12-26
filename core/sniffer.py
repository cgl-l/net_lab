"""实时抓包：对指定网卡（默认自动选择当前上网的网卡）做限时抓包，并保存为 pcap。

原理：
- 用 scapy 的 AsyncSniffer 在后台线程里监听网卡；
- BPF 过滤表达式和 tcpdump/Wireshark 一样，例如 "icmp"、"tcp port 80"、"udp port 53"；
- 正式 sniff 时用 --duration 限制最多抓几秒、--count 限制最多抓几个包，抓到的包存到 data/*.pcap，
  之后可以用 `python main.py pcap 文件` 离线分析。

注意：只抓取经过本机网卡、且在当前用户权限下能看到的数据包，请只在自己的设备/靶场使用。

一个踩过的坑（Scapy 2.8.0）：
    AsyncSniffer(timeout=5) 会直接报 ValueError: 'timeout' isn't supported with AsyncSniffer。
    所以这里不给它传 timeout，而是自己计时，到点了调用 sniffer.stop()。
"""
from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from scapy.all import AsyncSniffer, conf, wrpcap


def _friendly_start_error(exc_or_text) -> str:
    """把 scapy 的报错翻译成更好懂的中文提示。"""
    text = str(exc_or_text)
    if "Cannot set filter" in text or "can't parse filter" in text or "filter" in text.lower():
        return f"抓包过滤器写错了，BPF 表达式无法解析：{text}"
    if "No such device" in text or "not found" in text.lower() or "interface" in text.lower():
        return f"找不到指定的网卡（可以用 --iface 换一个网卡名）：{text}"
    return f"抓包失败：{text}"


def capture_packets(iface=None, bpf_filter: str | None = None, duration: float = 10.0,
                    count: int = 0, on_packet=None) -> dict:
    """抓包 duration 秒（或抓满 count 个包提前结束），返回结果字典。

    参数：
        iface:       网卡名/设备；None 表示自动用 conf.iface（当前上网的网卡）
        bpf_filter:  BPF 过滤表达式，None/空字符串表示不过滤
        duration:    最多抓多少秒，必须大于 0
        count:       抓满多少个包就提前结束，0 表示不限制
        on_packet:   每抓到一个包时的回调函数（会传给它一个 Packet），可用来实时打印摘要

    返回字段：
        packets:  抓到包的列表
        count:    抓到几个包
        iface:    实际使用的网卡描述
        filter:   BPF 过滤表达式（没有就是 None）
        duration: 计划抓包秒数
        elapsed:  实际耗时秒数
        error:    出错信息，没有就是 None
        interrupted: 是否被 Ctrl+C 中断
    """
    started_at = time.monotonic()
    result = {
        "packets": [],
        "count": 0,
        "iface": None,
        "filter": bpf_filter or None,
        "duration": float(duration),
        "elapsed": 0.0,
        "error": None,
        "interrupted": False,
    }

    try:
        duration = float(duration)
    except (TypeError, ValueError):
        result["error"] = "抓包时长 duration 必须是数字"
        return result
    try:
        count = int(count)
    except (TypeError, ValueError):
        result["error"] = "抓包数量 count 必须是整数"
        return result

    if duration <= 0:
        result["error"] = "抓包时长 duration 必须大于 0"
        return result
    if count < 0:
        result["error"] = "抓包数量 count 不能是负数（0 表示不限数量）"
        return result
    if count > 100000:
        result["error"] = "抓包数量 count 太大了（最多 100000）"
        return result

    # 选择网卡；注意不是监听“所有网卡”，默认只用系统当前路由选中的那块网卡
    try:
        target_iface = iface or conf.iface
        result["iface"] = getattr(target_iface, "description", None) or str(target_iface)
    except Exception as e:
        result["error"] = f"获取网卡失败：{type(e).__name__}: {e}"
        return result

    kwargs = {"iface": target_iface, "store": True, "count": count}
    if bpf_filter:
        kwargs["filter"] = bpf_filter
    if on_packet is not None:
        kwargs["prn"] = on_packet

    sniffer = None
    try:
        # 构造和启动放到 try 里，这样参数/过滤器错误都能被兜住
        sniffer = AsyncSniffer(**kwargs)
        sniffer.start()
    except Exception as e:
        result["error"] = _friendly_start_error(e)
        result["elapsed"] = round(time.monotonic() - started_at, 3)
        return result

    deadline = started_at + duration
    try:
        # 轮询等待：要么到时间，要么 sniffer 线程自己结束（例如抓满 count 个包，或出错）
        while sniffer.running and time.monotonic() < deadline:
            if sniffer.exception is not None:
                break   # 过滤器写错、网卡打不开等，线程提前退出了
            time.sleep(0.05)
        if sniffer.running:
            # 到时间了还没停，主动让它停（如果是异常后残留的 running=True，stop() 会抛异常）
            try:
                sniffer.stop()
            except Exception as e:
                if sniffer.exception is None:
                    sniffer.exception = e
    except KeyboardInterrupt:
        # 用户按 Ctrl+C：把已经抓到的包保存下来，不丢
        result["interrupted"] = True
        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop()
        except Exception as e:
            if sniffer.exception is None:
                sniffer.exception = e

    # 异常信息（scapy 会放在 sniffer.exception 里）
    if sniffer is not None and sniffer.exception is not None:
        result["error"] = _friendly_start_error(sniffer.exception)

    # 取出抓到的包
    packets = []
    if sniffer is not None:
        raw_packets = getattr(sniffer, "results", None)
        if raw_packets is None:
            # 线程异常结束可能在 results 还没赋值时就失败；如果它其实已经抓了一些，只能尽量等线程收尾
            try:
                if getattr(sniffer, "thread", None) is not None and sniffer.thread.is_alive():
                    sniffer.thread.join(timeout=1.0)
                raw_packets = getattr(sniffer, "results", None)
            except Exception:
                raw_packets = None
        if raw_packets is not None:
            try:
                packets = list(raw_packets)
            except Exception:
                packets = []

    result["packets"] = packets
    result["count"] = len(packets)
    result["elapsed"] = round(time.monotonic() - started_at, 3)
    return result


def default_pcap_path(base_dir: Path, prefix: str = "capture") -> Path:
    """生成默认保存路径，例如 data/capture_20261226_143005.pcap。"""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    data_dir = Path(base_dir) / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / f"{prefix}_{stamp}.pcap"


def save_pcap(packets, path) -> Path:
    """把抓到的包保存为 pcap 文件，返回实际路径；没有包可存时抛 ValueError。"""
    path = Path(path)
    if not packets:
        raise ValueError("没有抓到任何数据包，不需要保存 pcap")
    path.parent.mkdir(parents=True, exist_ok=True)
    # 如果用户没写后缀，就自动补上 .pcap
    if not path.suffix:
        path = path.with_suffix(".pcap")
    wrpcap(str(path), list(packets))
    return path
