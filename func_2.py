"""网关ICMP回包测试

思路：
1. 问系统“去外网默认走哪张网卡、哪个网关” → conf.route.route("0.0.0.0")
2. 用 Scapy 给网关发 ICMP Echo Request（就是 ping 的原理）
3. 等 Echo Reply，记录 RTT、TTL，判断网关是否在线、是否愿意回 ICMP
说明：有的网关/防火墙会故意不回 ICMP，所以“没回包”只能说明 ICMP 没通，
      不一定代表网络完全断了（后面可以再配合 ARP 观察）。
"""
import time
from pathlib import Path

from scapy.all import conf

from core.icmp_probe import icmp_echo


def _new_result(now: str) -> dict:
    return {
        "success": False,
        "testtime": now,
        "gateway": None,       # 网关 IP
        "source_ip": None,     # 本机发出去时用的源 IP
        "iface": None,         # 使用的网卡
        "target": None,        # 本次实际探测的目标
        "command": "",
        "sent": 0,
        "received": 0,
        "lost": 0,
        "loss_percent": 100.0,
        "rtt_ms": [],
        "rtt_min": None,
        "rtt_avg": None,
        "rtt_max": None,
        "ttl": None,
        "returncode": 1,
        "ERROR": None,
    }


def gateway_icmp_test(target: str = None, count: int = 3, timeout: float = 1.0) -> dict:
    """给默认网关（也可以指定 target）发 count 个 ICMP Echo，返回结果字典。"""
    result = _new_result(time.strftime("%Y-%m-%d, %H:%M:%S"))
    count = max(1, int(count))
    timeout = float(timeout)

    try:
        # 返回 (网卡设备名, 本机源 IP, 网关 IP)；不写死 192.168.1.1，换网络也能用
        route = conf.route.route("0.0.0.0")
        src_ip = route[1] if len(route) > 1 else None
        gateway = route[2] if len(route) > 2 else None
        device = route[0] if len(route) > 0 else None

        # 尽量把设备名翻译成人能看懂一点的网卡描述
        iface_text = getattr(conf.iface, "description", None) or str(conf.iface)
        try:
            iface_obj = conf.ifaces.get(device)
            if iface_obj is not None and getattr(iface_obj, "description", None):
                iface_text = iface_obj.description
        except Exception:
            pass

        dest = target or gateway
        if not dest or dest in ("0.0.0.0", "::"):
            result["ERROR"] = "没有找到默认网关（可能当前没有连接可用的网络）"
            return result

        # 公共探测模块负责发包和统计
        probe = icmp_echo(dest, count=count, timeout=timeout,
                          payload=b"net_lab-gateway-probe")
        result.update(probe)
        result["gateway"] = gateway
        result["source_ip"] = src_ip
        result["iface"] = iface_text
        result["target"] = dest
        result["command"] = f"scapy sr1 ICMP Echo {dest} count={count} timeout={timeout}s"
    except Exception as e:
        result["ERROR"] = f"{type(e).__name__}: {e}"

    return result


def save_report(result: dict, path: Path) -> Path:
    """把网关测试结果写成文本报告，返回实际路径。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rtt_text = ", ".join(f"{x} ms" for x in result.get("rtt_ms", [])) or "无"
    content = (
        f"测试类型: 网关 ICMP 回包测试\n"
        f"测试时间: {result.get('testtime')}\n"
        f"网关 IP: {result.get('gateway') or '未知'}\n"
        f"实际探测目标: {result.get('target') or '未知'}\n"
        f"本机源 IP: {result.get('source_ip') or '未知'}\n"
        f"使用网卡: {result.get('iface') or '未知'}\n"
        f"探测方式: {result.get('command') or '未发送'}\n"
        f"发送/收到/丢失: {result.get('sent')} / {result.get('received')} / {result.get('lost')}\n"
        f"丢包率: {result.get('loss_percent')}%\n"
        f"往返时间(RTT): {rtt_text}\n"
        f"最小/平均/最大 RTT: {result.get('rtt_min')} / {result.get('rtt_avg')} / {result.get('rtt_max')} ms\n"
        f"回包 TTL: {result.get('ttl') if result.get('ttl') is not None else '无'}\n"
        f"返回码: {result.get('returncode')}\n"
        f"是否成功: {'是' if result.get('success') else '否'}\n"
        f"异常信息: {result.get('ERROR') or '无'}\n"
    )
    path.write_text(content, encoding="utf-8")
    return path
