# -*- coding: utf-8 -*-
"""每天自动抓取 ClashNode 订阅，生成 ClashMetaForAndroid(Mihomo) 配置。

输出: 同目录下的 clash.yaml
失败(无可用节点)时以非 0 退出，避免用空配置覆盖已有文件。
"""
import ipaddress
import re
import socket
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import yaml

OUT = "clash.yaml"
SRC = "https://node.clashnode.cc/uploads/{y}/{m}/{i}-{d}.yaml"

MIRROR = "https://gh-proxy.com/https://raw.githubusercontent.com/"
ACL = MIRROR + "ACL4SSR/ACL4SSR/master/Clash/"
GEO = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/"

UDP_TYPES = {"hysteria", "hysteria2", "tuic", "wireguard"}
SUPPORTED = UDP_TYPES | {"ss", "ssr", "socks5", "http", "vmess", "vless", "trojan", "anytls", "snell"}

FLAG = {
    "HK": "香港", "TW": "台湾", "JP": "日本", "SG": "新加坡", "US": "美国", "KR": "韩国",
}

WORDS = [
    ("香港", "香港"), ("HongKong", "香港"), ("Hong Kong", "香港"), ("HKG", "香港"),
    ("台湾", "台湾"), ("臺灣", "台湾"), ("Taiwan", "台湾"), ("台北", "台湾"),
    ("日本", "日本"), ("Japan", "日本"), ("东京", "日本"), ("大阪", "日本"),
    ("新加坡", "新加坡"), ("Singapore", "新加坡"), ("狮城", "新加坡"),
    ("美国", "美国"), ("美國", "美国"), ("United States", "美国"), ("洛杉矶", "美国"),
    ("韩国", "韩国"), ("韩國", "韩国"), ("Korea", "韩国"), ("首尔", "韩国"),
    ("法國", "其他地区"), ("法国", "其他地区"), ("德國", "其他地区"), ("德国", "其他地区"),
    ("英國", "其他地区"), ("英国", "其他地区"), ("荷蘭", "其他地区"), ("荷兰", "其他地区"),
    ("俄羅斯", "其他地区"), ("俄罗斯", "其他地区"), ("加拿大", "其他地区"), ("澳洲", "其他地区"),
    ("澳大利亚", "其他地区"), ("印度", "其他地区"), ("土耳其", "其他地区"), ("越南", "其他地区"),
    ("泰国", "其他地区"), ("马来西亚", "其他地区"), ("菲律宾", "其他地区"), ("印尼", "其他地区"),
]

CODE_RE = re.compile(
    r"(?<![A-Za-z])(HK|TW|JP|SG|US|KR|GB|UK|DE|FR|NL|RU|CA|AU|IN|TR|VN|TH|MY|PH|ID|BR|AR|CH|SE|FI|IT|ES)(?![A-Za-z])"
)


def region_of(name):
    chars = [c for c in name if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(chars) >= 2:
        code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in chars[:2])
        return FLAG.get(code, "其他地区")
    for kw, reg in WORDS:
        if kw in name:
            return reg
    m = CODE_RE.search(name)
    if m:
        return FLAG.get(m.group(1), "其他地区")
    return "其他地区"


def fetch(url, timeout=40):
    req = urllib.request.Request(url, headers={"User-Agent": "clash-verge/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def resolve_ok(host):
    if is_ip(host):
        return True
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False


def tcp_ok(item):
    idx, host, port = item
    try:
        with socket.create_connection((host, port), timeout=3):
            return idx
    except Exception:
        return None


def load_sources():
    """按今天、昨天、前天依次尝试，取第一个有节点数据的日期。"""
    now = datetime.now(timezone(timedelta(hours=8)))
    for back in range(3):
        day = now - timedelta(days=back)
        raw = []
        for i in range(5):
            url = SRC.format(y=day.strftime("%Y"), m=day.strftime("%m"), i=i, d=day.strftime("%Y%m%d"))
            try:
                data = yaml.safe_load(fetch(url)) or {}
            except Exception as e:
                print(f"[skip] {url} -> {e}")
                continue
            got = data.get("proxies") or []
            print(f"[ok]   {url} -> {len(got)}")
            raw.extend(got)
        if len(raw) >= 50:
            return day.strftime("%Y%m%d"), raw
        print(f"[warn] {day:%Y%m%d} 仅拿到 {len(raw)} 个节点，尝试前一天")
    return None, []


def main():
    date_name, raw = load_sources()
    if not raw:
        print("没有拿到任何节点数据")
        sys.exit(1)
    print(f"采用日期 {date_name}，原始节点 {len(raw)}")

    seen, cleaned = set(), []
    for p in raw:
        if not isinstance(p, dict):
            continue
        t = str(p.get("type", "")).lower()
        if t not in SUPPORTED:
            continue
        server, port = str(p.get("server", "")), p.get("port")
        if not server or not port:
            continue
        try:
            port = int(port)
        except Exception:
            continue
        key = (t, server, port, str(p.get("uuid") or p.get("password") or ""))
        if key in seen:
            continue
        seen.add(key)
        p = dict(p)
        p["port"] = port
        cleaned.append((t, p))
    print(f"去重后 {len(cleaned)}")

    tcp_list = [(i, p["server"], p["port"]) for i, (t, p) in enumerate(cleaned) if t not in UDP_TYPES]
    with ThreadPoolExecutor(max_workers=100) as pool:
        alive = set(x for x in pool.map(tcp_ok, tcp_list) if x is not None)
    with ThreadPoolExecutor(max_workers=100) as pool:
        udp_alive = set(
            x for x in pool.map(
                lambda i: i if resolve_ok(cleaned[i][1]["server"]) else None,
                [i for i, (t, _) in enumerate(cleaned) if t in UDP_TYPES],
            ) if x is not None
        )

    keep_tcp = [cleaned[i][1] for i in sorted(alive)]
    keep_udp = [cleaned[i][1] for i in sorted(udp_alive)][:160]
    nodes = keep_tcp + keep_udp
    print(f"TCP 可连通 {len(keep_tcp)}，UDP 型 {len(keep_udp)}，合计 {len(nodes)}")
    if len(nodes) < 5:
        print("可用节点过少，放弃写入")
        sys.exit(1)

    regions, used = {}, set()
    for idx, p in enumerate(nodes):
        base = str(p.pop("name", "node")).strip()
        base = "".join(ch for ch in base if ch.isprintable())[:24] or "node"
        name = f"{idx + 1:03d} {base}"
        while name in used:
            name += "'"
        used.add(name)
        p["name"] = name
        regions.setdefault(region_of(base), []).append(name)

    order = ["香港", "日本", "新加坡", "美国", "台湾", "韩国", "其他地区"]
    region_groups = [r for r in order if regions.get(r)]
    all_names = [p["name"] for p in nodes]

    def provider(n):
        return {
            "type": "http", "behavior": "classical", "format": "text",
            "url": ACL + n + ".list", "path": f"./rules/{n}.list", "interval": 86400,
        }

    providers = {n: provider(n) for n in [
        "LocalAreaNetwork", "BanAD", "BanProgramAD", "GoogleCN", "Microsoft", "Apple",
        "Telegram", "GlobalMedia", "ProxyLite", "ChinaDomain", "ChinaCompanyIp",
    ]}

    proxy_groups = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": ["♻️ 自动选择", "🔁 故障转移"] + region_groups + ["🎯 全球直连"]},
        {"name": "♻️ 自动选择", "type": "url-test", "url": "https://www.gstatic.com/generate_204",
         "interval": 600, "tolerance": 80, "lazy": True, "proxies": all_names},
        {"name": "🔁 故障转移", "type": "fallback", "url": "https://www.gstatic.com/generate_204",
         "interval": 600, "lazy": True, "proxies": all_names},
    ]
    for r in region_groups:
        proxy_groups.append({"name": r, "type": "url-test", "url": "https://www.gstatic.com/generate_204",
                             "interval": 600, "tolerance": 80, "lazy": True, "proxies": regions[r]})
    proxy_groups += [
        {"name": "🌍 国外媒体", "type": "select", "proxies": ["🚀 节点选择"] + region_groups + ["🎯 全球直连"]},
        {"name": "📲 电报信息", "type": "select", "proxies": ["🚀 节点选择"] + region_groups + ["🎯 全球直连"]},
        {"name": "Ⓜ️ 微软服务", "type": "select", "proxies": ["🎯 全球直连", "🚀 节点选择"]},
        {"name": "🍎 苹果服务", "type": "select", "proxies": ["🎯 全球直连", "🚀 节点选择"]},
        {"name": "🎯 全球直连", "type": "select", "proxies": ["DIRECT"]},
        {"name": "🛑 全球拦截", "type": "select", "proxies": ["REJECT", "DIRECT"]},
        {"name": "🐟 漏网之鱼", "type": "select", "proxies": ["🚀 节点选择", "♻️ 自动选择", "🎯 全球直连"]},
    ]

    rules = [
        "DOMAIN-SUFFIX,nodebuf.com,🚀 节点选择",
        "RULE-SET,LocalAreaNetwork,🎯 全球直连",
        "RULE-SET,BanAD,🛑 全球拦截",
        "RULE-SET,BanProgramAD,🛑 全球拦截",
        "RULE-SET,GoogleCN,🎯 全球直连",
        "RULE-SET,Microsoft,Ⓜ️ 微软服务",
        "RULE-SET,Apple,🍎 苹果服务",
        "RULE-SET,Telegram,📲 电报信息",
        "RULE-SET,GlobalMedia,🌍 国外媒体",
        "RULE-SET,ProxyLite,🚀 节点选择",
        "RULE-SET,ChinaDomain,🎯 全球直连",
        "RULE-SET,ChinaCompanyIp,🎯 全球直连",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,cn,🎯 全球直连",
        "DOMAIN-SUFFIX,qq.com,🎯 全球直连",
        "DOMAIN-SUFFIX,baidu.com,🎯 全球直连",
        "DOMAIN-SUFFIX,taobao.com,🎯 全球直连",
        "DOMAIN-SUFFIX,alicdn.com,🎯 全球直连",
        "DOMAIN-SUFFIX,aliyun.com,🎯 全球直连",
        "DOMAIN-SUFFIX,bilibili.com,🎯 全球直连",
        "DOMAIN-SUFFIX,163.com,🎯 全球直连",
        "DOMAIN-SUFFIX,jd.com,🎯 全球直连",
        "DOMAIN-SUFFIX,zhihu.com,🎯 全球直连",
        "DOMAIN-SUFFIX,douyin.com,🎯 全球直连",
        "DOMAIN-SUFFIX,googleapis.com,🚀 节点选择",
        "DOMAIN-SUFFIX,google.com,🚀 节点选择",
        "DOMAIN-SUFFIX,gstatic.com,🚀 节点选择",
        "DOMAIN-SUFFIX,youtube.com,🌍 国外媒体",
        "DOMAIN-SUFFIX,netflix.com,🌍 国外媒体",
        "DOMAIN-SUFFIX,openai.com,🚀 节点选择",
        "DOMAIN-SUFFIX,chatgpt.com,🚀 节点选择",
        "DOMAIN-SUFFIX,github.com,🚀 节点选择",
        "DOMAIN-SUFFIX,githubusercontent.com,🚀 节点选择",
        "DOMAIN-SUFFIX,telegram.org,📲 电报信息",
        "DOMAIN-SUFFIX,t.me,📲 电报信息",
        "MATCH,🐟 漏网之鱼",
    ]

    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "bind-address": "*",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": "127.0.0.1:9090",
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "off",
        "global-client-fingerprint": "chrome",
        "profile": {"store-selected": True, "store-fake-ip": True},
        "geodata-mode": True,
        "geo-auto-update": False,
        "geo-update-interval": 24,
        "geox-url": {
            "geoip": GEO + "geoip.dat",
            "geosite": GEO + "geosite.dat",
            "mmdb": GEO + "country.mmdb",
        },
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan", "*.local", "+.msftconnecttest.com", "+.msftncsi.com",
                               "time.*.com", "ntp.*.com"],
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
        },
        "proxies": nodes,
        "proxy-groups": proxy_groups,
        "rule-providers": providers,
        "rules": rules,
    }

    with open(OUT, "w", encoding="utf-8") as f:
        f.write("# ClashMetaForAndroid (Mihomo) 配置\n")
        f.write(f"# 生成日期: {date_name}  节点数: {len(nodes)}\n")
        f.write("# 节点来源: ClashNode 当日公开订阅（已去重 + 连通性筛选）\n")
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False, width=4096)

    stat = {}
    for p in nodes:
        stat[p["type"]] = stat.get(p["type"], 0) + 1
    print(f"写入 {OUT}：{len(nodes)} 个节点 {stat}")
    print("地区：", [(r, len(regions[r])) for r in region_groups])


if __name__ == "__main__":
    main()
