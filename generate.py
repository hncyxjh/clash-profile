# -*- coding: utf-8 -*-
"""每天自动抓取 ClashNode 订阅，生成 ClashMetaForAndroid(Mihomo) 配置。

流程: 抓取 -> 去重 -> TCP 连通性筛选 -> 用 mihomo 真实测速(走代理请求 gstatic 204)
      -> 只保留延迟最低的一批节点 -> 输出 clash.yaml

输出: 同目录下的 clash.yaml
失败(无可用节点)时以非 0 退出，避免用空配置覆盖已有文件。
"""
import gzip
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import yaml

OUT = "clash.yaml"
SRC = "https://node.clashnode.cc/uploads/{y}/{m}/{i}-{d}.yaml"

MIRROR = "https://gh-proxy.com/https://raw.githubusercontent.com/"
ACL = MIRROR + "ACL4SSR/ACL4SSR/master/Clash/"
GEO = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/"

# 保留节点数量: 总榜前 TOP_TOTAL 个，且每个地区至少保留 TOP_PER_REGION 个
# 节点池越小，手机端 url-test 测速越快、列表越清爽
TOP_TOTAL = 120
TOP_PER_REGION = 15
# 公开匿名代理质量差、隐私风险高，不纳入
LOW_QUALITY_TYPES = {"http", "socks5"}
# 节点在配置里的排列顺序（亚洲在前，方便手动挑；美国放最后）
REGION_ORDER = ["香港", "台湾", "日本", "新加坡", "韩国", "其他地区", "美国"]

MIHOMO_VERSION = "v1.19.35"
PROBE_API = "http://127.0.0.1:19090"
PROBE_SECRET = "probe-secret"
PROBE_URL = "https://www.gstatic.com/generate_204"
PROBE_TIMEOUT_MS = 3000
PROBE_CONCURRENCY = 96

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


# ---------------- mihomo 真实测速 ----------------

def mihomo_asset():
    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        arch = machine
    if system == "linux":
        return f"mihomo-linux-{arch}-{MIHOMO_VERSION}.gz", f"mihomo-{MIHOMO_VERSION}"
    if system == "windows":
        return f"mihomo-windows-{arch}-{MIHOMO_VERSION}.zip", f"mihomo-{MIHOMO_VERSION}.exe"
    return None, None


def ensure_mihomo():
    """返回可执行的 mihomo 路径；找不到则自动下载。"""
    env_bin = os.environ.get("MIHOMO_BIN")
    if env_bin and os.path.exists(env_bin):
        return env_bin
    asset, exe = mihomo_asset()
    if not asset:
        return None
    local = os.path.join(".", "bin", exe)
    if os.path.exists(local):
        return local
    os.makedirs("./bin", exist_ok=True)
    base = f"https://github.com/MetaCubeX/mihomo/releases/download/{MIHOMO_VERSION}/{asset}"
    urls = [base, "https://gh-proxy.com/" + base]
    raw_path = os.path.join("./bin", asset)
    for u in urls:
        try:
            print(f"下载 mihomo: {u}")
            urllib.request.urlretrieve(u, raw_path)
            break
        except Exception as e:
            print(f"  下载失败: {e}")
    else:
        return None
    if asset.endswith(".gz"):
        with gzip.open(raw_path, "rb") as fi, open(local, "wb") as fo:
            shutil.copyfileobj(fi, fo)
        os.chmod(local, 0o755)
    else:
        with zipfile.ZipFile(raw_path) as z:
            for n in z.namelist():
                if n.endswith(".exe"):
                    with z.open(n) as fi, open(local, "wb") as fo:
                        shutil.copyfileobj(fi, fo)
                    break
    os.remove(raw_path)
    return local if os.path.exists(local) else None


def api_get(path, timeout=15):
    req = urllib.request.Request(PROBE_API + path, headers={"Authorization": f"Bearer {PROBE_SECRET}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def probe_delays(binary, proxies):
    """启动一个临时 mihomo，通过它的 API 实测每个节点的延迟。返回 {name: 延迟ms}。"""
    workdir = tempfile.mkdtemp(prefix="mihomo-probe-")
    conf = {
        "mixed-port": 17890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "silent",
        "external-controller": "127.0.0.1:19090",
        "secret": PROBE_SECRET,
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
    }
    conf_path = os.path.join(workdir, "probe.yaml")
    with open(conf_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(conf, f, allow_unicode=True, sort_keys=False)

    proc = subprocess.Popen([binary, "-d", workdir, "-f", conf_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ready = False
        for _ in range(60):
            time.sleep(1)
            try:
                api_get("/version", timeout=2)
                ready = True
                break
            except Exception:
                if proc.poll() is not None:
                    print("mihomo 提前退出，跳过测速")
                    return {}
        if not ready:
            print("mihomo API 未就绪，跳过测速")
            return {}

        def one(p):
            name = p["name"]
            q = urllib.parse.urlencode({"timeout": PROBE_TIMEOUT_MS, "url": PROBE_URL})
            try:
                r = api_get(f"/proxies/{urllib.parse.quote(name, safe='')}/delay?{q}", timeout=20)
                return name, int(r.get("delay", 0))
            except Exception:
                return name, 0

        with ThreadPoolExecutor(max_workers=PROBE_CONCURRENCY) as pool:
            results = list(pool.map(one, proxies))
        return {n: d for n, d in results if d > 0}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(workdir, ignore_errors=True)


def pick_fastest(nodes, delays):
    """按延迟选: 总榜前 TOP_TOTAL + 各地区保底 TOP_PER_REGION。"""
    ranked = sorted(delays.items(), key=lambda kv: kv[1])
    by_name = {p["name"]: p for p in nodes}
    chosen, seen = [], set()
    for name, _ in ranked[:TOP_TOTAL]:
        if name in by_name and name not in seen:
            chosen.append(name)
            seen.add(name)
    per_region = {}
    for name, d in ranked:
        per_region.setdefault(region_of(name), []).append((name, d))
    for reg, items in per_region.items():
        for name, _ in items[:TOP_PER_REGION]:
            if name not in seen:
                chosen.append(name)
                seen.add(name)
    return [by_name[n] for n in chosen]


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
        if t not in SUPPORTED or t in LOW_QUALITY_TYPES:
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
    candidates = keep_tcp + keep_udp
    print(f"TCP 可连通 {len(keep_tcp)}，UDP 型 {len(keep_udp)}，候选 {len(candidates)}")
    if len(candidates) < 5:
        print("可用节点过少，放弃写入")
        sys.exit(1)

    # 给候选节点临时编唯一名，供测速 API 使用
    for idx, p in enumerate(candidates):
        base = str(p.get("name", "node")).strip()
        base = "".join(ch for ch in base if ch.isprintable())[:24] or "node"
        p["name"] = f"{idx + 1:03d} {base}"

    binary = ensure_mihomo()
    nodes = None
    if binary:
        print(f"开始真实测速（{len(candidates)} 个节点）…")
        t0 = time.time()
        delays = probe_delays(binary, candidates)
        print(f"测速完成，可用 {len(delays)} 个，耗时 {time.time() - t0:.0f}s")
        if delays:
            nodes = pick_fastest(candidates, delays)
            print(f"保留最快 {len(nodes)} 个")
            if len(nodes) < 10:
                print(f"可用节点仅 {len(nodes)} 个，疑似测速异常，放弃写入")
                sys.exit(1)
    else:
        print("[warn] 没有 mihomo 可执行文件，跳过测速")

    if not nodes:
        # 兜底：测速不可用时按原顺序取前 150 个
        nodes = candidates[:150]

    def base_name(p):
        return re.sub(r"^\d{3}\s+", "", p["name"]).strip() or "node"

    def region_rank(p):
        r = region_of(base_name(p))
        return REGION_ORDER.index(r) if r in REGION_ORDER else len(REGION_ORDER)

    # 稳定排序：亚洲节点排前面（编号 001 起），同一地区内仍按延迟从低到高
    nodes.sort(key=region_rank)

    regions, used = {}, set()
    for idx, p in enumerate(nodes):
        base = base_name(p)
        name = f"{idx + 1:03d} {base}"
        while name in used:
            name += "'"
        used.add(name)
        p["name"] = name
        regions.setdefault(region_of(base), []).append(name)

    order = ["香港", "台湾", "日本", "新加坡", "韩国", "美国", "其他地区"]
    region_groups = [r for r in order if regions.get(r)]
    asia_names = [n for r in ("香港", "台湾", "日本", "新加坡", "韩国") for n in regions.get(r, [])]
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

    TEST_URL = "https://www.gstatic.com/generate_204"
    top_groups = ["♻️ 自动选择", "🔁 故障转移"]
    if asia_names:
        top_groups.append("🌏 亚洲优先")
    proxy_groups = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": top_groups + region_groups + ["🎯 全球直连"]},
        {"name": "♻️ 自动选择", "type": "url-test", "url": TEST_URL,
         "interval": 300, "tolerance": 50, "lazy": True, "proxies": all_names},
        {"name": "🔁 故障转移", "type": "fallback", "url": TEST_URL,
         "interval": 300, "lazy": True, "proxies": all_names},
    ]
    if asia_names:
        # 亚洲节点单独一组做 url-test；外层「亚洲优先」用 fallback 兜底：
        # 亚洲整组不可用时自动回退到「♻️ 自动选择」（全部节点），不会出现选中后连不上的情况
        proxy_groups.append({"name": "🌏 亚洲节点", "type": "url-test", "url": TEST_URL,
                             "interval": 300, "tolerance": 50, "lazy": True, "proxies": asia_names})
        proxy_groups.append({"name": "🌏 亚洲优先", "type": "fallback", "url": TEST_URL,
                             "interval": 300, "lazy": True, "proxies": ["🌏 亚洲节点", "♻️ 自动选择"]})
    for r in region_groups:
        proxy_groups.append({"name": r, "type": "url-test", "url": TEST_URL,
                             "interval": 300, "tolerance": 50, "lazy": True, "proxies": regions[r]})
    proxy_groups += [
        {"name": "🌍 国外媒体", "type": "select", "proxies": ["🚀 节点选择"] + (["🌏 亚洲优先"] if asia_names else []) + region_groups + ["🎯 全球直连"]},
        {"name": "📲 电报信息", "type": "select", "proxies": ["🚀 节点选择"] + (["🌏 亚洲优先"] if asia_names else []) + region_groups + ["🎯 全球直连"]},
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
        f.write("# 节点来源: ClashNode 当日公开订阅（已去重 + 真实测速筛选，仅保留最快的一批）\n")
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False, width=4096)

    stat = {}
    for p in nodes:
        stat[p["type"]] = stat.get(p["type"], 0) + 1
    print(f"写入 {OUT}：{len(nodes)} 个节点 {stat}")
    print("地区：", [(r, len(regions[r])) for r in region_groups])


if __name__ == "__main__":
    main()
