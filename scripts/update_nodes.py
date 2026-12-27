#!/usr/bin/env python3
"""Node aggregate: upload/tg skip deep (dedupe+geo only); web keeps deep/R2S filter."""
from __future__ import annotations
import argparse, sys, json, re, socket, time, base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deep_probe import mihomo_deep_probe, select_usable
import requests, yaml

VALID_NETWORKS = {"tcp", "udp", "ws", "http", "h2", "grpc", "raw"}
CONNECT_TIMEOUT = 6.0
MAX_WORKERS = 40
MAX_NODES = 360
CN_PROBE_MAX_AGE_HOURS = 36
REALITY_PBK_RE = re.compile(r"^[A-Za-z0-9_-]{40,50}={0,2}$")
# Xray/mihomo: short-id hex, length 0..16 and typically even; empty allowed
REALITY_SID_RE = re.compile(r"^([0-9a-fA-F]{2}){0,8}$")

class _Quoted(str):
    """Force YAML single-quoted scalar (avoid octal/int mis-parse of hex short-id)."""
    pass

def _represent_quoted(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", str(data), style="'")

yaml.add_representer(_Quoted, _represent_quoted)

# Drop legacy / weak protocols everywhere (upload + web + sticky)
DROP_TYPES = {"http", "socks5", "socks", "ss", "shadowsocks", "ssr", "shadowsocksr", "vmess"}
SKIP_PATH_PROBE_TYPES = {"http", "socks5", "socks", "wireguard", "snell"}
BLOCKED_EXIT_CC = {"CN", "HK", "MO"}
PROTOCOL_RANK = {"anytls": 0, "hysteria2": 1, "hysteria": 1, "hy2": 1, "vless": 2, "trojan": 3,
    "tuic": 4, "wireguard": 5, "ss": 20, "shadowsocks": 20, "ssr": 20, "shadowsocksr": 20, "vmess": 20}
DEFAULT_PROTOCOL_RANK = 10
# Advanced protocols: protect slots; UDP-based must not require TCP success
PREFERRED_TYPES = {"anytls", "hysteria2", "hysteria", "hy2"}
# Reserve at least this many preferred slots when available (rest can be vless/trojan)
MIN_PREFERRED_RATIO = 0.28  # ~28% of hard cap
MIN_PREFERRED_FLOOR = 50
PREFERRED_CC_RANK = {"US": 0, "CA": 1, "NO": 2, "SG": 3}
CC_ZH = {"US": "美國", "CA": "加拿大", "NO": "挪威", "SG": "新加坡", "JP": "日本", "KR": "韓國",
    "DE": "德國", "GB": "英國", "FR": "法國", "NL": "荷蘭", "FI": "芬蘭", "SE": "瑞典",
    "CH": "瑞士", "AU": "澳洲", "TW": "台灣", "IN": "印度", "TR": "土耳其", "RU": "俄羅斯",
    "BR": "巴西", "IE": "愛爾蘭", "IT": "義大利", "ES": "西班牙", "PL": "波蘭", "VN": "越南",
    "TH": "泰國", "PH": "菲律賓", "ID": "印尼", "MY": "馬來西亞", "AE": "阿聯酋", "MX": "墨西哥",
    "AR": "阿根廷", "ZA": "南非", "XX": "未知"}
HK_MO_RE = re.compile(r"香港|澳门|澳門|\bhk\b|\bhkg\b|hong\s*kong|\bmo\b|\bmac\b|macau|macao|🇭🇰|🇲🇴", re.I)
NAME_SCRUB_RE = re.compile(r"(中国|大陸|大陆|內地|内地|\bcn\b|\bchina\b|香港|澳门|澳門|\bhk\b|\bhkg\b|hong\s*kong|macau|macao|🇨🇳|🇭🇰|🇲🇴)", re.I)
CC_PATTERNS = [
    ("US", re.compile(r"美国|美國|\busa\b|united\s*states|🇺🇸|(?<![a-z])us(?![a-z])", re.I)),
    ("CA", re.compile(r"加拿大|\bcanada\b|🇨🇦|(?<![a-z])ca(?![a-z])", re.I)),
    ("NO", re.compile(r"挪威|\bnorway\b|🇳🇴|(?<![a-z])no(?![a-z])", re.I)),
    ("SG", re.compile(r"新加坡|\bsingapore\b|🇸🇬|(?<![a-z])sg(?![a-z])", re.I)),
    ("JP", re.compile(r"日本|\bjapan\b|🇯🇵|(?<![a-z])jp(?![a-z])", re.I)),
    ("KR", re.compile(r"韩国|韓國|\bkorea\b|🇰🇷|(?<![a-z])kr(?![a-z])", re.I)),
    ("DE", re.compile(r"德国|德國|\bgermany\b|🇩🇪|(?<![a-z])de(?![a-z])", re.I)),
    ("GB", re.compile(r"英国|英國|\buk\b|🇬🇧|(?<![a-z])gb(?![a-z])", re.I)),
    ("FR", re.compile(r"法国|法國|\bfrance\b|🇫🇷|(?<![a-z])fr(?![a-z])", re.I)),
    ("NL", re.compile(r"荷兰|荷蘭|\bnetherlands\b|🇳🇱|(?<![a-z])nl(?![a-z])", re.I)),
    ("TW", re.compile(r"台湾|台灣|\btaiwan\b|🇹🇼|(?<![a-z])tw(?![a-z])", re.I)),
    ("RU", re.compile(r"俄罗斯|俄羅斯|\brussia\b|🇷🇺|(?<![a-z])ru(?![a-z])", re.I)),
    ("TR", re.compile(r"土耳其|\bturkey\b|🇹🇷|(?<![a-z])tr(?![a-z])", re.I)),
    ("AU", re.compile(r"澳大利亚|澳洲|\baustralia\b|🇦🇺|(?<![a-z])au(?![a-z])", re.I)),
    ("IN", re.compile(r"印度|\bindia\b|🇮🇳|(?<![a-z])in(?![a-z])", re.I)),
    ("BR", re.compile(r"巴西|\bbrazil\b|🇧🇷|(?<![a-z])br(?![a-z])", re.I)),
    ("IE", re.compile(r"爱尔兰|愛爾蘭|\bireland\b|🇮🇪|(?<![a-z])ie(?![a-z])", re.I)),
    ("IT", re.compile(r"意大利|義大利|\bitaly\b|🇮🇹|(?<![a-z])it(?![a-z])", re.I)),
    ("ES", re.compile(r"西班牙|\bspain\b|🇪🇸|(?<![a-z])es(?![a-z])", re.I)),
    ("PL", re.compile(r"波兰|波蘭|\bpoland\b|🇵🇱|(?<![a-z])pl(?![a-z])", re.I)),
    ("VN", re.compile(r"越南|\bvietnam\b|🇻🇳|(?<![a-z])vn(?![a-z])", re.I)),
    ("TH", re.compile(r"泰国|泰國|\bthailand\b|🇹🇭|(?<![a-z])th(?![a-z])", re.I)),
    ("PH", re.compile(r"菲律宾|菲律賓|\bphilippines\b|🇵🇭|(?<![a-z])ph(?![a-z])", re.I)),
    ("ID", re.compile(r"印尼|\bindonesia\b|🇮🇩|(?<![a-z])id(?![a-z])", re.I)),
    ("MY", re.compile(r"马来|馬來|\bmalaysia\b|🇲🇾|(?<![a-z])my(?![a-z])", re.I)),
    ("AE", re.compile(r"阿联酋|迪拜|\buae\b|\bdubai\b|🇦🇪|(?<![a-z])ae(?![a-z])", re.I)),
    ("MX", re.compile(r"墨西哥|\bmexico\b|🇲🇽|(?<![a-z])mx(?![a-z])", re.I)),
    ("AR", re.compile(r"阿根廷|\bargentina\b|🇦🇷|(?<![a-z])ar(?![a-z])", re.I)),
    ("ZA", re.compile(r"南非|\bsouth\s*africa\b|🇿🇦|(?<![a-z])za(?![a-z])", re.I)),
    ("FI", re.compile(r"芬兰|芬蘭|\bfinland\b|🇫🇮|(?<![a-z])fi(?![a-z])", re.I)),
    ("SE", re.compile(r"瑞典|\bsweden\b|🇸🇪|(?<![a-z])se(?![a-z])", re.I)),
    ("CH", re.compile(r"瑞士|\bswitzerland\b|🇨🇭|(?<![a-z])ch(?![a-z])", re.I)),
]
TG_SKIP_URL_RE = re.compile(r"(t\.me/|telegram|register\?|matcha\.su|kitty\.work|luoyun)", re.I)

# Web sources: simple TCP on GitHub, merge after Be, keep original names
DIRECT_SOURCE_MARKERS = (
    "free18/v2ray",
    "raw.githubusercontent.com/free18/",
    "awesome-vpn/awesome-vpn",
    "cdn.jsdelivr.net/gh/awesome-vpn/",
    "stymei.445569.xyz",
)

def is_direct_source(url: str) -> bool:
    u = (url or "").lower()
    return any(m.lower() in u for m in DIRECT_SOURCE_MARKERS)

def proxy_blob(p):
    return " ".join(str(p.get(k) or "") for k in ("name", "server", "servername", "sni", "host"))
def detect_cc(p):
    blob = proxy_blob(p)
    for cc, pat in CC_PATTERNS:
        if pat.search(blob): return cc
    return "XX"
def is_hk_or_mo(p):
    return bool(HK_MO_RE.search(proxy_blob(p)))
def region_priority(p):
    return PREFERRED_CC_RANK.get(detect_cc(p), 100)
def type_priority(p):
    return PROTOCOL_RANK.get(str(p.get("type") or "").strip().lower(), DEFAULT_PROTOCOL_RANK)

def is_preferred(p) -> bool:
    return str(p.get("type") or "").strip().lower() in PREFERRED_TYPES

def preferred_quota(cap: int) -> int:
    return max(MIN_PREFERRED_FLOOR, int(cap * MIN_PREFERRED_RATIO))
def latency_emoji(ms):
    if ms < 150: return "🟢"
    if ms < 400: return "🟡"
    if ms < 800: return "🟠"
    return "🔴"
def scrub_display_name(name):
    s = str(name or "")
    s = re.sub(r"^[🟢🟡🟠🔴]\s*", "", s)
    s = re.sub(r"\[Be\]\s*", "", s, flags=re.I)
    s = re.sub(r"\[(anytls|hy2|hysteria2?|ssr?|vmess|trojan|vless)\]\s*", "", s, flags=re.I)
    s = re.sub(r"\s*\|\s*\d+\s*ms\s*$", "", s, flags=re.I)
    regions = "|".join(re.escape(v) for v in CC_ZH.values() if v and v != "未知")
    if regions: s = re.sub(rf"^({regions})\s+", "", s)
    s = NAME_SCRUB_RE.sub("", s)
    for ch in ":#[]{}&*!|>%@`\\\"'":
        s = s.replace(ch, " ")
    s = re.sub(r"[\x00-\x1f]", "", s)
    s = re.sub(r"\s{2,}", " ", s).strip(" -_|/")
    if len(s) > 36: s = s[:36].rstrip() + "…"
    return s or "node"
def load_urls(path):
    entries = []
    if not path.exists(): return entries
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        if "|" in line:
            url, desc = line.split("|", 1)
            entries.append((url.strip(), desc.strip()))
        else:
            entries.append((line, ""))
    return entries
def extract_urls_from_tg_html(text):
    found = []
    for m in re.finditer(r"<code>(https?://[^<]+)</code>", text, re.I):
        found.append(unescape(m.group(1).strip()))
    for m in re.finditer(r'href="(https?://[^"]+)"', text, re.I):
        u = unescape(m.group(1).strip())
        if re.search(r"sub|clash|subscribe|token|link/", u, re.I):
            found.append(u)
    out, seen = [], set()
    for u in found:
        u = u.strip().rstrip("#")
        if not u.startswith("http") or TG_SKIP_URL_RE.search(u): continue
        if "#http" in u: u = u.split("#", 1)[0]
        if u in seen: continue
        seen.add(u); out.append(u)
    return out
TG_DOC_EXTS = {".html", ".txt", ".yaml", ".yml", ".json"}

def load_tg_export_urls(dir_path):
    if not dir_path.is_dir():
        return []
    entries, seen = [], set()
    for path in sorted(dir_path.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith(".") or name.lower() == "readme.md":
            continue
        if path.suffix.lower() not in TG_DOC_EXTS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            print(f"  WARN tg urls {name}: {e}")
            continue
        if path.suffix.lower() == ".html":
            urls = extract_urls_from_tg_html(text)
        else:
            urls = re.findall(r"https?://[^\s<>\"']+", text)
        n = 0
        for u in urls:
            u = u.strip().rstrip(").,;'\"")
            if not u.startswith("http") or TG_SKIP_URL_RE.search(u):
                continue
            if "#http" in u:
                u = u.split("#", 1)[0]
            if u in seen:
                continue
            seen.add(u)
            entries.append((u, f"tg:{name}"))
            n += 1
        if n:
            print(f"TG export URLs {name}: {n}")
    return entries

def load_tg_share_proxies(dir_path: Path) -> list:
    if not dir_path.is_dir():
        return []
    out = []
    for path in sorted(dir_path.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith(".") or name.lower() == "readme.md":
            continue
        if path.suffix.lower() not in TG_DOC_EXTS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            print(f"  WARN tg share {name}: {e}")
            continue
        found = extract_proxies(text)
        if found:
            print(f"TG YAML {name}: {len(found)} proxies")
            out.extend(found)
            continue
        if "://" in text and any(x in text for x in ("vless://", "ss://", "trojan://", "vmess://", "hysteria2://", "hy2://", "anytls://")):
            links = parse_share_links(text)
            if links:
                print(f"TG share-links {name}: {len(links)} proxies")
                out.extend(links)
    return out

def clean_proxy(p, index):
    if not isinstance(p, dict): return None
    name = str(p.get("name") or f"node-{index}")
    name = re.sub(r"[\x00-\x1f]", "", name).strip() or f"node-{index}"
    p = dict(p); p["name"] = name
    t = str(p.get("type") or "").strip().lower()
    if t in DROP_TYPES: return None
    net = p.get("network")
    if isinstance(net, str):
        base = net.split("#")[0].split("@")[0].strip().lower()
        if base in VALID_NETWORKS: p["network"] = base
        else: p.pop("network", None)
    if not p.get("type") or not p.get("server"): return None
    try: port = int(p.get("port") or 0)
    except (TypeError, ValueError): return None
    if port <= 0 or port > 65535: return None
    p["port"] = port
    if is_hk_or_mo(p): return None
    ro = p.get("reality-opts")
    if isinstance(ro, dict):
        pbk = str(ro.get("public-key") or ro.get("public_key") or "").strip()
        if pbk and not REALITY_PBK_RE.fullmatch(pbk):
            return None
        if not pbk and ("public-key" in ro or "public_key" in ro):
            return None
        sid_raw = ro.get("short-id", ro.get("short_id", ""))
        if sid_raw is None:
            sid = ""
        else:
            sid = str(sid_raw).strip()
        if not REALITY_SID_RE.fullmatch(sid):
            return None
        clean_ro = {}
        if pbk:
            clean_ro["public-key"] = _Quoted(pbk)
        clean_ro["short-id"] = _Quoted(sid)
        p["reality-opts"] = clean_ro
    elif ro is not None and ro != {}:
        return None
    return p
def extract_proxies(text):
    try: data = yaml.safe_load(text)
    except Exception: return []
    if not isinstance(data, dict): return []
    raw = data.get("proxies") or []
    if not isinstance(raw, list): return []
    out = []
    for i, item in enumerate(raw):
        c = clean_proxy(item, i)
        if c: out.append(c)
    return out

def decode_maybe_base64(text: str) -> str:
    t = (text or "").strip()
    if len(t) < 40:
        return text
    compact = re.sub(r"\s+", "", t)
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return text
    pad = "=" * ((4 - len(compact) % 4) % 4)
    dec = ""
    try:
        dec = base64.urlsafe_b64decode(compact + pad).decode("utf-8", "replace")
    except Exception:
        try:
            dec = base64.b64decode(compact + pad).decode("utf-8", "replace")
        except Exception:
            return text
    if any(x in dec for x in ("://", "proxies:", "outbounds", "server:")):
        return dec
    return text

def extract_singbox_outbounds(text: str) -> list:
    try:
        data = json.loads(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    raw = data.get("outbounds") or []
    if not isinstance(raw, list):
        return []
    out = []
    for i, o in enumerate(raw):
        if not isinstance(o, dict):
            continue
        t = str(o.get("type") or "").lower()
        if t in ("selector", "urltest", "direct", "block", "dns", "shadowsocks", "vmess"):
            continue
        name = str(o.get("tag") or o.get("name") or f"sb-{i}")
        server = o.get("server")
        port = o.get("server_port") or o.get("port")
        if not server or not port:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        p = None
        if t == "vless":
            p = {"name": name, "type": "vless", "server": server, "port": port,
                 "uuid": str(o.get("uuid") or ""), "udp": True}
            if o.get("flow"):
                p["flow"] = o["flow"]
            tls = o.get("tls") or {}
            if isinstance(tls, dict) and tls.get("enabled"):
                p["tls"] = True
                p["servername"] = tls.get("server_name") or ""
                utls = tls.get("utls") or {}
                if isinstance(utls, dict) and utls.get("fingerprint"):
                    p["client-fingerprint"] = utls["fingerprint"]
                reality = tls.get("reality") or {}
                if isinstance(reality, dict) and reality.get("enabled"):
                    p["reality-opts"] = {
                        "public-key": str(reality.get("public_key") or ""),
                        "short-id": str(reality.get("short_id") or ""),
                    }
            transport = o.get("transport") or {}
            if isinstance(transport, dict):
                tt = str(transport.get("type") or "").lower()
                if tt == "ws":
                    p["network"] = "ws"
                    wo = {"path": transport.get("path") or "/"}
                    headers = transport.get("headers") or {}
                    if headers:
                        wo["headers"] = headers
                    p["ws-opts"] = wo
                elif tt == "grpc":
                    p["network"] = "grpc"
                    p["grpc-opts"] = {"grpc-service-name": transport.get("service_name") or ""}
        elif t in ("hysteria2", "hy2"):
            p = {"name": name, "type": "hysteria2", "server": server, "port": port,
                 "password": str(o.get("password") or o.get("auth") or "")}
            tls = o.get("tls") or {}
            if isinstance(tls, dict):
                p["sni"] = tls.get("server_name") or ""
                if tls.get("insecure"):
                    p["skip-cert-verify"] = True
                alpn = tls.get("alpn")
                if alpn:
                    p["alpn"] = alpn if isinstance(alpn, list) else [alpn]
            if o.get("up_mbps"):
                p["up"] = f"{o['up_mbps']} Mbps"
            if o.get("down_mbps"):
                p["down"] = f"{o['down_mbps']} Mbps"
        elif t == "trojan":
            p = {"name": name, "type": "trojan", "server": server, "port": port,
                 "password": str(o.get("password") or ""), "udp": True}
            tls = o.get("tls") or {}
            if isinstance(tls, dict):
                p["sni"] = tls.get("server_name") or ""
                if tls.get("insecure"):
                    p["skip-cert-verify"] = True
        elif t == "anytls":
            p = {"name": name, "type": "anytls", "server": server, "port": port,
                 "password": str(o.get("password") or "")}
            tls = o.get("tls") or {}
            if isinstance(tls, dict):
                p["sni"] = tls.get("server_name") or ""
                if tls.get("insecure"):
                    p["skip-cert-verify"] = True
        if not p:
            continue
        c = clean_proxy(p, i)
        if c:
            out.append(c)
    print(f"Sing-box outbounds parse: {len(out)} proxies")
    return out

def extract_all_proxies(text: str) -> list:
    text = decode_maybe_base64(text)
    found = extract_proxies(text)
    if found:
        return found
    found = extract_singbox_outbounds(text)
    if found:
        return found
    if "://" in text and any(x in text for x in ("vless://", "ss://", "trojan://", "vmess://", "hysteria2://", "hy2://", "anytls://")):
        return parse_share_links(text)
    return []

def parse_share_links(text: str) -> list:
    out = []
    for i, raw in enumerate(text.splitlines()):
        line = raw.strip()
        if not line or line.startswith("#"): continue
        try:
            if line.startswith("vless://"):
                u = urlparse(line)
                uuid, host, port = unquote(u.username or ""), u.hostname, u.port
                if not uuid or not host or not port: continue
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                name = unquote(u.fragment) if u.fragment else f"vless-{i}"
                p = {"name": name, "type": "vless", "server": host, "port": int(port),
                     "uuid": uuid, "udp": True, "tls": q.get("security") in ("tls", "reality"),
                     "servername": q.get("sni") or q.get("host") or "",
                     "client-fingerprint": q.get("fp") or "", "network": q.get("type") or "tcp"}
                if q.get("flow"): p["flow"] = q["flow"]
                if q.get("security") == "reality":
                    p["reality-opts"] = {"public-key": q.get("pbk") or "", "short-id": str(q.get("sid") or "")}
                    p["tls"] = True
                if q.get("type") == "ws":
                    p["network"] = "ws"
                    wo = {"path": unquote(q.get("path") or "/")}
                    if q.get("host"): wo["headers"] = {"Host": q["host"]}
                    p["ws-opts"] = wo
                if q.get("type") == "grpc" and q.get("serviceName"):
                    p["grpc-opts"] = {"grpc-service-name": q["serviceName"]}
                c = clean_proxy(p, i)
                if c: out.append(c)
            elif line.startswith("trojan://"):
                u = urlparse(line)
                password, host, port = unquote(u.username or ""), u.hostname, u.port
                if not password or not host or not port: continue
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                name = unquote(u.fragment) if u.fragment else f"trojan-{i}"
                p = {"name": name, "type": "trojan", "server": host, "port": int(port),
                     "password": password, "udp": True, "sni": q.get("sni") or "",
                     "client-fingerprint": q.get("fp") or ""}
                if q.get("type") == "ws":
                    p["network"] = "ws"
                    wo = {"path": unquote(q.get("path") or "/")}
                    if q.get("host"): wo["headers"] = {"Host": q["host"]}
                    p["ws-opts"] = wo
                c = clean_proxy(p, i)
                if c: out.append(c)
            elif line.startswith("hysteria2://") or line.startswith("hy2://"):
                u = urlparse(line)
                password, host, port = unquote(u.username or ""), u.hostname, u.port
                if not password or not host or not port: continue
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                name = unquote(u.fragment) if u.fragment else f"hy2-{i}"
                p = {"name": name, "type": "hysteria2", "server": host, "port": int(port),
                     "password": password, "sni": q.get("sni") or ""}
                if q.get("insecure") in ("1", "true", "True"):
                    p["skip-cert-verify"] = True
                c = clean_proxy(p, i)
                if c: out.append(c)
            elif line.startswith("anytls://"):
                u = urlparse(line)
                password, host, port = unquote(u.username or ""), u.hostname, u.port
                if not password or not host or not port: continue
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                name = unquote(u.fragment) if u.fragment else f"anytls-{i}"
                p = {"name": name, "type": "anytls", "server": host, "port": int(port),
                     "password": password, "sni": q.get("sni") or "", "udp": True}
                if q.get("insecure") in ("1", "true", "True"):
                    p["skip-cert-verify"] = True
                if q.get("fp"):
                    p["client-fingerprint"] = q["fp"]
                c = clean_proxy(p, i)
                if c: out.append(c)
            elif line.startswith("ss://"):
                continue
            elif line.startswith("vmess://"):
                continue
        except Exception:
            continue
    print(f"Share-link parse: {len(out)} proxies")
    return out

def load_manual_subs(dir_path: Path):
    url_entries, proxies = [], []
    if not dir_path.is_dir(): return url_entries, proxies
    for path in sorted(dir_path.iterdir()):
        if not path.is_file(): continue
        name = path.name
        if name.startswith(".") or name.lower() == "readme.md": continue
        if path.suffix.lower() not in {".txt", ".yaml", ".yml", ".json"}: continue
        try: raw = path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            print(f"  WARN manual {name}: {e}"); continue
        found = extract_proxies(raw)
        if found:
            print(f"Manual YAML {name}: {len(found)} proxies"); proxies.extend(found); continue
        if "://" in raw and any(x in raw for x in ("vless://", "ss://", "trojan://", "vmess://")):
            links = parse_share_links(raw)
            if links:
                print(f"Manual share-links {name}: {len(links)} proxies"); proxies.extend(links); continue
        urls = re.findall(r"https?://[^\s<>\"']+", raw)
        n = 0
        for u in urls:
            u = u.strip().rstrip(").,;'\"")
            if not u.startswith("http") or TG_SKIP_URL_RE.search(u): continue
            url_entries.append((u, f"manual:{name}")); n += 1
        if n: print(f"Manual URLs {name}: {n}")
    return url_entries, proxies

def load_previous_final(path: Path):
    if not path.is_file(): return []
    try:
        found = extract_proxies(path.read_text(encoding="utf-8", errors="replace"))
        print(f"Previous final seed {path.name}: {len(found)} nodes"); return found
    except Exception as e:
        print(f"WARN previous final seed: {e}"); return []
def proxy_key(p):
    t = str(p.get("type", "")); server = str(p.get("server", "")); port = str(p.get("port", ""))
    uid = str(p.get("uuid") or p.get("password") or p.get("auth") or "")
    return f"{t}|{server}|{port}|{uid}"
def resolve_ip(host):
    try:
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host): return host
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        return infos[0][4][0] if infos else None
    except Exception: return None
def filter_blocked_exit_servers(proxies):
    hosts = sorted({str(p.get("server") or "") for p in proxies if p.get("server")})
    host_ip = {}
    for h in hosts:
        ip = resolve_ip(h)
        if ip: host_ip[h] = ip
    ips = sorted(set(host_ip.values())); blocked_ips = set()
    for i in range(0, len(ips), 80):
        batch = ips[i:i+80]
        try:
            r = requests.post("http://ip-api.com/batch?fields=status,countryCode,query",
                json=[{"query": ip} for ip in batch], timeout=25)
            if r.status_code != 200: continue
            for row in r.json():
                if isinstance(row, dict) and row.get("status") == "success":
                    if str(row.get("countryCode") or "").upper() in BLOCKED_EXIT_CC:
                        blocked_ips.add(str(row.get("query")))
        except Exception as e: print(f"  WARN geo: {e}")
        time.sleep(0.4)
    kept, dropped = [], 0
    for p in proxies:
        ip = host_ip.get(str(p.get("server") or ""))
        if ip and ip in blocked_ips: dropped += 1; continue
        kept.append(p)
    print(f"CN/HK/MO server IP drop: {dropped}, kept {len(kept)}")
    return kept
def tcp_latency_ms(server, port):
    try:
        if not server or " " in server: return None
        t0 = time.perf_counter()
        with socket.create_connection((server, port), timeout=CONNECT_TIMEOUT): pass
        return (time.perf_counter() - t0) * 1000.0
    except Exception: return None
def probe_alive(proxies):
    alive = []
    def work(p): return p, tcp_latency_ms(str(p["server"]), int(p["port"]))
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = [ex.submit(work, p) for p in proxies]
        for fut in as_completed(futs):
            p, ms = fut.result()
            if ms is not None: alive.append((p, ms))
    return alive
def load_path_probe(path):
    if not path.exists(): return {}
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except Exception: return {}
    updated = data.get("updated") or ""
    try:
        ts = datetime.fromisoformat(updated.replace("Z", "+00:00"))
        age_h = (datetime.now(timezone.utc) - ts.astimezone(timezone.utc)).total_seconds() / 3600.0
        if age_h > CN_PROBE_MAX_AGE_HOURS:
            print(f"Path probe stale ({age_h:.1f}h), ignore"); return {}
    except Exception:
        print("Path probe timestamp parse fail, still using file")
    out = {}
    for row in data.get("results") or []:
        if not row.get("ok"): continue
        key = str(row.get("key") or ""); ms = row.get("ms")
        if key and isinstance(ms, (int, float)): out[key] = float(ms)
    print(f"Path probe loaded: {len(out)} ok keys")
    return out
def format_label(p, display_ms, beyond):
    base = scrub_display_name(str(p["name"]))
    light = latency_emoji(display_ms)
    region = CC_ZH.get(detect_cc(p), "未知")
    if beyond: return f"{light} {region} [Be] {base}"
    return f"{light} {region} {base}"

def format_label_upload(p):
    base = scrub_display_name(str(p.get("name") or "node"))
    region = CC_ZH.get(detect_cc(p), "未知")
    return f"{region} {base}"

def format_label_direct(p):
    return scrub_display_name(str(p.get("name") or "node"))

def build_config(selected, cap):
    seen_names, unique = set(), []
    stats = {"anytls": 0, "hy2": 0, "vless": 0, "trojan": 0, "low": 0, "preferred": 0, "beyond": 0, "upload": 0}
    lights, regions = Counter(), Counter()
    for item in selected:
        if len(item) == 4:
            p, o_ms, be_ms, is_upload = item
        else:
            p, o_ms, be_ms = item
            is_upload = False
        p = dict(p); t = str(p.get("type") or "").lower()
        if region_priority(p) < 100: stats["preferred"] += 1
        if t == "anytls": stats["anytls"] += 1
        elif t in ("hysteria2", "hysteria", "hy2"): stats["hy2"] += 1
        elif t == "vless": stats["vless"] += 1
        elif t == "trojan": stats["trojan"] += 1
        elif t in ("ss", "shadowsocks", "ssr", "shadowsocksr", "vmess"): stats["low"] += 1
        beyond = (be_ms is not None) and (not is_upload)
        if beyond: stats["beyond"] += 1
        if is_upload: stats["upload"] += 1
        regions[CC_ZH.get(detect_cc(p), "未知")] += 1
        if is_upload:
            if p.pop("_direct", False):
                label = format_label_direct(p)
                lights["direct"] += 1
            else:
                label = format_label_upload(p)
                lights["upload"] += 1
        else:
            display = float(be_ms) if beyond else float(o_ms or 0)
            lights[latency_emoji(display)] += 1
            label = format_label(p, display, beyond)
        if label in seen_names:
            k = 2
            while f"{label}-{k}" in seen_names: k += 1
            label = f"{label}-{k}"
        p["name"] = label; seen_names.add(label); unique.append(p)
    names = [p["name"] for p in unique] or ["DIRECT"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cfg = {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info", "ipv6": False,
        "proxies": unique,
        "proxy-groups": [
            {"name": "🚀 节点选择", "type": "select", "proxies": ["♻️ 自动选择", "DIRECT"] + names},
            {"name": "♻️ 自动选择", "type": "url-test", "proxies": names,
             "url": "https://www.gstatic.com/generate_204", "interval": 600, "tolerance": 200}],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,🚀 节点选择"]}
    if len(unique) > cap: raise RuntimeError(f"BUG: {len(unique)} > {cap}")
    header = (
        f"# Ryukyou nodes | updated {now} | count={len(unique)} | hard_cap={cap} | "
        f"Beyond[Be]={stats['beyond']} | lights={dict(lights)} | regions={dict(regions)} | "
        f"anytls={stats['anytls']} hy2={stats['hy2']} vless={stats['vless']} trojan={stats['trojan']} low={stats['low']}\n"
        f"# upload_direct={stats['upload']} | direct_soft_tcp+preferred_quota | no ss/ssr/vmess | reality short-id validated\n"
    )
    return header + yaml.dump(cfg, allow_unicode=True, sort_keys=False, default_flow_style=False)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources/urls.txt")
    ap.add_argument("--tg-exports", default="sources/tg_exports")
    ap.add_argument("--manual-subs", default="sources/manual_subs")
    ap.add_argument("--output-dir", default="output")
    ap.add_argument("--max-nodes", type=int, default=MAX_NODES)
    ap.add_argument("--cn-probe", default="output/cn_probe_results.json")
    args = ap.parse_args()
    cap = max(1, min(int(args.max_nodes), MAX_NODES))
    out_dir = Path(args.output_dir); out_dir.mkdir(parents=True, exist_ok=True)
    web_entries = load_urls(Path(args.sources))
    tg_entries = load_tg_export_urls(Path(args.tg_exports))
    if tg_entries:
        print(f"TG export http subs: {len(tg_entries)}")
        web_entries.extend(tg_entries)
    manual_urls, manual_proxies = load_manual_subs(Path(args.manual_subs))
    if manual_urls:
        print(f"Manual http subs: {len(manual_urls)}")
        web_entries.extend(manual_urls)
    tg_share = load_tg_share_proxies(Path(args.tg_exports))
    priority_proxies = list(manual_proxies) + list(tg_share)
    print(f"Upload/TG priority proxies: {len(priority_proxies)}")

    deduped_entries, seen_u = [], set()
    for u, d in web_entries:
        if u in seen_u:
            continue
        seen_u.add(u)
        deduped_entries.append((u, d))
    web_entries = deduped_entries
    if not web_entries and not priority_proxies:
        raise SystemExit("No sources")

    web_proxies = []
    direct_proxies = []
    for i, (url, desc) in enumerate(web_entries, 1):
        try:
            print(f"[{i}/{len(web_entries)}] Fetch web {url}")
            r = requests.get(url, timeout=35)
            r.raise_for_status()
            found = extract_all_proxies(r.text)
            if is_direct_source(url):
                for p in found:
                    p = dict(p)
                    p["_direct"] = True
                    direct_proxies.append(p)
                print(f"  -> {len(found)} DIRECT (simple TCP later) ({desc})")
            else:
                print(f"  -> {len(found)} ({desc})")
                web_proxies.extend(found)
        except Exception as e:
            print(f"  WARN: {e}")

    print(f"Direct-source raw proxies: {len(direct_proxies)}")

    prev_final = load_previous_final(out_dir / "clash_clean.yaml")
    prev_keys = {proxy_key(p) for p in prev_final}

    prio_dedup, seen_p = [], set()
    for p in priority_proxies:
        k = proxy_key(p)
        if k in seen_p:
            continue
        seen_p.add(k)
        prio_dedup.append(p)
    prio_geo = filter_blocked_exit_servers(prio_dedup)
    UPLOAD_KEEP = {"anytls", "hysteria2", "hysteria", "hy2", "vless", "trojan", "tuic"}
    kept_u, dropped_u = [], 0
    for p in prio_geo:
        t = str(p.get("type") or "").lower()
        if t in DROP_TYPES:
            dropped_u += 1
            continue
        if t and t not in UPLOAD_KEEP and t not in ("wireguard",):
            dropped_u += 1
            continue
        kept_u.append(p)
    kept_u.sort(key=lambda p: (type_priority(p), str(p.get("server") or "")))
    prio_geo = kept_u
    print(f"Upload/TG after geo+proto: {len(prio_geo)} (dropped_legacy={dropped_u})")

    dir_dedup, seen_d = [], set()
    for p in direct_proxies:
        k = proxy_key(p)
        if k in seen_d or k in seen_p:
            continue
        seen_d.add(k)
        dir_dedup.append(p)
    dir_geo = filter_blocked_exit_servers(dir_dedup)
    dir_kept = []
    for p in dir_geo:
        t = str(p.get("type") or "").lower()
        if t in DROP_TYPES:
            continue
        if t and t not in UPLOAD_KEEP and t not in ("wireguard",):
            continue
        dir_kept.append(p)
    print(f"Direct after geo+proto: {len(dir_kept)}; simple TCP probe (preferred soft-keep) ...")
    dir_tcp = {proxy_key(p): ms for p, ms in probe_alive(dir_kept)}
    dir_alive = []  # list[(proxy, ms)]
    soft_keep = 0
    for p in dir_kept:
        k = proxy_key(p)
        ms = dir_tcp.get(k)
        if ms is not None:
            dir_alive.append((p, ms))
        elif is_preferred(p):
            # Hy2 is UDP; TCP miss must not discard advanced protocols from trusted sources
            dir_alive.append((p, 9999.0))
            soft_keep += 1
    dir_alive.sort(key=lambda x: (0 if is_preferred(x[0]) else 1, type_priority(x[0]), x[1]))
    print(f"Direct kept: {len(dir_alive)} (tcp_ok={len(dir_tcp)} preferred_soft={soft_keep})")

    web_dedup, seen_w = [], set()
    for p in web_proxies:
        k = proxy_key(p)
        if k in seen_w or k in seen_p or k in seen_d:
            continue
        seen_w.add(k)
        web_dedup.append(p)
    for p in prev_final:
        k = proxy_key(p)
        if k in seen_w or k in seen_p or k in seen_d:
            continue
        seen_w.add(k)
        web_dedup.append(p)
    web_geo = filter_blocked_exit_servers(web_dedup)
    print("Web overseas TCP probe ...")
    alive = probe_alive(web_geo)
    print(f"Web TCP reachable: {len(alive)}")
    alive_keys = {proxy_key(p) for p, _ in alive}
    web_preferred_soft = []
    for p in web_geo:
        if proxy_key(p) in alive_keys:
            continue
        if is_preferred(p):
            web_preferred_soft.append(p)
    print(f"Web preferred soft-keep (TCP fail but advanced proto): {len(web_preferred_soft)}")
    candidates, skipped_proto = [], 0
    for p, ms in alive:
        if str(p.get("type") or "").lower() in SKIP_PATH_PROBE_TYPES:
            skipped_proto += 1
            continue
        candidates.append({
            "key": proxy_key(p), "server": p.get("server"), "port": p.get("port"),
            "type": p.get("type"), "name": p.get("name"), "overseas_ms": round(ms, 1),
        })
    (out_dir / "candidates.json").write_text(json.dumps({
        "updated": datetime.now(timezone.utc).isoformat(),
        "candidates": candidates,
        "drop_types": sorted(DROP_TYPES),
        "skipped_path_probe_count": skipped_proto,
        "source_url_count": len(web_entries),
        "sticky_seed": len(prev_final),
        "upload_direct": len(prio_geo),
        "direct_tcp": len(dir_alive),
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    path_map = load_path_probe(Path(args.cn_probe))
    LEGACY_TYPES = {"hysteria", "tuic"}
    path_alive, web_extra = [], []
    for p, ms in alive:
        k = proxy_key(p)
        if path_map and k in path_map:
            path_alive.append(p)
        elif k in prev_keys or str(p.get("type") or "").lower() in LEGACY_TYPES:
            web_extra.append(p)
        elif str(p.get("type") or "").lower() in ("anytls", "hysteria2", "hy2", "vless", "trojan"):
            web_extra.append(p)
    seen_pool, ordered = set(), []
    for p in path_alive + web_extra:
        k = proxy_key(p)
        if k in seen_pool:
            continue
        seen_pool.add(k)
        ordered.append(p)
    pool = ordered
    pool.sort(key=lambda p: (
        0 if proxy_key(p) in prev_keys else 1,
        type_priority(p),
    ))
    print(f"Web deep pool: {len(pool)} path={len(path_alive)} extra={len(web_extra)} cap={cap}")
    deep = mihomo_deep_probe(pool)
    web_selected = select_usable(alive, path_map, deep, cap)
    print(f"Web deep selected: {len(web_selected)}")

    # Final merge with protocol diversity:
    # Prefer advanced protocols (anytls/hy2); soft-keep when TCP probe fails (UDP).
    # Order within each wave: preferred first, then others.
    pq = preferred_quota(cap)
    selected, seen_final = [], set()
    pref_count = 0

    def _try_add(p, o_ms, be_ms, is_upload, force_pref_slot=False):
        nonlocal pref_count
        if len(selected) >= cap:
            return False
        k = proxy_key(p)
        if k in seen_final:
            return False
        t = str(p.get("type") or "").lower()
        if t in DROP_TYPES:
            return False
        pref = t in PREFERRED_TYPES
        # Once preferred quota filled, still allow preferred; but when full cap,
        # prefer not to flood remaining seats with vless if we still need preferred
        if (not pref) and (not force_pref_slot) and pref_count < pq and len(selected) >= cap - (pq - pref_count):
            # leave seats for later preferred waves
            return False
        seen_final.add(k)
        selected.append((p, o_ms, be_ms, is_upload))
        if pref:
            pref_count += 1
        return True

    def _wave(items, label):
        """items: iterable of (p, o_ms, be_ms, is_upload)"""
        items = list(items)
        items.sort(key=lambda x: (0 if is_preferred(x[0]) else 1, type_priority(x[0])))
        n = 0
        for p, o_ms, be_ms, is_upload in items:
            if _try_add(p, o_ms, be_ms, is_upload):
                n += 1
        print(f"Merge {label}: {n}")
        return n

    # 1) Be preferred, then Be others
    be_items = [(item[0], item[1], item[2], False) for item in web_selected if item[2] is not None]
    be_added = _wave(be_items, "Be")

    # 2) Direct trusted sources (TCP or preferred soft)
    dir_items = []
    for p, ms in dir_alive:
        p = dict(p)
        p["_direct"] = True
        dir_items.append((p, float(ms), None, True))
    dir_added = _wave(dir_items, "direct")

    # 3) Upload / TG (no probe) — your hand-picked nodes
    up_items = [(p, 0.0, None, True) for p in prio_geo]
    up_added = _wave(up_items, "upload/tg")

    # 4) Web preferred that failed TCP (soft)
    soft_items = [(p, 9999.0, None, False) for p in web_preferred_soft]
    soft_added = _wave(soft_items, "web-preferred-soft")

    # 5) Other web selected (non-Be)
    web_items = [(item[0], item[1], item[2], False) for item in web_selected if item[2] is None]
    web_added = _wave(web_items, "other-web")

    # If still under preferred quota, try to backfill preferred from anywhere left
    if pref_count < pq:
        backfill = []
        for p, ms in dir_alive:
            if is_preferred(p):
                pp = dict(p); pp["_direct"] = True
                backfill.append((pp, float(ms), None, True))
        for p in prio_geo:
            if is_preferred(p):
                backfill.append((p, 0.0, None, True))
        for p in web_preferred_soft:
            backfill.append((p, 9999.0, None, False))
        for item in web_selected:
            if is_preferred(item[0]):
                backfill.append((item[0], item[1], item[2], False))
        bf = _wave(backfill, "preferred-backfill")
    else:
        bf = 0

    if len(selected) > cap:
        # Drop non-preferred first, then weaker protocols
        selected.sort(key=lambda x: (0 if is_preferred(x[0]) else 1, type_priority(x[0]), 0 if x[2] is not None else 1))
        selected = selected[:cap]
        pref_count = sum(1 for x in selected if is_preferred(x[0]))

    print(
        f"Final selected: {len(selected)}/{cap} preferred={pref_count}/{pq} "
        f"(be={be_added} direct={dir_added} upload={up_added} soft={soft_added} web={web_added} bf={bf})"
    )
    (out_dir / "clash_clean.yaml").write_text(build_config(selected, cap), encoding="utf-8")
    be_n = sum(1 for x in selected if (not x[3]) and x[2] is not None)
    up_n = sum(1 for x in selected if x[3])
    type_c = Counter(str(x[0].get("type", "")).lower() for x in selected)
    sticky_kept = sum(1 for x in selected if proxy_key(x[0]) in prev_keys)
    (out_dir / "nodes_stats.txt").write_text(
        f"updated={datetime.now(timezone.utc).isoformat()}\nsource_urls={len(web_entries)}\n"
        f"final_count={len(selected)} upload_direct={up_n} final_beyond_Be={be_n} hard_cap={cap} direct_tcp={dir_added} preferred={pref_count}\n"
        f"deep_pass={len(deep)} path_ok={len(path_map)} sticky_seed={len(prev_final)} sticky_kept={sticky_kept}\n"
        f"types={dict(type_c)}\n", encoding="utf-8")
    print(f"Sticky kept: {sticky_kept}/{len(prev_final)}"); print("Done.")

if __name__ == "__main__":
    main()
