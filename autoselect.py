import copy
import hashlib
import ipaddress
import json
import re
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.request
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

VERSION = "4.3"
OUT = Path("public")
SITE_BASE = "https://geniy163.github.io/vpn-auto/"

WORKERS = 20
MAX_CANDIDATES = 3000

MAX_NODES_ALL = 10
MAX_NODES_SITES = 10
MAX_NODES_YOUTUBE = 6
MAX_NODES_WHITE = 12

MAX_LATENCY = 4000
SITES_FAST_LATENCY = 2000
WHITE_MAX_LATENCY = 6500
YOUTUBE_MAX_LATENCY = 5000

MIN_MBPS = 1.5
SPEED_BYTES = 2000000
SPEED_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_BYTES}"

PROBE_URL = "https://www.gstatic.com/generate_204"
YOUTUBE_URL = "https://www.youtube.com/generate_204"
YOUTUBE_API_URL = "https://youtubei.googleapis.com/"
YOUTUBE_IMG_URL = "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
GEO_URL = "https://www.cloudflare.com/cdn-cgi/trace"

BLOCKED_YT_COUNTRIES = {"RU", "BY", "CN", "IR"}
PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}
PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
]
BOOTSTRAP_DNS = "77.88.8.8"

COUNTRIES = {
    "DE": "Германия",
    "NL": "Нидерланды",
    "FI": "Финляндия",
    "EE": "Эстония",
    "LT": "Литва",
    "PL": "Польша",
    "GB": "Великобритания",
    "US": "США",
    "FR": "Франция",
    "SE": "Швеция",
    "LV": "Латвия",
    "CH": "Швейцария",
    "AT": "Австрия",
    "CZ": "Чехия",
    "CA": "Канада",
    "JP": "Япония",
    "SG": "Сингапур",
}


def parse_vless_link(link, require_finalmask=False):
    """Parse VLESS link into Xray outbound without disabling TLS verification."""
    u = urlsplit(link)
    if u.scheme != "vless" or not u.hostname or not u.port or not u.username:
        raise ValueError("not_vless")
    if not (1 <= u.port <= 65535):
        raise ValueError("invalid_port")

    q = parse_qs(u.query, keep_blank_values=True)
    if any(len(v) != 1 for v in q.values()):
        raise ValueError("duplicate_parameter")

    def get(k, default=""):
        vals = q.get(k)
        if not vals or not vals[0]:
            return default
        return vals[0]

    fm_raw = get("fm")
    if require_finalmask and not fm_raw:
        raise ValueError("no_finalmask")

    net = get("type", "tcp").lower()
    if net not in ("tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"):
        raise ValueError("unsupported_transport")

    header_type = get("headerType", "none").lower()
    if net in ("tcp", "raw") and header_type != "none":
        raise ValueError("unsupported_transport")

    security = get("security", "none").lower()
    if security not in ("none", "tls", "reality"):
        raise ValueError("unsupported_security")

    mask = None
    if fm_raw:
        try:
            mask = json.loads(fm_raw)
        except Exception:
            try:
                mask = json.loads(unquote(fm_raw))
            except Exception as exc:
                raise ValueError("invalid_finalmask") from exc
        if not isinstance(mask, dict) or not mask:
            raise ValueError("invalid_finalmask")

    stream = {
        "network": "raw" if (net == "raw" or (net == "tcp" and mask)) else ("xhttp" if net == "splithttp" else net),
        "security": security,
    }
    if mask:
        stream["finalmask"] = mask

    if security == "reality":
        pbk = get("pbk")
        sni = get("sni")
        if not pbk or not sni:
            raise ValueError("missing_reality_parameters")
        stream["realitySettings"] = {
            "serverName": sni,
            "publicKey": pbk,
            "fingerprint": get("fp", "chrome"),
            "shortId": get("sid", ""),
            "spiderX": get("spx", "/"),
        }
        if get("pqv"):
            stream["realitySettings"]["mldsa65Verify"] = get("pqv")
    elif security == "tls":
        tls_settings = {
            "serverName": get("sni", u.hostname),
            "fingerprint": get("fp", "chrome"),
            "allowInsecure": False,
        }
        alpn = [a.strip() for a in get("alpn").split(",") if a.strip()]
        if alpn:
            tls_settings["alpn"] = alpn
        stream["tlsSettings"] = tls_settings

    if net == "ws":
        ws_cfg = {}
        if get("path"):
            ws_cfg["path"] = unquote(get("path"))
        if get("host"):
            ws_cfg["headers"] = {"Host": get("host")}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        grpc_cfg = {}
        if get("serviceName"):
            grpc_cfg["serviceName"] = unquote(get("serviceName"))
        if get("mode") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif net in ("xhttp", "splithttp"):
        xhttp_cfg = {}
        if get("path"):
            xhttp_cfg["path"] = unquote(get("path"))
        if get("host"):
            xhttp_cfg["host"] = get("host")
        if get("mode"):
            xhttp_cfg["mode"] = get("mode")
        stream["xhttpSettings"] = xhttp_cfg
    elif net == "httpupgrade":
        hu_cfg = {}
        if get("path"):
            hu_cfg["path"] = unquote(get("path"))
        if get("host"):
            hu_cfg["host"] = get("host")
        stream["httpupgradeSettings"] = hu_cfg

    user_id = str(uuid.UUID(unquote(u.username)))
    user = {
        "id": user_id,
        "encryption": get("encryption", "none"),
    }
    if get("flow"):
        user["flow"] = get("flow")

    node = {
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": u.hostname,
                    "port": u.port,
                    "users": [user],
                }
            ]
        },
        "streamSettings": stream,
    }
    name = unquote(u.fragment).strip() or ("VLESS FinalMask" if mask else "VLESS")
    return node, name, bool(mask)


def link_fingerprint(link):
    """Build a (protocol, host, port, credential) tuple for matching JSON nodes back to native TXT links."""
    try:
        u = urlsplit(link)
        scheme = u.scheme.lower()
        if scheme == "vless" and u.hostname and u.port and u.username:
            return ("vless", u.hostname.lower(), int(u.port), str(uuid.UUID(unquote(u.username))).lower())
        if scheme == "trojan" and u.hostname and u.port and u.username:
            return ("trojan", u.hostname.lower(), int(u.port), unquote(u.username))
    except Exception:
        return None
    return None


def node_fingerprint(node):
    proto = node.get("protocol")
    s = node.get("settings", {})
    try:
        if proto == "vless":
            v = s["vnext"][0]
            uid = str(uuid.UUID(v["users"][0]["id"])).lower()
            return ("vless", v["address"].lower(), int(v["port"]), uid)
        if proto == "trojan":
            v = s["servers"][0]
            return ("trojan", v["address"].lower(), int(v["port"]), v["password"])
    except Exception:
        return None
    return None


def endpoints(node):
    s = node.get("settings", {})
    return s.get("vnext") or s.get("servers") or []


def enforce_tls_verification(node):
    """Ensure allowInsecure is never enabled."""
    tls = node.get("streamSettings", {}).get("tlsSettings")
    if isinstance(tls, dict) and tls.get("allowInsecure"):
        tls["allowInsecure"] = False
    return node


def public_endpoint(node):
    try:
        eps = endpoints(node)
        if not eps:
            return False
        for ep in eps:
            addr = ep.get("address")
            if not addr:
                return False
            infos = socket.getaddrinfo(addr, None, type=socket.SOCK_STREAM)
            if not infos:
                return False
            for info in infos:
                if not ipaddress.ip_address(info[4][0]).is_global:
                    return False
        return True
    except Exception:
        return False


def tcp_reachable(node, timeout=2.5):
    try:
        for ep in endpoints(node):
            addr = ep.get("address")
            port = int(ep.get("port", 0))
            if not addr or not (1 <= port <= 65535):
                return False
            with socket.create_connection((addr, port), timeout=timeout):
                return True
    except Exception:
        return False
    return False


def collect_server_domains(selected_nodes):
    domains = []
    for n in selected_nodes:
        for ep in endpoints(n):
            addr = ep.get("address", "").strip()
            if not addr:
                continue
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                domains.append(addr.lower())
    return sorted(set(domains))


def build_config(
    name,
    selected_nodes,
    companion_nodes=None,
    auto=False,
    port=10808,
    probe_url=PROBE_URL,
    probe_interval="30s",
    block_quic=False,
    testing=False,
):
    assert selected_nodes
    companions = companion_nodes or []

    socks_inbound = {
        "tag": "socks",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
    }
    if not testing:
        socks_inbound["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": True,
        }

    inbounds = [socks_inbound]
    if not testing:
        inbounds.append(
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": True,
                },
            }
        )

    outbounds = (
        copy.deepcopy(selected_nodes)
        + copy.deepcopy(companions)
        + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ]
    )

    result = {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
    }

    if not testing:
        server_domains = collect_server_domains(selected_nodes)
        dns_servers = ["1.1.1.1", "8.8.8.8"]
        if server_domains:
            dns_servers.insert(
                0,
                {
                    "address": BOOTSTRAP_DNS,
                    "domains": [f"full:{d}" for d in server_domains],
                },
            )
        result["dns"] = {
            "queryStrategy": "UseIPv4",
            "servers": dns_servers,
        }

        rules = [
            {
                "type": "field",
                "ip": PRIVATE_CIDRS,
                "outboundTag": "direct",
            }
        ]
        if server_domains:
            rules.append(
                {
                    "type": "field",
                    "ip": [f"{BOOTSTRAP_DNS}/32"],
                    "port": "53",
                    "outboundTag": "direct",
                }
            )
        if block_quic:
            rules.append(
                {
                    "type": "field",
                    "network": "udp",
                    "port": "443",
                    "outboundTag": "block",
                }
            )

        if auto:
            result["observatory"] = {
                "subjectSelector": ["proxy-"],
                "probeURL": probe_url,
                "probeInterval": probe_interval,
                "enableConcurrency": True,
            }
            rules.append(
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "auto",
                }
            )
            result["routing"] = {
                "domainStrategy": "AsIs",
                "balancers": [
                    {
                        "tag": "auto",
                        "selector": ["proxy-"],
                        "fallbackTag": selected_nodes[0]["tag"],
                        "strategy": {"type": "leastPing"},
                    }
                ],
                "rules": rules,
            }
        else:
            rules.append(
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": selected_nodes[0]["tag"],
                }
            )
            result["routing"] = {
                "domainStrategy": "AsIs",
                "rules": rules,
            }

    return result


def validate_xray_config(cfg):
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.json"
            path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
            r = subprocess.run(
                ["xray", "run", "-test", "-c", str(path)],
                capture_output=True,
                text=True,
                timeout=8,
            )
            return r.returncode == 0
    except Exception:
        return False


def classify_curl_error(returncode, stderr_text, http_code=""):
    err = (stderr_text or "").lower()
    if returncode == 28 or "timed out" in err or "timeout" in err:
        return "timeout"
    if returncode in (35, 51, 60) or "ssl" in err or "tls" in err or "handshake" in err:
        return "tls_handshake"
    if returncode in (7, 97) or "socks" in err:
        return "socks_connect_failed"
    if returncode in (52, 56) or "reset" in err or "empty reply" in err:
        return "connection_reset"
    if http_code in ("403", "429"):
        return "http_blocked"
    if http_code and http_code != "000":
        return f"http_{http_code}"
    return "probe_failed"


def classify_xray_error(stderr_text):
    err = (stderr_text or "").lower()
    if "unknown" in err or "unsupported" in err or "finalmask" in err:
        return "xray_unsupported_feature"
    if "failed to load" in err or "invalid" in err or "parse" in err:
        return "xray_invalid_config"
    return "xray_start"


def curl_meta(port, url, timeout, body=False, max_size=16384):
    args = [
        "curl",
        "--silent",
        "--show-error",
        "--noproxy",
        "",
        "--max-time",
        str(timeout),
        "--socks5-hostname",
        f"127.0.0.1:{port}",
    ]
    if body:
        args += ["--fail", "--max-filesize", str(max_size)]
    else:
        args += [
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_total} %{size_download}",
        ]
    try:
        r = subprocess.run(args + [url], capture_output=True, text=True, timeout=timeout + 2)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 28, "", "timeout"
    except Exception:
        return -1, "", "exception"


def probe_204(port, url, timeout, limit):
    values = []
    last_reason = "probe_failed"
    for _ in range(2):
        rc, out, err = curl_meta(port, url, timeout, body=False)
        parts = out.split()
        code = parts[0] if parts else ""
        if rc != 0:
            return None, classify_curl_error(rc, err, code)
        if len(parts) < 2 or code != "204":
            return None, classify_curl_error(0, err, code)
        values.append(float(parts[1]) * 1000.0)
    ms = round(statistics.median(values))
    if ms <= limit:
        return ms, "ok"
    return None, "high_latency"


def check_youtube_endpoints(port):
    # 1. Verify TLS + HTTP response from YouTube Innertube API
    rc, out, err = curl_meta(port, YOUTUBE_API_URL, 6, body=False)
    parts = out.split()
    code = parts[0] if parts else ""
    if rc != 0 or code not in ("200", "204", "301", "302", "400", "404"):
        return False, "yt_api_failed"

    # 2. Verify real binary transfer from YouTube media CDN (ytimg)
    rc, out, err = curl_meta(port, YOUTUBE_IMG_URL, 8, body=False)
    parts = out.split()
    if rc != 0 or len(parts) < 3 or parts[0] != "200" or int(float(parts[2])) < 5000:
        return False, "yt_media_failed"

    return True, "ok"


def speed_test(port):
    try:
        r = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--fail",
                "--noproxy",
                "",
                "--socks5-hostname",
                f"127.0.0.1:{port}",
                "--max-time",
                "12",
                "--max-filesize",
                str(SPEED_BYTES),
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code} %{size_download} %{speed_download}",
                SPEED_URL,
            ],
            capture_output=True,
            text=True,
            timeout=14,
        )
        parts = r.stdout.split()
        if r.returncode != 0 or len(parts) != 3:
            return None
        code, size, speed = parts
        if code != "200" or int(size) != SPEED_BYTES:
            return None
        return round(float(speed) * 8.0 / 1_000_000.0, 2)
    except Exception:
        return None


def check(item):
    key, node, companion, is_white = item
    process = None
    try:
        if not public_endpoint(node):
            return key, None, None, None, None, False, False, "endpoint"

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        with tempfile.TemporaryDirectory() as folder:
            cfg_path = Path(folder) / "config.json"
            err_path = Path(folder) / "xray.err"
            cfg = build_config(
                "test",
                [node],
                companion_nodes=[companion] if companion else [],
                port=port,
                testing=True,
            )
            cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

            with err_path.open("w", encoding="utf-8") as err_file:
                process = subprocess.Popen(
                    ["xray", "run", "-c", str(cfg_path)],
                    stdout=subprocess.DEVNULL,
                    stderr=err_file,
                )
                for _ in range(30):
                    if process.poll() is not None:
                        err_text = err_path.read_text(encoding="utf-8", errors="ignore")
                        return key, None, None, None, None, False, False, classify_xray_error(err_text)
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    return key, None, None, None, None, False, False, "startup_timeout"

            # Xray accepted config and opened local SOCKS port
            xray_ok = True
            latency_limit = WHITE_MAX_LATENCY if is_white else MAX_LATENCY
            ms, reason = probe_204(port, PROBE_URL, 6 if not is_white else 8, latency_limit)

            if ms is None:
                # For whitelist candidates, check direct TCP reachability for Tier-2 phone-side fallback
                tcp_ok = tcp_reachable(node) if is_white else False
                return key, None, None, None, None, xray_ok, tcp_ok, reason

            country = None
            rc_geo, trace, _ = curl_meta(port, GEO_URL, 5, body=True)
            if rc_geo == 0 and trace:
                match = re.search(r"^loc=([A-Z]{2})\s*$", trace, re.M)
                if match and match[1] != "XX":
                    country = match[1]

            yt_ms = None
            yt_mbps = None
            yt_status = "ok"
            net_type = node.get("streamSettings", {}).get("network", "")

            if net_type != "grpc" and country not in BLOCKED_YT_COUNTRIES:
                cand_yt, yt_reason = probe_204(port, YOUTUBE_URL, 8, YOUTUBE_MAX_LATENCY)
                if cand_yt is not None:
                    yt_ep_ok, yt_ep_reason = check_youtube_endpoints(port)
                    if yt_ep_ok:
                        mbps = speed_test(port)
                        if mbps is not None and mbps >= MIN_MBPS:
                            yt_ms = cand_yt
                            yt_mbps = mbps
                        else:
                            yt_status = "low_speed"
                    else:
                        yt_status = yt_ep_reason
                else:
                    yt_status = yt_reason

            return key, ms, yt_ms, yt_mbps, country, xray_ok, True, "ok" if yt_ms is not None else f"ok_no_yt:{yt_status}"
    except Exception:
        return key, None, None, None, None, False, False, "exception"
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def load_history():
    try:
        req = urllib.request.Request(
            SITE_BASE + "history.json",
            headers={"User-Agent": f"VPN-Auto/{VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode("utf-8"))
            if isinstance(data, dict) and isinstance(data.get("nodes"), dict):
                return data
    except Exception:
        pass
    return {"runs": 0, "nodes": {}}


def update_history(history, checked_keys, alive_keys, yt_keys):
    nodes_hist = history.get("nodes", {})
    updated = {}
    checked_short = {k[:16]: k for k in checked_keys}

    # Keep only currently known or recently seen nodes, cap window at 20 runs
    for short_k, entry in nodes_hist.items():
        if not isinstance(entry, dict):
            continue
        seen = int(entry.get("seen", 0))
        ok = int(entry.get("ok", 0))
        yt = int(entry.get("yt", 0))
        if short_k not in checked_short:
            # Gradually decay unseen entries
            if seen > 1:
                updated[short_k] = {
                    "seen": max(1, seen - 1),
                    "ok": max(0, min(ok, seen - 1)),
                    "yt": max(0, min(yt, seen - 1)),
                }
            continue
        updated[short_k] = {"seen": seen, "ok": ok, "yt": yt}

    for short_k, full_k in checked_short.items():
        cur = updated.get(short_k, {"seen": 0, "ok": 0, "yt": 0})
        seen = cur["seen"] + 1
        ok = cur["ok"] + (1 if full_k in alive_keys else 0)
        yt = cur["yt"] + (1 if full_k in yt_keys else 0)
        if seen
