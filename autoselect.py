import base64
import copy
import hashlib
import ipaddress
import json
import os
import re
import socket
import statistics
import struct
import subprocess
import tempfile
import time
import urllib.request
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

VERSION = "4.6"
HAPP_XRAY_PATH = os.environ.get("HAPP_XRAY_PATH", "")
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
PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "hysteria"}
PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
]
BOOTSTRAP_DNS = "77.88.8.8"
HAPP_LOCAL_DNS_PORT = 10853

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
    """Parse VLESS URI into an Xray outbound while keeping TLS verification enabled."""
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

    known = {"type", "headerType", "security", "fm", "fp", "sni", "pbk", "sid",
             "spx", "pqv", "alpn", "path", "host", "serviceName", "mode", "flow",
             "encryption", "extra", "ech", "pcs", "vcn", "cs", "insecure",
             "allowInsecure", "packetEncoding", "packet-encoding", "Telegram",
             "authority"}
    if set(q) - known:
        raise ValueError("unsupported_parameter")
    # Xray uses its own XUDP implementation. Do not silently convert a
    # foreign packet-address encoding into different wire semantics.
    if get("packetEncoding", get("packet-encoding")) not in ("", "none", "xudp"):
        raise ValueError("unsupported_packet_encoding")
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
        except Exception as exc:
            raise ValueError("invalid_finalmask") from exc
        if not isinstance(mask, dict) or not mask:
            raise ValueError("invalid_finalmask")

    stream_net = (
        "raw"
        if (net == "raw" or (net == "tcp" and mask))
        else ("xhttp" if net == "splithttp" else net)
    )
    stream = {"network": stream_net, "security": security}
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
        for key, field in (("ech", "echConfigList"), ("pcs", "pinnedPeerCertSha256"),
                           ("vcn", "verifyPeerCertByName"), ("cs", "cipherSuites")):
            if get(key):
                tls_settings[field] = get(key)
        stream["tlsSettings"] = tls_settings

    if net == "ws":
        ws_cfg = {}
        if get("path"):
            ws_cfg["path"] = get("path")
        if get("host"):
            ws_cfg["headers"] = {"Host": get("host")}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        grpc_cfg = {}
        if get("serviceName"):
            grpc_cfg["serviceName"] = get("serviceName")
        if get("authority"):
            grpc_cfg["authority"] = get("authority")
        if get("mode") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif net in ("xhttp", "splithttp"):
        xhttp_cfg = {}
        if get("path"):
            xhttp_cfg["path"] = get("path")
        if get("host"):
            xhttp_cfg["host"] = get("host")
        if get("mode"):
            xhttp_cfg["mode"] = get("mode")
        if get("extra"):
            try:
                extra = json.loads(get("extra"))
            except Exception as exc:
                raise ValueError("invalid_xhttp_extra") from exc
            if not isinstance(extra, dict):
                raise ValueError("invalid_xhttp_extra")
            xhttp_cfg["extra"] = extra
        stream["xhttpSettings"] = xhttp_cfg
    elif net == "httpupgrade":
        hu_cfg = {}
        if get("path"):
            hu_cfg["path"] = get("path")
        if get("host"):
            hu_cfg["host"] = get("host")
        stream["httpupgradeSettings"] = hu_cfg

    user = {
        "id": str(uuid.UUID(unquote(u.username))),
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


def _b64(value):
    value = unquote(value)
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")


def _synthetic_vless(host, port, user, params, name):
    addr = f"[{host}]" if ":" in host else host
    return f"vless://{user}@{addr}:{port}?{urlencode(params)}#{name}"


def parse_native_link(link):
    """Import the full native variant; unsupported options stay in raw TXT."""
    u = urlsplit(link)
    q = parse_qs(u.query, keep_blank_values=True)
    if any(len(v) != 1 for v in q.values()):
        raise ValueError("duplicate_parameter")
    params = {k: v[0] for k, v in q.items()}
    name = unquote(u.fragment).strip()
    if u.scheme == "vless":
        return parse_vless_link(link)

    if u.scheme == "ss":
        if set(params) - {"udp"}:
            raise ValueError("unsupported_ss_plugin")
        if "@" in u.netloc:
            raw = u.netloc.rsplit("@", 1)[0]
            raw = unquote(raw)
            auth = raw if ":" in raw else _b64(raw)
            host, port = u.hostname, u.port
        else:
            decoded = _b64(u.netloc + u.path)
            auth, sep, endpoint = decoded.rpartition("@")
            if not sep:
                raise ValueError("invalid_ss_link")
            ep = urlsplit("ss://" + endpoint)
            host, port = ep.hostname, ep.port
        method, sep, password = auth.partition(":")
        if not host or not port or not sep or not method or not password:
            raise ValueError("invalid_ss_link")
        return {"protocol":"shadowsocks","settings":{"servers":[
            {"address":host,"port":port,"method":method,"password":password}]}}, name or "Shadowsocks", False

    if u.scheme == "trojan":
        if not u.hostname or not u.port or not u.username:
            raise ValueError("invalid_trojan_link")
        params.setdefault("security", "tls")
        v, _, mask = parse_vless_link(_synthetic_vless(
            u.hostname, u.port, "00000000-0000-4000-8000-000000000001", params, name))
        password = unquote(u.netloc.rsplit("@", 1)[0])
        v["protocol"] = "trojan"
        v["settings"] = {"servers":[{"address":u.hostname,"port":u.port,"password":password}]}
        return v, name or "Trojan", mask

    if u.scheme == "vmess":
        if "@" in u.netloc:
            if not u.hostname or not u.port or not u.username:
                raise ValueError("invalid_vmess_link")
            uid = str(uuid.UUID(unquote(u.username)))
            cipher = params.pop("encryption", "auto")
            host, port = u.hostname, u.port
        else:
            v = json.loads(_b64(u.netloc + u.path))
            if not isinstance(v, dict) or str(v.get("aid", "0")) != "0":
                raise ValueError("unsupported_vmess_alterid")
            known = {"v","ps","add","port","id","aid","scy","net","type","tls","sni","path",
                     "host","alpn","fp","security","skip-cert-verify","insecure","pcs","vcn",
                     "name","cs","serverPort","nation","test_name","serviceName"}
            if any(k not in known and val not in ("",None,False) for k,val in v.items()):
                raise ValueError("unsupported_vmess_parameter")
            host, port = v.get("add"), int(v.get("port", 0))
            uid = str(uuid.UUID(v["id"]))
            cipher = v.get("scy") or v.get("security") or "auto"
            name = name or v.get("ps") or "VMess"
            network = v.get("net") or "tcp"
            options = {"type":network, "security":"tls" if v.get("tls")=="tls" else "none"}
            if network in ("tcp","raw"):
                options["headerType"] = v.get("type") or "none"
            if network == "grpc":
                options["serviceName"] = v.get("serviceName") or v.get("path") or ""
            for k in ("sni","path","host","alpn","fp","pcs","vcn","cs"):
                if v.get(k):
                    options[k] = v[k]
            if set(params) - {"fp"}:
                raise ValueError("unsupported_vmess_parameter")
            options.update(params)
            params = options
        if not host or not port:
            raise ValueError("invalid_vmess_link")
        n, _, mask = parse_vless_link(_synthetic_vless(host, port, uid, params, name))
        n["protocol"] = "vmess"
        n["settings"] = {"vnext":[{"address":host,"port":int(port),
                                    "users":[{"id":uid,"security":cipher}]}]}
        return n,name or "VMess",mask

    if u.scheme in ("hysteria2", "hy2"):
        if set(params) - {"sni","insecure","allowInsecure","hop_interval","pinSHA256"}:
            raise ValueError("unsupported_hysteria_parameter")
        if not u.hostname or not u.port or not u.username:
            raise ValueError("invalid_hysteria_link")
        # A single-port URI has no port-hopping range. Verify the TLS peer.
        tls = {"serverName":params.get("sni") or u.hostname,"allowInsecure":False}
        if params.get("pinSHA256"):
            tls["pinnedPeerCertSha256"] = params["pinSHA256"]
        return {"protocol":"hysteria","settings":{"address":u.hostname,"port":u.port,"version":2},
                "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":tls,
                                  "hysteriaSettings":{"version":2,"auth":unquote(u.netloc.rsplit("@",1)[0])}}}, name or "Hysteria2", False
    raise ValueError("unsupported_protocol")


def link_fingerprint(link):
    try:
        u = urlsplit(link)
        scheme = u.scheme.lower()
        if scheme == "vless" and u.hostname and u.port and u.username:
            return (
                "vless",
                u.hostname.lower(),
                int(u.port),
                str(uuid.UUID(unquote(u.username))).lower(),
            )
        if scheme == "trojan" and u.hostname and u.port and u.username:
            return ("trojan", u.hostname.lower(), int(u.port), unquote(u.username))
    except Exception:
        return None
    return None


def flatten_proxy_outbound(node):
    """Adapt single-endpoint legacy Xray outbounds to the flat settings schema.

    Keep imported nodes and their history keys intact. Convert at the config
    boundary for the installed Xray checker, never for Happ's JSON output.
    Never silently discard extra endpoints, users or conflicting values.
    """
    result = copy.deepcopy(node)
    proto = result.get("protocol")
    if proto not in PROTOCOLS:
        return result

    settings = result.get("settings")
    if not isinstance(settings, dict):
        raise ValueError("invalid_proxy_settings")

    if proto == "hysteria":
        if not settings.get("address") or not settings.get("port"):
            raise ValueError("missing_proxy_endpoint")
        return result

    nested_key = "vnext" if proto in ("vless", "vmess") else "servers"
    other_key = "servers" if nested_key == "vnext" else "vnext"
    if other_key in settings:
        raise ValueError("unexpected_nested_proxy_settings")
    if nested_key not in settings:
        if not settings.get("address") or not settings.get("port"):
            raise ValueError("missing_proxy_endpoint")
        return result

    servers = settings.pop(nested_key)
    if not isinstance(servers, list) or len(servers) != 1 or not isinstance(servers[0], dict):
        raise ValueError("multiple_or_invalid_proxy_endpoints")
    server = servers[0]

    def merge(values):
        for key, value in values.items():
            if key in settings and settings[key] != value:
                raise ValueError("conflicting_proxy_settings")
            settings[key] = value

    if proto in ("vless", "vmess"):
        users = server.pop("users", None)
        if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
            raise ValueError("multiple_or_invalid_proxy_users")
        merge(server)
        merge(users[0])
    else:
        merge(server)
    if not settings.get("address") or not settings.get("port"):
        raise ValueError("missing_proxy_endpoint")
    return result


def legacy_happ_outbound(node):
    """Keep the original nested schema for Happ's JSON import and ping parser.

    When an upstream source already supplies flat settings, convert the single
    endpoint back to the nested form without changing connection parameters.
    New Xray validation uses a separate, flattened copy of this same config.
    """
    result = copy.deepcopy(node)
    proto = result.get("protocol")
    if proto not in PROTOCOLS:
        return result

    if proto == "hysteria":
        return flatten_proxy_outbound(result)

    # Validate that the source represents one endpoint without conflicts.
    flat = flatten_proxy_outbound(result)["settings"]
    settings = result["settings"]
    key = "vnext" if proto in ("vless", "vmess") else "servers"
    if key in settings:
        return result

    if proto in ("vless", "vmess"):
        endpoint = {"address": flat.pop("address"), "port": flat.pop("port")}
        endpoint["users"] = [flat]
    else:
        endpoint = flat
    result["settings"] = {key: [endpoint]}
    return result


def node_fingerprint(node):
    proto = node.get("protocol")
    try:
        v = flatten_proxy_outbound(node)["settings"]
        if proto == "vless":
            uid = str(uuid.UUID(v["id"])).lower()
            return ("vless", v["address"].lower(), int(v["port"]), uid)
        if proto == "trojan":
            return ("trojan", v["address"].lower(), int(v["port"]), v["password"])
    except Exception:
        return None
    return None


def endpoints(node):
    try:
        settings = flatten_proxy_outbound(node)["settings"]
        if settings.get("address") and settings.get("port"):
            return [settings]
    except (ValueError, KeyError, TypeError):
        pass
    return []


def enforce_tls_verification(node):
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
            addr = str(ep.get("address", "")).strip()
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
        # Happ TUN forwards IP destinations. Recover the actual host from HTTP/TLS
        # (not just for routing), as the upstream Happ JSON does.
        socks_inbound["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": False,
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
                    "routeOnly": False,
                },
            }
        )
        # Happ Android's "Use local DNS" sends raw DNS requests to this
        # loopback listener (default port 10853), not to SOCKS. Match the
        # separate dns-in listener in upstream Igareck Happ exports.
        inbounds.append({
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "port": HAPP_LOCAL_DNS_PORT,
            "protocol": "dokodemo-door",
            "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp,udp"},
        })

    # The CI checker runs current Xray; Happ imports its original JSON format.
    format_outbound = flatten_proxy_outbound if testing else legacy_happ_outbound
    outbounds = (
        [format_outbound(node) for node in selected_nodes]
        + [format_outbound(node) for node in companions]
        + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ]
    )

    if not testing:
        # Happ forwards its TUN DNS requests through SOCKS, including the
        # virtual address 26.26.26.2. Never send that destination to a VPN peer.
        outbounds.append({
            "tag": "dns-out", "protocol": "dns",
            "settings": {"nonIPQuery": "reject"},
        })

    result = {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
    }

    if not testing:
        server_domains = collect_server_domains(selected_nodes)
        # DoH over the selected proxy avoids relying on remote UDP support.
        # Literal resolver addresses avoid a DNS bootstrap loop.
        dns_servers = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
        if server_domains:
            dns_servers.insert(
                0,
                {
                    "address": f"tcp+local://{BOOTSTRAP_DNS}:53",
                    "domains": [f"full:{d}" for d in server_domains],
                    "skipFallback": True,
                },
            )
        result["dns"] = {
            "tag": "dns-internal",
            "queryStrategy": "UseIPv4",
            "servers": dns_servers,
        }

        rules = [
            {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"},
            # Match client-originated DNS only; built-in DNS traffic has its
            # own inbound tag and must not loop back to dns-out.
            {
                "type": "field",
                "inboundTag": ["socks", "http"],
                "network": "tcp,udp",
                "port": "53",
                "outboundTag": "dns-out",
            },
            {
                "type": "field",
                "ip": ["26.26.26.2/32"],
                "network": "tcp,udp",
                "port": "53",
                "outboundTag": "dns-out",
            },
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
            # Validate an equivalent copy using the new Xray schema; keep the
            # published Happ config in the nested form its client expects.
            runtime_cfg = copy.deepcopy(cfg)
            runtime_cfg["outbounds"] = [
                flatten_proxy_outbound(node) for node in runtime_cfg["outbounds"]
            ]
            path.write_text(json.dumps(runtime_cfg, ensure_ascii=False), encoding="utf-8")
            r = subprocess.run(
                ["xray", "run", "-test", "-c", str(path)],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if r.returncode != 0:
                return False
            if HAPP_XRAY_PATH:
                path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
                r = subprocess.run(
                    [HAPP_XRAY_PATH, "run", "-test", "-c", str(path)],
                    capture_output=True, text=True, timeout=8,
                )
            return r.returncode == 0
    except Exception:
        return False


def validate_happ_shape(cfg):
    """Client-core syntax check only; not evidence of network connectivity."""
    if not HAPP_XRAY_PATH:
        return validate_xray_config(cfg)
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "happ-shape.json"
            path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
            return subprocess.run([HAPP_XRAY_PATH,"run","-test","-c",str(path)],
                                  capture_output=True, timeout=8).returncode == 0
    except Exception:
        return False


def plausible_public_address(node):
    """Reject clearly private destinations before publishing phone-side candidates."""
    try:
        for ep in endpoints(node):
            host = str(ep["address"]).rstrip(".").lower()
            try:
                if not ipaddress.ip_address(host).is_global:
                    return False
            except ValueError:
                if "." not in host or host.endswith((".local",".internal",".localhost",".lan")):
                    return False
        return bool(endpoints(node))
    except (ValueError, KeyError, TypeError):
        return False


def probe_happ_dns(port, timeout=6):
    """Emulate Happ's SOCKS5 UDP DNS query to its virtual resolver address."""
    def read_exact(sock, size):
        data = b""
        while len(data) < size:
            part = sock.recv(size - len(data))
            if not part:
                raise OSError("short SOCKS response")
            data += part
        return data

    try:
        # Keep the association's TCP connection open until the UDP reply.
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as control:
            control.sendall(b"\x05\x01\x00")
            if read_exact(control, 2) != b"\x05\x00":
                return False
            control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            header = read_exact(control, 4)
            if header[:3] != b"\x05\x00\x00" or header[3] != 1:
                return False
            addr = socket.inet_ntoa(read_exact(control, 4))
            relay_port = struct.unpack("!H", read_exact(control, 2))[0]
            if addr not in ("0.0.0.0", "127.0.0.1") or not relay_port:
                return False
            qid = int.from_bytes(os.urandom(2), "big")
            question = b"\x03www\x07gstatic\x03com\x00" + struct.pack("!HH", 1, 1)
            request = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question
            frame = b"\x00\x00\x00\x01" + socket.inet_aton("26.26.26.2") + struct.pack("!H", 53)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(timeout)
                udp.connect(("127.0.0.1", relay_port))
                udp.send(frame + request)
                response = udp.recv(4096)
            if len(response) < 22 or response[:3] != b"\x00\x00\x00" or response[3] != 1:
                return False
            ident, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", response[10:22])
            return ident == qid and bool(flags & 0x8000) and (flags & 15) == 0 and answers > 0
    except (OSError, ValueError, struct.error):
        return False


def probe_happ_local_dns(port, timeout=6, domain="www.gstatic.com"):
    """Test the actual loopback DNS listener, over UDP AND TCP as Android uses it."""
    def query():
        qid = int.from_bytes(os.urandom(2), "big")
        encoded = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\0"
        return qid, struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!HH", 1, 1)

    def valid(data, qid):
        if len(data) < 12:
            return False
        ident, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", data[:12])
        return ident == qid and bool(flags & 0x8000) and (flags & 15) == 0 and answers > 0

    def read_exact(sock, size):
        data = b""
        while len(data) < size:
            part = sock.recv(size-len(data))
            if not part:
                raise OSError("short DNS response")
            data += part
        return data

    try:
        qid, request = query()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout)
            udp.connect(("127.0.0.1", port))
            udp.send(request)
            if not valid(udp.recv(4096), qid):
                return False
        qid, request = query()
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as tcp:
            tcp.sendall(struct.pack("!H", len(request)) + request)
            size = struct.unpack("!H", read_exact(tcp, 2))[0]
            return valid(read_exact(tcp, size), qid)
    except (OSError, ValueError, struct.error):
        return False


def probe_happ_config(cfg, limit=WHITE_MAX_LATENCY, url=PROBE_URL):
    """Run the actual published JSON via the client's Xray core.

    Change only local listener ports, preventing concurrent bind collisions;
    preserve DNS, routing, security, and dialer chain exactly.
    """
    if not HAPP_XRAY_PATH:
        return None, "happ_core_unavailable"
    runtime_cfg = copy.deepcopy(cfg)
    reserved = []
    process = None
    try:
        port = None
        local_dns_port = None
        for inbound in runtime_cfg["inbounds"]:
            listener = socket.socket()
            reserved.append(listener)
            listener.bind(("127.0.0.1", 0))
            inbound["port"] = listener.getsockname()[1]
            if inbound.get("protocol") == "socks":
                port = inbound["port"]
            elif inbound.get("tag") == "dns-in":
                # Reserve both transports until Xray starts.
                local_dns_port = inbound["port"]
                udp_listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                reserved.append(udp_listener)
                udp_listener.bind(("127.0.0.1", local_dns_port))
        if port is None:
            return None, "happ_no_socks"
        if local_dns_port is None:
            return None, "happ_no_local_dns"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "happ.json"
            log = Path(folder) / "happ.log"
            path.write_text(json.dumps(runtime_cfg, ensure_ascii=False), encoding="utf-8")
            for listener in reserved:
                listener.close()
            with log.open("w", encoding="utf-8") as out:
                process = subprocess.Popen(
                    [HAPP_XRAY_PATH, "run", "-c", str(path)],
                    stdout=out, stderr=subprocess.STDOUT,
                )
                for _ in range(30):
                    if process.poll() is not None:
                        return None, classify_xray_error(log.read_text(encoding="utf-8", errors="ignore"))
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    return None, "startup_timeout"
            if not probe_happ_local_dns(local_dns_port):
                return None, "happ_local_dns_failed"
            if not probe_happ_dns(port):
                return None, "happ_virtual_dns_failed"
            # A hostname-only SOCKS test misses Android TUN IP/SNI failures.
            # Use a reserved TEST-NET destination to require TLS sniffing to recover
            # the real hostname; TLS certificate verification remains enabled.
            return probe_204(port, url, 8, limit, destination_ip="192.0.2.31")
    except Exception:
        return None, "happ_probe_exception"
    finally:
        for listener in reserved:
            listener.close()
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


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
    if "has been removed" in err or "no longer supported" in err:
        return "xray_removed_feature"
    if "unknown" in err or "unsupported" in err or "finalmask" in err:
        return "xray_unsupported_feature"
    if "failed to load" in err or "invalid" in err or "parse" in err:
        return "xray_invalid_config"
    return "xray_start"


def curl_meta(port, url, timeout, body=False, max_size=16384, destination_ip=None):
    args = [
        "curl",
        "--silent",
        "--show-error",
        "--noproxy",
        "",
        "--max-time",
        str(timeout),
        "--socks5" if destination_ip else "--socks5-hostname",
        f"127.0.0.1:{port}",
    ]
    if destination_ip:
        target = urlsplit(url)
        args += ["--resolve", f"{target.hostname}:{target.port or 443}:{destination_ip}"]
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
        r = subprocess.run(
            args + [url],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 28, "", "timeout"
    except Exception:
        return -1, "", "exception"


def probe_204(port, url, timeout, limit, destination_ip=None):
    values = []
    for _ in range(2):
        rc, out, err = curl_meta(port, url, timeout, body=False, destination_ip=destination_ip)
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
    rc, out, _ = curl_meta(port, YOUTUBE_API_URL, 6, body=False)
    parts = out.split()
    code = parts[0] if parts else ""
    if rc != 0 or code not in ("200", "204", "301", "302", "400", "404"):
        return False, "yt_api_failed"

    rc, out, _ = curl_meta(port, YOUTUBE_IMG_URL, 8, body=False)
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
                    stdout=err_file,
                    stderr=subprocess.STDOUT,
                )
                for _ in range(30):
                    if process.poll() is not None:
                        err_text = err_path.read_text(encoding="utf-8", errors="ignore")
                        return (
                            key,
                            None,
                            None,
                            None,
                            None,
                            False,
                            False,
                            classify_xray_error(err_text),
                        )
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    return key, None, None, None, None, False, False, "startup_timeout"

            xray_ok = True
            latency_limit = WHITE_MAX_LATENCY if is_white else MAX_LATENCY
            ms, reason = probe_204(
                port,
                PROBE_URL,
                8 if is_white else 6,
                latency_limit,
            )

            if ms is None:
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

            if net_type == "grpc":
                yt_status = "grpc_excluded"
            elif country in BLOCKED_YT_COUNTRIES:
                yt_status = "blocked_country"
            else:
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

            status = "ok" if yt_ms is not None else f"ok_no_yt:{yt_status}"
            return key, ms, yt_ms, yt_mbps, country, xray_ok, True, status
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

    for short_k, entry in nodes_hist.items():
        if not isinstance(entry, dict):
            continue
        seen = int(entry.get("seen", 0))
        ok = int(entry.get("ok", 0))
        yt = int(entry.get("yt", 0))
        if short_k not in checked_short:
            if seen > 1:
                updated[short_k] = {
                    "seen": seen - 1,
                    "ok": min(ok, seen - 1),
                    "yt": min(yt, seen - 1),
                }
            continue
        updated[short_k] = {"seen": seen, "ok": ok, "yt": yt}

    for short_k, full_k in checked_short.items():
        cur = updated.get(short_k, {"seen": 0, "ok": 0, "yt": 0})
        seen = cur["seen"] + 1
        ok = cur["ok"] + (1 if full_k in alive_keys else 0)
        yt = cur["yt"] + (1 if full_k in yt_keys else 0)
        if seen > 20:
            scale = 20.0 / seen
            seen = 20
            ok = min(20, round(ok * scale))
            yt = min(20, round(yt * scale))
        updated[short_k] = {"seen": seen, "ok": ok, "yt": yt}

    # Cap stored history size
    if len(updated) > 5000:
        top_keys = sorted(
            updated,
            key=lambda sk: (updated[sk]["ok"], updated[sk]["seen"]),
            reverse=True,
        )[:5000]
        updated = {sk: updated[sk] for sk in top_keys}

    return {
        "runs": int(history.get("runs", 0)) + 1,
        "nodes": updated,
    }


def write_json(name, data):
    (OUT / name).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def write_lines(name, lines):
    (OUT / name).write_text("\n".join(lines), encoding="utf-8")


def main():
    OUT.mkdir(exist_ok=True)
    source = json.loads(Path("profiles.json").read_text(encoding="utf-8"))
    link_sources_path = Path("link_sources.json")
    link_sources = (
        json.loads(link_sources_path.read_text(encoding="utf-8"))
        if link_sources_path.exists()
        else {"white": {}, "black": {}}
    )

    nodes = {}
    companions = {}
    meta = {}
    groups = {"white": {}, "black": {}}
    raw_links = {}
    raw_masks = {}
    parse_errors = Counter()
    native_protocols = Counter()
    native_parsed = Counter()
    native_seen = set()
    normalized_keys = {}

    # 2. Import JSON outbounds including dependent dialerProxy (fragment) chains
    for group in ("white", "black"):
        found = skipped = imported_frag = 0
        for profile in source.get(group, []):
            src_name = profile.get("_source", "")
            outbounds = profile.get("outbounds", [])
            by_tag = {
                o.get("tag"): o
                for o in outbounds
                if isinstance(o, dict) and o.get("tag")
            }

            for original in outbounds:
                if not isinstance(original, dict) or original.get("protocol") not in PROTOCOLS:
                    continue
                found += 1
                node = copy.deepcopy(original)

                if node.get("proxySettings") or not endpoints(node):
                    skipped += 1
                    continue

                dialer_node = None
                sockopt = node.get("streamSettings", {}).get("sockopt", {})
                dialer_tag = sockopt.get("dialerProxy") if isinstance(sockopt, dict) else None
                if dialer_tag:
                    cand_dialer = by_tag.get(dialer_tag)
                    if (
                        not cand_dialer
                        or cand_dialer.get("protocol") != "freedom"
                        or cand_dialer.get("proxySettings")
                        or cand_dialer.get("streamSettings", {}).get("sockopt", {}).get("dialerProxy")
                    ):
                        skipped += 1
                        continue
                    dialer_node = copy.deepcopy(cand_dialer)
                    dialer_node.pop("tag", None)
                    dialer_node.pop("remarks", None)
                    imported_frag += 1

                enforce_tls_verification(node)
                name = node.pop("remarks", None) or node.get("tag") or "VPN"
                node.pop("tag", None)

                hash_obj = copy.deepcopy(node)
                if dialer_node is not None:
                    hash_obj["streamSettings"]["sockopt"]["dialerProxy"] = "__dialer__"
                    key_payload = {"node": hash_obj, "dialer": dialer_node}
                else:
                    key_payload = hash_obj

                key = hashlib.sha256(
                    json.dumps(key_payload, sort_keys=True).encode("utf-8")
                ).hexdigest()
                # Keep historical identity for existing JSON nodes, but use
                # an exact normalized representation to deduplicate native
                # links and identical global/RU_DIRECT variants.
                canon = flatten_proxy_outbound(node)
                if dialer_node is not None:
                    canon["streamSettings"]["sockopt"]["dialerProxy"] = "__dialer__"
                    canon = {"node":canon,"dialer":dialer_node}
                canonical_key = hashlib.sha256(json.dumps(canon,sort_keys=True).encode("utf-8")).hexdigest()
                key = normalized_keys.setdefault(canonical_key,key)
                node["tag"] = "proxy-" + key[:16]

                if dialer_node is not None:
                    dialer_node["tag"] = "dialer-" + key[:16]
                    node["streamSettings"]["sockopt"]["dialerProxy"] = dialer_node["tag"]
                    companions.setdefault(key, dialer_node)

                nodes.setdefault(key, node)
                groups[group].setdefault(key, name)

                m = meta.setdefault(
                    key,
                    {
                        "has_finalmask": False,
                        "has_fragment": False,
                        "from_checked_white": False,
                        "is_white": False,
                    },
                )
                if node.get("streamSettings", {}).get("finalmask"):
                    m["has_finalmask"] = True
                if dialer_node is not None:
                    m["has_fragment"] = True
                if group == "white":
                    m["is_white"] = True
                    if "checked" in src_name.lower():
                        m["from_checked_white"] = True

        # Import every distinct native URI as its own configuration variant.
        # Same host/port/UUID can carry different path, SNI, ALPN or FinalMask.
        raw_fm_count = raw_extra = 0
        raw_file = OUT / f"{group}.txt"
        if raw_file.exists():
            for link in raw_file.read_text(encoding="utf-8-sig").splitlines():
                link = link.strip()
                if not link:
                    continue
                base_link = link.split("#", 1)[0]
                scheme = base_link.partition("://")[0]
                if base_link not in native_seen:
                    native_seen.add(base_link)
                    native_protocols[scheme] += 1
                has_fm = bool(re.search(r"[?&]fm=", base_link))
                if has_fm:
                    raw_masks.setdefault(base_link, link)
                try:
                    node, name, is_masked = parse_native_link(link)
                    enforce_tls_verification(node)
                    # Compare exact effective outbound, not just endpoint.
                    flat = flatten_proxy_outbound(node)
                    canon = hashlib.sha256(json.dumps(flat, sort_keys=True).encode("utf-8")).hexdigest()
                    key = normalized_keys.setdefault(canon,canon)
                except Exception as exc:
                    # Never log passwords, UUIDs, links, or arbitrary exceptions.
                    reason = str(exc)
                    if not re.fullmatch(r"[a-z_]{3,48}", reason):
                        reason = "invalid_link"
                    parse_errors[f"{scheme}:{reason}"] += 1
                    continue
                native_parsed[scheme] += 1
                node["tag"] = "proxy-" + key[:16]
                nodes.setdefault(key, node)
                raw_links.setdefault(key, link)
                groups[group].setdefault(key, name)
                src_name = link_sources.get(group, {}).get(base_link, "")
                m = meta.setdefault(key, {"has_finalmask":False,"has_fragment":False,
                                          "from_checked_white":False,"is_white":False})
                m["has_finalmask"] |= is_masked
                raw_fm_count += int(is_masked)
                raw_extra += 1
                if group == "white":
                    m["is_white"] = True
                    m["from_checked_white"] |= "checked" in src_name.lower()

        print(f"{group}: found={found}, fragment_kept={imported_frag}, skipped={skipped}, "
              f"native_finalmask={raw_fm_count}, native_parsed={raw_extra}, unique={len(groups[group])}", flush=True)

    print("Native formats:", dict(native_protocols), "parsed:", dict(native_parsed),
          "errors:", dict(parse_errors), flush=True)
    write_lines("finalmask.txt", list(raw_masks.values()))

    # 4. Build prioritized candidate queue
    queue = []
    seen = set()

    def enqueue(k):
        if k not in seen and k in nodes:
            seen.add(k)
            is_white = k in groups["white"]
            queue.append((k, nodes[k], companions.get(k), is_white))

    # Priority 1: FinalMask links
    for k in raw_links:
        if meta.get(k, {}).get("has_finalmask"):
            enqueue(k)

    # Priority 2: Whitelist fragment & checked candidates
    for k in groups["white"]:
        m = meta.get(k, {})
        if m.get("has_fragment") or m.get("from_checked_white"):
            enqueue(k)

    # Priority 3: Interleave remaining white and black candidates
    white_keys = list(groups["white"])
    black_keys = list(groups["black"])
    for i in range(max(len(white_keys), len(black_keys))):
        if i < len(white_keys):
            enqueue(white_keys[i])
        if i < len(black_keys):
            enqueue(black_keys[i])

    queue = queue[:MAX_CANDIDATES]

    # 5. Parallel Xray checks
    alive = {}
    white_alive = {}
    youtube = {}
    youtube_speed = {}
    geo = {}
    xray_valid = set()
    tcp_alive = set()
    errors = Counter()

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(check, item) for item in queue]
        for i, f in enumerate(as_completed(futures), 1):
            key, ms, yt_ms, yt_mbps, country, x_ok, t_ok, status = f.result()
            if x_ok:
                xray_valid.add(key)
            if t_ok:
                tcp_alive.add(key)
            if ms is not None:
                if key in groups["white"]:
                    white_alive[key] = ms
                if ms <= MAX_LATENCY:
                    alive[key] = ms
            if yt_ms is not None and yt_mbps is not None:
                youtube[key] = yt_ms
                youtube_speed[key] = yt_mbps
            if country:
                geo[key] = country
            errors[status] += 1
            if i % 50 == 0 or i == len(queue):
                print(
                    f"Checked {i}/{len(queue)} | Internet: {len(alive)} | "
                    f"White: {len(white_alive)} | YouTube: {len(youtube)}",
                    flush=True,
                )

    print("Diagnostics:", dict(errors), flush=True)

    # Verify the full legacy Happ configuration, not just the modern probe.
    # Do not advertise a new JSON server solely from a TCP fallback.
    happ_valid = set()
    happ_latency = {}
    happ_errors = Counter()
    if HAPP_XRAY_PATH:
        def check_happ(k):
            cfg = build_config("happ-check", [nodes[k]],
                               companion_nodes=[companions[k]] if k in companions else [])
            return k, *probe_happ_config(cfg)
        candidates = sorted(set(alive) | set(white_alive) | set(youtube))
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            jobs = [pool.submit(check_happ, k) for k in candidates]
            for f in as_completed(jobs):
                k, ms, reason = f.result()
                happ_errors[reason] += 1
                if ms is not None:
                    happ_valid.add(k)
                    happ_latency[k] = ms
        print(f"Happ full JSON: {len(happ_valid)}/{len(candidates)} HTTPS passed | {dict(happ_errors)}", flush=True)
        if not happ_valid:
            raise RuntimeError("No working Happ JSON profiles. Keep old website.")
    else:
        # Explicit local-development mode. CI always installs the client core.
        happ_valid = set(xray_valid)
        print("Happ core not configured; legacy live checks skipped", flush=True)

    # 6. Load & update rolling stability history
    old_history = load_history()
    checked_keys = [item[0] for item in queue]
    new_history = update_history(
        old_history,
        checked_keys,
        set(alive) | set(white_alive),
        set(youtube),
    )
    write_json("history.json", new_history)
    hist_nodes = new_history["nodes"]

    def stability(k, yt=False):
        entry = hist_nodes.get(k[:16], {"seen": 1, "ok": 1, "yt": 1 if yt else 0})
        seen_c = max(1, int(entry.get("seen", 1)))
        hits = int(entry.get("yt" if yt else "ok", 0))
        return (hits + 1.0) / (seen_c + 2.0)

    def get_native_link(k):
        if k in raw_links:
            return raw_links[k]
        return None

    def collect_native_links(keys):
        result = []
        seen_l = set()
        for k in keys:
            link = get_native_link(k)
            if link:
                base = link.split("#", 1)[0]
                if base not in seen_l:
                    seen_l.add(base)
                    result.append(link)
        return result

    fm_passed = set(alive) | set(white_alive) | set(youtube)
    fm_checked_links = [
        raw_links[k]
        for k in raw_links
        if meta.get(k, {}).get("has_finalmask") and k in fm_passed
    ]
    yt_native_fm = [raw_links[k] for k in raw_links if k in youtube and meta[k]["has_finalmask"]]
    write_lines("finalmask-checked.txt", fm_checked_links)
    write_lines("youtube-native.txt", yt_native_fm)

    if not alive and not youtube and not white_alive:
        raise RuntimeError("No working servers. Keep old website.")

    groups["all"] = {**groups["white"], **groups["black"]}

    # 7. Rank the 4 specialized auto-selectors
    # (1) Авто — все сайты: global, balance latency + stability
    all_ranked = sorted(
        alive,
        key=lambda k: alive[k] / (0.6 + 0.8 * stability(k)),
    )

    # (2) Авто — YouTube в РФ: global + block QUIC, ranked by speed & stability
    yt_ranked = sorted(
        youtube,
        key=lambda k: (
            -(youtube_speed[k] * (0.7 + 0.6 * stability(k, yt=True)))
            + (youtube[k] / 1500.0)
        ),
    )

    # (3) Авто — обычные сайты: global, lowest latency (prefer <= 2000ms) without YouTube overhead
    sites_ranked = sorted(
        alive,
        key=lambda k: (
            0 if alive[k] <= SITES_FAST_LATENCY else 1,
            alive[k] * (1.15 - 0.25 * stability(k)),
        ),
    )

    # (4) Авто — белые списки: Tier-1 HTTPS <= 6500ms + Tier-2 TCP-reachable fallback for phone-side selection
    white_tier1 = sorted(
        white_alive,
        key=lambda k: (
            0 if (meta.get(k, {}).get("has_finalmask") or meta.get(k, {}).get("has_fragment")) else 1,
            white_alive[k] / (0.6 + 0.8 * stability(k)),
        ),
    )
    white_tier2 = [
        k
        for k in groups["white"]
        if k not in white_alive and k in xray_valid and k in tcp_alive
    ]
    white_tier2.sort(
        key=lambda k: (
            0 if meta.get(k, {}).get("has_finalmask") else 1,
            0 if meta.get(k, {}).get("has_fragment") else 1,
            0 if meta.get(k, {}).get("from_checked_white") else 1,
        )
    )
    white_combined = list(white_tier1)
    if len(white_combined) < MAX_NODES_WHITE:
        white_combined.extend(white_tier2[: MAX_NODES_WHITE - len(white_combined)])

    black_ranked = sorted(
        (k for k in groups["black"] if k in alive),
        key=lambda k: alive[k] / (0.6 + 0.8 * stability(k)),
    )

    def make_auto(title, keys, max_nodes, probe_url=PROBE_URL, probe_interval="30s", block_quic=False):
        selected = []
        for k in keys:
            if k in happ_valid:
                selected.append(k)
            if len(selected) >= max_nodes:
                break
        if not selected:
            return None, []

        sel_nodes = [nodes[k] for k in selected]
        sel_comps = [companions[k] for k in selected if k in companions]
        cfg = build_config(
            f"{title} ({len(selected)})",
            sel_nodes,
            companion_nodes=sel_comps,
            auto=True,
            probe_url=probe_url,
            probe_interval=probe_interval,
            block_quic=block_quic,
        )
        if validate_xray_config(cfg) and (
            not HAPP_XRAY_PATH or probe_happ_config(cfg, url=probe_url)[0] is not None
        ):
            return cfg, selected

        # Fallback: drop any single incompatible node and rebuild
        valid_keys = []
        for k in selected:
            single_cfg = build_config(
                "single-check",
                [nodes[k]],
                companion_nodes=[companions[k]] if k in companions else [],
                auto=False,
            )
            if validate_xray_config(single_cfg):
                valid_keys.append(k)
        if not valid_keys:
            return None, []
        cfg = build_config(
            f"{title} ({len(valid_keys)})",
            [nodes[k] for k in valid_keys],
            companion_nodes=[companions[k] for k in valid_keys if k in companions],
            auto=True,
            probe_url=probe_url,
            probe_interval=probe_interval,
            block_quic=block_quic,
        )
        if validate_xray_config(cfg) and (
            not HAPP_XRAY_PATH or probe_happ_config(cfg, url=probe_url)[0] is not None
        ):
            return cfg, valid_keys
        # A single bad member or balancer interaction must not poison the
        # whole auto profile. Try progressively smaller verified pools.
        for size in (3, 1):
            if len(valid_keys) <= size:
                continue
            subset = valid_keys[:size]
            cfg = build_config(
                f"{title} ({len(subset)})", [nodes[k] for k in subset],
                companion_nodes=[companions[k] for k in subset if k in companions],
                auto=True, probe_url=probe_url, probe_interval=probe_interval,
                block_quic=block_quic,
            )
            if validate_xray_config(cfg) and (
                not HAPP_XRAY_PATH or probe_happ_config(cfg, url=probe_url)[0] is not None
            ):
                return cfg, subset
        return None, []

    def make_single(k):
        if k in youtube:
            tag_ms = f"{youtube[k]} ms · {youtube_speed[k]} Mbps"
        elif k in happ_latency:
            tag_ms = f"{happ_latency[k]} ms"
        elif k in alive:
            tag_ms = f"{alive[k]} ms"
        elif k in white_alive:
            tag_ms = f"{white_alive[k]} ms"
        else:
            tag_ms = "TCP"
        return build_config(
            f"[{tag_ms}] {geo.get(k, '??')} | {groups['all'][k]}",
            [nodes[k]],
            companion_nodes=[companions[k]] if k in companions else [],
            auto=False,
        )

    # 8. Generate the 4 dedicated auto-selector subscriptions (JSON + Native TXT)
    auto_all_cfg, auto_all_keys = make_auto(
        "🌐 Авто — все сайты",
        all_ranked,
        MAX_NODES_ALL,
        probe_url=PROBE_URL,
    )
    auto_yt_cfg, auto_yt_keys = make_auto(
        "▶️ Авто — YouTube в РФ",
        yt_ranked,
        MAX_NODES_YOUTUBE,
        probe_url=YOUTUBE_URL,
        block_quic=True,
    )
    auto_sites_cfg, auto_sites_keys = make_auto(
        "⚡ Авто — обычные сайты",
        sites_ranked,
        MAX_NODES_SITES,
        probe_url=PROBE_URL,
    )
    auto_white_cfg, auto_white_keys = make_auto(
        "⚪ Авто — белые списки",
        white_combined,
        MAX_NODES_WHITE,
        probe_url=PROBE_URL,
        probe_interval="45s",
    )

    def publish_auto_bundle(prefix, cfg, picked_keys, pool_keys):
        profiles = ([cfg] if cfg else []) + [make_single(k) for k in [x for x in pool_keys if x in happ_valid][:30]]
        write_json(f"{prefix}-happ.json", profiles)
        native = collect_native_links(list(dict.fromkeys(picked_keys + pool_keys[:40])))
        write_lines(f"{prefix}-native.txt", native)
        return len(picked_keys), len(native)

    if HAPP_XRAY_PATH and not any(k in happ_valid for k in all_ranked):
        raise RuntimeError("No general Happ JSON profiles. Keep old website.")
    n_all, n_all_txt = publish_auto_bundle("auto-all", auto_all_cfg, auto_all_keys, all_ranked)
    n_yt, n_yt_txt = publish_auto_bundle("auto-youtube-ru", auto_yt_cfg, auto_yt_keys, yt_ranked)
    n_sites, n_sites_txt = publish_auto_bundle("auto-sites", auto_sites_cfg, auto_sites_keys, sites_ranked)
    n_white, n_white_txt = publish_auto_bundle("auto-whitelist", auto_white_cfg, auto_white_keys, white_combined)

    # Separate phone-side pools: a cloud failure is not proof of failure on a
    # specific Russian carrier. Include every source variant that the Happ
    # core accepts, in bounded pools. These are deliberately NOT advertised as
    # working/GitHub-verified. Existing verified outputs and guards stay intact.
    def device_config(name, keys, probe_url=PROBE_URL, block_quic=False):
        return build_config(name, [nodes[k] for k in keys],
                            companion_nodes=[companions[k] for k in keys if k in companions],
                            auto=len(keys)>1, probe_url=probe_url,
                            probe_interval="60s", block_quic=block_quic)

    device_valid = set()
    def shape_check(k):
        if not plausible_public_address(nodes[k]):
            return k, False
        return k, validate_happ_shape(device_config("shape-only",[k]))
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for k, valid in pool.map(shape_check, nodes):
            if valid:
                device_valid.add(k)
    device_stats = {}
    device_files = {}
    for group in ("white","black"):
        # Native variants first; prioritize known CI-good as a bonus only, not a filter.
        keys = [k for k in groups[group] if k in device_valid]
        keys.sort(key=lambda k: (k not in happ_valid, not meta[k]["has_finalmask"],
                                 not meta[k]["from_checked_white"], k not in raw_links))
        for mode, probe_url, block_quic in (("general",PROBE_URL,False),("youtube",YOUTUBE_URL,True)):
            profiles = []
            pending = [keys[i:i+20] for i in range(0,len(keys),20)]
            while pending:
                subset = pending.pop(0)
                title = f"📱 Проверка на телефоне · {group} / {mode} · пул {len(profiles)+1} ({len(subset)})"
                cfg = device_config(title,subset,probe_url,block_quic)
                if validate_happ_shape(cfg):
                    profiles.append(cfg)
                elif len(subset)>1:
                    mid = len(subset)//2
                    pending[0:0] = [subset[:mid],subset[mid:]]
            filename = f"phone-{group}{'-youtube' if mode=='youtube' else ''}-happ.json"
            write_json(filename,profiles)
            device_files[filename] = len(profiles)
            device_stats[f"{group}_{mode}"] = {"profiles":len(profiles),
                "candidates":sum(len([o for o in p["outbounds"] if o.get("tag","").startswith("proxy-")]) for p in profiles)}
    for mode,suffix in (("general",""),("youtube","-youtube")):
        # Keep a single combined subscription for the user, with manageable
        # auto pools rather than starting hundreds of concurrent probes.
        merged = []
        for group in ("white","black"):
            merged.extend(json.loads((OUT/f"phone-{group}{suffix}-happ.json").read_text(encoding="utf-8")))
        write_json(f"phone-all{suffix}-happ.json", merged)
        device_stats[f"all_{mode}"] = {"profiles":len(merged),
            "candidates":sum(device_stats[f"{g}_{mode}"]["candidates"] for g in ("white","black"))}
    print("Phone-only syntax-valid pools:", device_stats, flush=True)

    # 9. Preserve all existing subscriptions (countries, all/white/black/youtube)
    country_codes = sorted(set(COUNTRIES) | set(geo.values()))
    country_profiles = []
    country_stats = {}
    for code in country_codes:
        keys = [k for k in all_ranked if geo.get(k) == code]
        ykeys = [k for k in yt_ranked if geo.get(k) == code]
        title = COUNTRIES.get(code, code)
        profiles = []
        if keys:
            p, _ = make_auto(title + " | Автоподбор", keys, MAX_NODES_ALL)
            if p:
                profiles.append(p)
                country_profiles.append(p)
        if ykeys:
            yp, _ = make_auto(title + " | YouTube", ykeys, MAX_NODES_YOUTUBE, probe_url=YOUTUBE_URL, block_quic=True)
            if yp:
                profiles.append(yp)
        profiles.extend(make_single(k) for k in dict.fromkeys(keys + ykeys) if k in happ_valid)
        write_json(f"country-{code.lower()}-happ.json", profiles)
        country_stats[code] = {"internet": len(keys), "youtube": len(ykeys)}

    legacy_ranked = {
        "all": all_ranked,
        "white": white_combined,
        "black": black_ranked,
    }
    legacy_titles = {
        "all": "⚡ Автоподбор",
        "white": "⚪ Белые списки",
        "black": "⚫ Чёрные списки",
    }
    for group, keys in legacy_ranked.items():
        profiles = []
        if group == "all":
            for cfg in (auto_all_cfg, auto_yt_cfg, auto_sites_cfg, auto_white_cfg):
                if cfg:
                    profiles.append(cfg)
            if black_ranked:
                bp, _ = make_auto(legacy_titles["black"], black_ranked, MAX_NODES_ALL)
                if bp:
                    profiles.append(bp)
            profiles.extend(country_profiles)
        elif group == "white":
            if auto_white_cfg:
                profiles.append(auto_white_cfg)
            ykeys = [k for k in yt_ranked if k in groups["white"]]
            if ykeys:
                yp, _ = make_auto("🔴 YouTube | Белые списки", ykeys, MAX_NODES_YOUTUBE, probe_url=YOUTUBE_URL, block_quic=True)
                if yp:
                    profiles.append(yp)
        else:
            if keys:
                bp, _ = make_auto(legacy_titles["black"], keys, MAX_NODES_ALL)
                if bp:
                    profiles.append(bp)
            ykeys = [k for k in yt_ranked if k in groups["black"]]
            if ykeys:
                yp, _ = make_auto("🔴 YouTube | Автоподбор", ykeys, MAX_NODES_YOUTUBE, probe_url=YOUTUBE_URL, block_quic=True)
                if yp:
                    profiles.append(yp)

        ykeys_g = [k for k in yt_ranked if k in groups[group]]
        profiles.extend(make_single(k) for k in dict.fromkeys(keys + ykeys_g) if k in happ_valid)
        write_json(f"{group}-happ.json", profiles)

    write_json(
        "youtube-happ.json",
        ([auto_yt_cfg] if auto_yt_cfg else []) + [make_single(k) for k in yt_ranked if k in happ_valid],
    )

    # 10. Build website & stats.json
    cards = []

    def card(title, file, count, extra=""):
        button = (
            f'<button onclick="copy(\'{file}\')">Копировать JSON-подписку</button>'
            if count
            else "<p>Нет подходящих серверов</p>"
        )
        cards.append(f"<section><h2>{title}</h2><p>Серверов: {count}</p>{button}{extra}</section>")

    cards.append("<h2>4 основных автоподбора</h2>")
    card(
        "🌐 Авто — все сайты",
        "auto-all-happ.json",
        n_all,
        f'<p>Глобальный режим · баланс пинга и стабильности · пул: {len(all_ranked)}</p>'
        f'<p><a href="auto-all-native.txt">Резервная Native TXT ({n_all_txt})</a></p>',
    )
    card(
        "▶️ Авто — YouTube в РФ",
        "auto-youtube-ru-happ.json",
        n_yt,
        f'<p>Глобальный режим · QUIC/UDP:443 заблокирован · без gRPC и RU-IP · тест API + ytimg + ≥{MIN_MBPS} Мбит/с · пул: {len(yt_ranked)}</p>'
        f'<p><a href="auto-youtube-ru-native.txt">Резервная Native TXT ({n_yt_txt})</a></p>',
    )
    card(
        "⚡ Авто — обычные сайты",
        "auto-sites-happ.json",
        n_sites,
        f'<p>Глобальный режим · минимальный пинг (приоритет ≤{SITES_FAST_LATENCY} мс) · пул: {len(sites_ranked)}</p>'
        f'<p><a href="auto-sites-native.txt">Резервная Native TXT ({n_sites_txt})</a></p>',
    )
    card(
        "⚪ Авто — белые списки",
        "auto-whitelist-happ.json",
        n_white,
        f'<p>Глобальный режим · HTTPS-тест: {len(white_tier1)} · TCP-добор для проверки на телефоне: {max(0, n_white - len(white_tier1))}</p>'
        f'<p><a href="auto-whitelist-native.txt">Резервная Native TXT ({n_white_txt})</a></p>',
    )

    cards.append("<h2>Автоподбор в сети телефона (все совместимые кандидаты)</h2>")
    for group, title in (("all","Все источники"),("white","Белые списки"),("black","Чёрные списки")):
        for mode, suffix in (("general",""),("youtube","-youtube")):
            filename = f"phone-{group}{suffix}-happ.json"
            stat = device_stats[f"{group}_{mode}"]
            card(f"{title} · {'YouTube' if suffix else 'Все сайты'} · проверка на телефоне",
                 filename, stat["candidates"],
                 f'<p>{stat["profiles"]} пулов до 20 узлов; проверена совместимость JSON, не доступность сети. '
                 'Выберите пул, Xray измерит задержку в вашей сети.</p>')

    cards.append("<h2>FinalMask и нативные ссылки</h2>")
    cards.append(
        f'<section><h2>FinalMask — исходные ссылки для Happ</h2>'
        f'<p>Кандидатов без проверки: {len(raw_masks)}</p>'
        f'<button onclick="copy(\'finalmask.txt\')">Копировать подписку</button></section>'
    )
    card("FinalMask — прошли проверку GitHub", "finalmask-checked.txt", len(fm_checked_links))
    card("YouTube — исходные ссылки (FinalMask)", "youtube-native.txt", len(yt_native_fm))

    cards.append("<h2>Классические подписки</h2>")
    card("🔴 YouTube (классический адрес)", "youtube-happ.json", len(yt_ranked))
    for group in ("all", "white", "black"):
        count = len(set(legacy_ranked[group]) | {k for k in yt_ranked if k in groups[group]})
        card(
            legacy_titles[group],
            f"{group}-happ.json",
            count,
            f'<p><a href="{group}.txt">TXT</a> · <a href="{group}-base64.txt">Base64</a></p>',
        )

    cards.append("<h2>Подписки по странам</h2>")
    for code in country_codes:
        s = country_stats[code]
        total_c = len({k for k in set(alive) | set(youtube) if geo.get(k) == code})
        card(
            COUNTRIES.get(code, code),
            f"country-{code.lower()}-happ.json",
            total_c,
            f'<p>Интернет: {s["internet"]} · YouTube: {s["youtube"]}</p>',
        )

    cards.append("<h2>Tor Bridges</h2>")
    for name in ("TOP100", "ALL", "VANILLA", "OBFS4", "WEBTUNNEL"):
        file = f"TOR_BRIDGES_{name}.txt"
        if (OUT / file).exists():
            card(name, file, 1)

    updated = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    write_json(
        "stats.json",
        {
            "version": VERSION,
            "updated": updated,
            "checked": len(queue),
            "working": len(alive),
            "youtube": len(youtube),
            "white_https": len(white_tier1),
            "white_tcp_fallback": len(white_tier2),
            "black": len(black_ranked),
            "auto_selectors": {
                "auto_all": {"json": n_all, "native": n_all_txt},
                "auto_youtube_ru": {"json": n_yt, "native": n_yt_txt},
                "auto_sites": {"json": n_sites, "native": n_sites_txt},
                "auto_whitelist": {"json": n_white, "native": n_white_txt},
            },
            "countries": country_stats,
            "diagnostics": dict(errors),
            "happ_verified": len(happ_valid) if HAPP_XRAY_PATH else None,
            "happ_diagnostics": dict(happ_errors),
            "phone_only": device_stats,
            "native_downloaded": dict(native_protocols),
            "native_parsed": dict(native_parsed),
            "native_parse_errors": dict(parse_errors),
            "finalmask": {
                "raw_links": len(raw_masks),
                "imported": sum(meta[k]["has_finalmask"] for k in raw_links),
                "passed": len(fm_checked_links),
                "youtube": len(yt_native_fm),
                "parse_errors": dict(parse_errors),
            },
            "history_runs": new_history["runs"],
        },
    )

    page = (
        f'<!doctype html><html lang="ru"><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>VPN Auto {VERSION}</title>"
        f"<style>body{{background:#10131b;color:#eee;font:16px Arial;max-width:720px;margin:30px auto;padding:18px}}"
        f"section{{background:#202633;padding:20px;border-radius:16px;margin:15px 0}}"
        f"button{{background:#456cf5;color:white;padding:14px;border:0;border-radius:10px;width:100%;cursor:pointer;font-size:15px}}"
        f"a{{color:#aabbff}}</style>"
        f"<h1>VPN Auto {VERSION}</h1>"
        f"<p>{updated} · Проверено: {len(queue)} · Интернет: {len(alive)} · "
        f"Белые (HTTPS): {len(white_tier1)} · YouTube: {len(youtube)}</p>"
        + "".join(cards)
        + '<p>Проверки в GitHub Actions являются предварительным отбором и не гарантируют доступность через конкретного мобильного оператора. '
        'Для каждого автоподбора доступна резервная Native TXT подписка для встроенного парсера Happ.</p>'
        '<p><a href="stats.json">Статистика</a> · <a href="history.json">История</a> · '
        '<a href="https://github.com/igareck/vpn-configs-for-russia">Источник</a></p>'
        '<script>async function copy(file){await navigator.clipboard.writeText(new URL(file,location.href).href);alert("Ссылка скопирована!")}</script></html>'
    )
    (OUT / "index.html").write_text(page, encoding="utf-8")
    print(f"VPN Auto {VERSION} generated successfully", flush=True)


if __name__ == "__main__":
    main()
