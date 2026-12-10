
import json
import random
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote

OUT = Path("public")
MAX_NODES = 999

def convert(link, tag):
    u = urlsplit(link.strip())
    q = parse_qs(u.query)

    def get(key, default=""):
        return q.get(key, [default])[0]

    network = get("type", "tcp")
    security = get("security", "none")

    if network not in ("tcp", "raw", "ws", "grpc", "xhttp"):
        raise ValueError("Unsupported transport")

    user = {
        "id": unquote(u.username),
        "encryption": get("encryption", "none")
    }

    if get("flow"):
        user["flow"] = get("flow")

    stream = {
        "network": network,
        "security": security
    }

    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": get("sni", u.hostname),
            "fingerprint": get("fp", "chrome"),
            "allowInsecure": False
        }

        if get("alpn"):
            stream["tlsSettings"]["alpn"] = get("alpn").split(",")

    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": get("sni"),
            "fingerprint": get("fp", "chrome"),
            "publicKey": get("pbk"),
            "shortId": get("sid"),
            "spiderX": get("spx", "/")
        }

    if network == "ws":
        stream["wsSettings"] = {
            "path": get("path", "/"),
            "headers": {"Host": get("host", u.hostname)}
        }

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": get("serviceName"),
            "authority": get("authority"),
            "multiMode": get("mode") == "multi"
        }

    elif network == "xhttp":
        stream["xhttpSettings"] = {
            "host": get("host", u.hostname),
            "path": get("path", "/"),
            "mode": get("mode", "auto")
        }

        if get("extra"):
            stream["xhttpSettings"]["extra"] = json.loads(get("extra"))

    outbound = {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": u.hostname,
                "port": u.port or 443,
                "users": [user]
            }]
        },
        "streamSettings": stream
    }

    return outbound


def config(name, nodes, auto=False):
    result = {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": True
                }
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http"
            }
        ],
        "outbounds": nodes + [
            {"tag": "block", "protocol": "blackhole"}
        ]
    }

    if auto:
        result["observatory"] = {
            "subjectSelector": ["proxy-"],
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "180s",
            "enableConcurrency": True
        }

        result["routing"] = {
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "auto",
                "selector": ["proxy-"],
                "fallbackTag": "block",
                "strategy": {"type": "leastPing"}
            }],
            "rules": [{
                "type": "field",
                "network": "tcp,udp",
                "balancerTag": "auto"
            }]
        }

        result["meta"] = {
            "serverDescription": "Automatic server selection"
        }

    return result


groups = {}

for group in ("white", "black", "all"):
    links = (OUT / f"{group}.txt").read_text(
        encoding="utf-8"
    ).splitlines()

    nodes = []

    for i, link in enumerate(links):
        try:
            node = convert(link, f"proxy-{group}-{i}")
            name = unquote(urlsplit(link).fragment)
            nodes.append((name or f"Server {i}", node))
        except Exception as e:
            print("Skipped:", group, i, str(e))

    random.shuffle(nodes)
    groups[group] = nodes


titles = {
    "white": "🛡️ Автоподбор | Белые списки",
    "black": "🌐 Автоподбор | Обычный VPN",
    "all": "⚡ Автоподбор"
}

for group, nodes in groups.items():
    if not nodes:
        continue

    profiles = [
        config(
            titles[group],
            [node for name, node in nodes[:MAX_NODES]],
            auto=True
        )
    ]

    if group == "all":
        for other in ("white", "black"):
            selected = groups[other][:MAX_NODES]

            if selected:
                profiles.append(config(
                    titles[other],
                    [node for name, node in selected],
                    auto=True
                ))

    for name, node in nodes:
        profiles.append(config(name, [node]))

    (OUT / f"{group}-happ.json").write_text(
        json.dumps(profiles, ensure_ascii=False),
        encoding="utf-8"
    )

    print("Happ:", group, len(profiles))
