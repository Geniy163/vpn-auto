
import json
import copy
import time
import socket
import hashlib
import tempfile
import subprocess
import statistics
import ipaddress

from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

OUT = Path("public")

WORKERS = 20
MAX_NODES = 300
MAX_CANDIDATES = 3000
MAX_LATENCY = 2000
TIMEOUT = 6

PROBE_URL = "https://www.gstatic.com/generate_204"

PROTOCOLS = {
    "vless",
    "vmess",
    "trojan",
    "shadowsocks"
}

def fingerprint(node):
    node = copy.deepcopy(node)
    node.pop("tag", None)

    return hashlib.sha256(
        json.dumps(node, sort_keys=True).encode()
    ).hexdigest()


def public_endpoint(node):
    settings = node.get("settings", {})
    servers = settings.get("vnext") or settings.get("servers")

    if not servers:
        return False

    for server in servers:
        host = server.get("address")

        if not host:
            return False

        try:
            addresses = socket.getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )

            if not addresses:
                return False

            for address in addresses:
                ip = ipaddress.ip_address(address[4][0])

                if not ip.is_global:
                    return False

        except Exception:
            return False

    return True


def config(name, nodes, auto=False, port=10808):
    result = {
        "remarks": name,
        "log": {
            "loglevel": "none"
        },
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": True
                }
            }
        ],
        "outbounds": copy.deepcopy(nodes) + [
            {
                "tag": "block",
                "protocol": "blackhole"
            }
        ]
    }

    if auto:
        result["observatory"] = {
            "subjectSelector": ["proxy-"],
            "probeURL": PROBE_URL,
            "probeInterval": "180s",
            "enableConcurrency": True
        }

        result["routing"] = {
            "domainStrategy": "AsIs",
            "balancers": [
                {
                    "tag": "auto",
                    "selector": ["proxy-"],
                    "fallbackTag": "block",
                    "strategy": {
                        "type": "leastPing"
                    }
                }
            ],
            "rules": [
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "auto"
                }
            ]
        }

    return result


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check(item):
    key, node = item
    process = None

    try:
        if not public_endpoint(node):
            return key, None

        port = free_port()

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"

            path.write_text(
                json.dumps(config("test", [node], port=port))
            )

            process = subprocess.Popen(
                ["xray", "run", "-c", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            ready = False

            for _ in range(30):
                if process.poll() is not None:
                    return key, None

                try:
                    with socket.create_connection(
                        ("127.0.0.1", port), timeout=0.1
                    ):
                        ready = True
                        break

                except OSError:
                    time.sleep(0.1)

            if not ready:
                return key, None

            timings = []

            for _ in range(2):
                response = subprocess.run(
                    [
                        "curl",
                        "--silent",
                        "--show-error",
                        "--output", "/dev/null",
                        "--max-time", str(TIMEOUT),
                        "--socks5-hostname",
                        f"127.0.0.1:{port}",
                        "--write-out",
                        "%{http_code} %{time_total}",
                        PROBE_URL
                    ],
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUT + 2
                )

                if response.returncode != 0:
                    continue

                parts = response.stdout.split()

                if len(parts) != 2 or parts[0] != "204":
                    continue

                timings.append(float(parts[1]) * 1000)

            if len(timings) != 2:
                return key, None

            latency = round(statistics.median(timings))

            if latency > MAX_LATENCY:
                return key, None

            return key, latency

    except Exception:
        return key, None

    finally:
        if process is not None:
            process.terminate()

            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


source = json.loads(
    Path("profiles.json").read_text(encoding="utf-8")
)

nodes = {}
groups = {
    "white": {},
    "black": {}
}


for group in groups:
    total = 0
    accepted = 0
    skipped = 0

    for profile in source[group]:
        candidates = [
            node for node in profile.get("outbounds", [])
            if node.get("protocol") in PROTOCOLS
        ]

        total += len(candidates)

        for original in candidates:
            node = copy.deepcopy(original)

            if node.get("proxySettings"):
                skipped += 1
                continue

            stream = node.get("streamSettings", {})

            if stream.get("sockopt", {}).get("dialerProxy"):
                skipped += 1
                continue

            settings = node.get("settings", {})

            servers = (
                settings.get("vnext")
                or settings.get("servers")
            )

            if not servers:
                skipped += 1
                continue

            key = fingerprint(node)

            name = (
                node.get("remarks")
                or node.get("tag")
                or profile.get("remarks")
                or "VPN"
            )

            address = servers[0].get("address", "")
            port = servers[0].get("port", 443)
            protocol = node.get("protocol", "").upper()

            name = f"{protocol} | {name} | {address}:{port}"

            node["tag"] = "proxy-" + key[:16]

            nodes.setdefault(key, node)
            groups[group].setdefault(key, name)

            accepted += 1

    print(
        f"{group}: found={total}, "
        f"accepted={accepted}, "
        f"skipped={skipped}, "
        f"unique={len(groups[group])}",
        flush=True
    )


queue = []
seen = set()

white = list(groups["white"])
black = list(groups["black"])

for i in range(max(len(white), len(black))):
    for keys in (white, black):
        if i < len(keys):
            key = keys[i]

            if key not in seen:
                queue.append((key, nodes[key]))
                seen.add(key)

queue = queue[:MAX_CANDIDATES]

alive = {}

with ThreadPoolExecutor(max_workers=WORKERS) as pool:
    for i, (key, latency) in enumerate(
        pool.map(check, queue), 1
    ):
        if latency is not None:
            alive[key] = latency

        if i % 50 == 0:
            print(
                f"Checked {i}/{len(queue)}; alive {len(alive)}",
                flush=True
            )

print("Alive:", len(alive), flush=True)

if not alive:
    raise RuntimeError("No working servers. Keep old website.")

groups["all"] = {
    **groups["white"],
    **groups["black"]
}

titles = {
    "all": "⚡ Автоподбор",
    "white": "⚪ Автоподбор | Белые списки",
    "black": "⚫ Автоподбор | Чёрные списки"
}

ranked = {}

for group, members in groups.items():
    ranked[group] = sorted(
        (key for key in members if key in alive),
        key=lambda key: alive[key]
    )

    if not ranked[group]:
        raise RuntimeError(
            "No working servers in " + group
            + ". Keep old website."
        )


def automatic(group):
    selected = ranked[group][:MAX_NODES]

    return config(
        titles[group] + f" ({len(selected)})",
        [nodes[key] for key in selected],
        auto=True
    )


for group, keys in ranked.items():
    profiles = [automatic(group)]

    if group == "all":
        profiles.append(automatic("white"))
        profiles.append(automatic("black"))

    for key in keys:
        name = groups[group][key]

        profiles.append(
            config(
                f"[{alive[key]} ms] {name}",
                [nodes[key]]
            )
        )

    (OUT / f"{group}-happ.json").write_text(
        json.dumps(profiles, ensure_ascii=False),
        encoding="utf-8"
    )

    print(group, "working:", len(keys))

updated = datetime.now(timezone.utc).strftime(
    "%d.%m.%Y %H:%M UTC"
)

page = """
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPN Auto 2.0</title>
<style>
body {
    background: #10131b;
    color: #eee;
    font-family: Arial, sans-serif;
    max-width: 700px;
    margin: 30px auto;
    padding: 18px;
}
section {
    background: #202633;
    padding: 20px;
    border-radius: 16px;
    margin: 15px 0;
}
button {
    background: #456cf5;
    color: white;
    padding: 14px;
    border: 0;
    border-radius: 10px;
    cursor: pointer;
}
a {color: #aabbff;}
small {color: #aab0bb;}
</style>
</head>
<body>
<h1>VPN Auto 2.0</h1>
<p>Проверенные VPN-серверы с автоподбором</p>
"""

page += f"<p>Обновлено: {updated}</p>"
page += f"<p>Проверено: {len(queue)}</p>"
page += f"<p>Рабочих серверов: {len(alive)}</p>"

for group in ("all", "white", "black"):
    keys = ranked[group]
    best = alive[keys[0]]

    page += f"""
    <section>
    <h2>{titles[group]}</h2>
    <p>Рабочих: {len(keys)}</p>
    <p>Лучший результат GitHub: {best} мс</p>
    <button onclick="copy('{group}-happ.json')">
    Копировать подписку Happ
    </button>
    <p><a href="{group}.txt">Обычная подписка</a></p>
    <p><a href="{group}-base64.txt">Base64</a></p>
    </section>
    """

page += "<h2>Tor Bridges</h2>"

for name in ("TOP100", "ALL", "VANILLA", "OBFS4", "WEBTUNNEL"):
    filename = f"TOR_BRIDGES_{name}.txt"

    if (OUT / filename).exists():
        page += f"""
        <section>
        <h3>{name}</h3>
        <button onclick="copy('{filename}')">
        Копировать ссылку
        </button>
        </section>
        """

page += """
<p><small>
Задержка измерена из GitHub Actions.
Результаты через вашего оператора могут отличаться.
Tor Bridges и обычные TXT-подписки не проверяются.
</small></p>
<p>Источник:
<a href="https://github.com/igareck/vpn-configs-for-russia">
igareck/vpn-configs-for-russia
</a></p>
<script>
async function copy(file) {
    await navigator.clipboard.writeText(
        new URL(file, location.href).href
    );
    alert("Ссылка скопирована!");
}
</script>
</body>
</html>
"""

(OUT / "index.html").write_text(
    page, encoding="utf-8"
)
