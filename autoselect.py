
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
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = Path("public")
OUT.mkdir(exist_ok=True)

# ================= SETTINGS =================

WORKERS = 20
MAX_NODES = 30
MAX_CANDIDATES = 3000

MAX_LATENCY = 2000
YOUTUBE_MAX_LATENCY = 2500

TIMEOUT = 6
YOUTUBE_TIMEOUT = 8

PROBE_INTERVAL = "60s"

PROBE_URL = "https://www.gstatic.com/generate_204"
YOUTUBE_URL = "https://www.youtube.com/generate_204"

PROTOCOLS = {
    "vless",
    "vmess",
    "trojan",
    "shadowsocks"
}

# ================= UTILITIES =================

def fingerprint(node):
    node = copy.deepcopy(node)
    node.pop("tag", None)
    node.pop("remarks", None)

    return hashlib.sha256(
        json.dumps(node, sort_keys=True).encode()
    ).hexdigest()


def public_endpoint(node):
    settings = node.get("settings", {})
    servers = (
        settings.get("vnext")
        or settings.get("servers")
    )

    if not servers:
        return False

    for server in servers:
        host = server.get("address")

        if not host:
            return False

        try:
            addresses = socket.getaddrinfo(
                host,
                None,
                type=socket.SOCK_STREAM
            )

            if not addresses:
                return False

            for address in addresses:
                ip = ipaddress.ip_address(
                    address[4][0]
                )

                if not ip.is_global:
                    return False

        except Exception:
            return False

    return True


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ================= XRAY CONFIG =================

def config(
    name,
    nodes,
    auto=False,
    port=10808,
    probe_url=PROBE_URL,
    testing=False
):
    if not nodes:
        raise ValueError("Empty server list")

    outbounds = copy.deepcopy(nodes)

    inbounds = [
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
    ]

    if not testing:
        inbounds.append({
            "tag": "http",
            "listen": "127.0.0.1",
            "port": 10809,
            "protocol": "http",
            "settings": {}
        })

    result = {
        "remarks": name,

        "log": {
            "loglevel": "warning"
        },

        "inbounds": inbounds,

        "outbounds": outbounds + [
            {
                "tag": "block",
                "protocol": "blackhole"
            }
        ]
    }

    if auto:
        result["observatory"] = {
            "subjectSelector": ["proxy-"],
            "probeUrl": probe_url,
            "probeInterval": PROBE_INTERVAL,
            "enableConcurrency": True
        }

        result["routing"] = {
            "domainStrategy": "AsIs",

            "balancers": [
                {
                    "tag": "auto",

                    "selector": [
                        "proxy-"
                    ],

                    "fallbackTag": nodes[0]["tag"],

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


# ================= HTTPS TEST =================

def probe(port, url, timeout):
    try:
        response = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--output", "/dev/null",
                "--noproxy", "",
                "--max-time", str(timeout),
                "--socks5-hostname",
                f"127.0.0.1:{port}",
                "--write-out",
                "%{http_code} %{time_total}",
                url
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 2
        )

        if response.returncode != 0:
            return None

        parts = response.stdout.split()

        if len(parts) != 2:
            return None

        if parts[0] != "204":
            return None

        return round(float(parts[1]) * 1000)

    except Exception:
        return None


# ================= SERVER CHECK =================

def check(item):
    key, node = item
    process = None

    latency = None
    youtube_latency = None

    try:
        if not public_endpoint(node):
            return key, None, None, "endpoint"

        port = free_port()

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"

            path.write_text(
                json.dumps(
                    config(
                        "test",
                        [node],
                        port=port,
                        testing=True
                    )
                ),
                encoding="utf-8"
            )

            process = subprocess.Popen(
                [
                    "xray",
                    "run",
                    "-c",
                    str(path)
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            ready = False

            for _ in range(30):
                if process.poll() is not None:
                    return key, None, None, "xray_start"

                try:
                    with socket.create_connection(
                        ("127.0.0.1", port),
                        timeout=0.1
                    ):
                        ready = True
                        break

                except OSError:
                    time.sleep(0.1)

            if not ready:
                return key, None, None, "startup_timeout"

            # General internet check

            first = probe(
                port,
                PROBE_URL,
                TIMEOUT
            )

            if first is not None:
                second = probe(
                    port,
                    PROBE_URL,
                    TIMEOUT
                )

                if second is not None:
                    measured = round(
                        statistics.median(
                            [first, second]
                        )
                    )

                    if measured <= MAX_LATENCY:
                        latency = measured

            # Independent YouTube check

            yt_first = probe(
                port,
                YOUTUBE_URL,
                YOUTUBE_TIMEOUT
            )

            if yt_first is not None:
                yt_second = probe(
                    port,
                    YOUTUBE_URL,
                    YOUTUBE_TIMEOUT
                )

                if yt_second is not None:
                    measured = round(
                        statistics.median(
                            [yt_first, yt_second]
                        )
                    )

                    if measured <= YOUTUBE_MAX_LATENCY:
                        youtube_latency = measured

            if latency is None and youtube_latency is None:
                return key, None, None, "probe_failed"

            return key, latency, youtube_latency, "ok"

    except Exception:
        return key, None, None, "exception"

    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()

                try:
                    process.wait(timeout=2)

                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


# ================= LOAD PROFILES =================

source = json.loads(
    Path("profiles.json").read_text(
        encoding="utf-8"
    )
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
            node
            for node in profile.get("outbounds", [])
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

            protocol = node.get(
                "protocol", ""
            ).upper()

            name = (
                f"{protocol} | {name} | "
                f"{address}:{port}"
            )

            node.pop("remarks", None)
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

print(
    "Unique candidates:",
    len(nodes),
    flush=True
)

if not nodes:
    raise RuntimeError("No candidates found")


# ================= BUILD CHECK QUEUE =================

queue = []
seen = set()

white = list(groups["white"])
black = list(groups["black"])

for i in range(max(len(white), len(black))):
    for keys in (white, black):
        if i < len(keys):
            key = keys[i]

            if key not in seen:
                queue.append(
                    (key, nodes[key])
                )

                seen.add(key)

queue = queue[:MAX_CANDIDATES]

alive = {}
youtube_alive = {}
errors = {}

print(
    "Starting checks:",
    len(queue),
    flush=True
)

# ================= PARALLEL CHECKS =================

with ThreadPoolExecutor(
    max_workers=WORKERS
) as pool:

    futures = [
        pool.submit(check, item)
        for item in queue
    ]

    for i, future in enumerate(
        as_completed(futures), 1
    ):
        key, latency, yt_latency, status = future.result()

        if latency is not None:
            alive[key] = latency

        if yt_latency is not None:
            youtube_alive[key] = yt_latency

        errors[status] = (
            errors.get(status, 0) + 1
        )

        if i % 25 == 0 or i == len(queue):
            print(
                f"Checked {i}/{len(queue)} | "
                f"Internet: {len(alive)} | "
                f"YouTube: {len(youtube_alive)}",
                flush=True
            )

print(
    "Internet working:",
    len(alive),
    flush=True
)

print(
    "YouTube working:",
    len(youtube_alive),
    flush=True
)

print(
    "Diagnostics:",
    json.dumps(errors),
    flush=True
)

if not alive:
    raise RuntimeError(
        "No working internet servers. "
        "Keep old website."
    )


# ================= SORT SERVERS =================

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
        (
            key
            for key in members
            if key in alive
        ),
        key=lambda key: alive[key]
    )

    if not ranked[group]:
        raise RuntimeError(
            "No working servers in "
            + group
            + ". Keep old website."
        )

youtube_ranked = sorted(
    youtube_alive,
    key=lambda key: youtube_alive[key]
)


# ================= AUTO SELECT =================

def automatic(group):
    selected = ranked[group][:MAX_NODES]

    return config(
        titles[group] + f" ({len(selected)})",
        [
            nodes[key]
            for key in selected
        ],
        auto=True,
        probe_url=PROBE_URL
    )


def youtube_automatic(keys):
    selected = keys[:MAX_NODES]

    return config(
        f"🔴 YouTube | Автоподбор ({len(selected)})",
        [
            nodes[key]
            for key in selected
        ],
        auto=True,
        probe_url=YOUTUBE_URL
    )


def write_json(filename, data):
    (OUT / filename).write_text(
        json.dumps(
            data,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )


# ================= HAPP SUBSCRIPTIONS =================

for group, keys in ranked.items():
    profiles = [
        automatic(group)
    ]

    youtube_selected = [
        key
        for key in youtube_ranked
        if key in groups[group]
    ]

    if youtube_selected:
        profiles.append(
            youtube_automatic(
                youtube_selected
            )
        )

    if group == "all":
        profiles.append(
            automatic("white")
        )

        profiles.append(
            automatic("black")
        )

    for key in keys:
        name = groups[group][key]

        yt_mark = ""

        if key in youtube_alive:
            yt_mark = " | YT"

        profiles.append(
            config(
                f"[{alive[key]} ms{yt_mark}] {name}",
                [nodes[key]]
            )
        )

    write_json(
        f"{group}-happ.json",
        profiles
    )

    print(
        group,
        "working:",
        len(keys),
        flush=True
    )


# ================= YOUTUBE SUBSCRIPTION =================

youtube_profiles = []

if youtube_ranked:
    youtube_profiles.append(
        youtube_automatic(
            youtube_ranked
        )
    )

    for key in youtube_ranked:
        name = groups["all"].get(
            key,
            "YouTube VPN"
        )

        youtube_profiles.append(
            config(
                f"[YT {youtube_alive[key]} ms] {name}",
                [nodes[key]]
            )
        )

write_json(
    "youtube-happ.json",
    youtube_profiles
)


# ================= STATISTICS =================

updated = datetime.now(
    timezone.utc
).strftime(
    "%d.%m.%Y %H:%M UTC"
)

write_json(
    "stats.json",
    {
        "updated": updated,
        "candidates": len(nodes),
        "checked": len(queue),
        "working": len(alive),
        "youtube": len(youtube_alive),
        "white": len(ranked["white"]),
        "black": len(ranked["black"]),
        "diagnostics": errors
    }
)


# ================= WEBSITE =================

page = """
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport"
content="width=device-width, initial-scale=1">

<title>VPN Auto 3.0</title>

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
    width: 100%;
    font-size: 15px;
}

.youtube {
    background: #302027;
}

.youtube button {
    background: #e53935;
}

a {
    color: #aabbff;
}

small {
    color: #aab0bb;
}

.stats {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
}

.stat {
    background: #202633;
    padding: 15px;
    border-radius: 12px;
}

.number {
    font-size: 28px;
    font-weight: bold;
}
</style>
</head>

<body>

<h1>VPN Auto 3.0</h1>

<p>Проверенные VPN-серверы
с автоматическим выбором</p>
"""

page += f"""
<p>Обновлено: {updated}</p>

<div class="stats">

<div class="stat">
Проверено
<div class="number">{len(queue)}</div>
</div>

<div class="stat">
Рабочих VPN
<div class="number">{len(alive)}</div>
</div>

<div class="stat">
YouTube
<div class="number">{len(youtube_alive)}</div>
</div>

<div class="stat">
Белые списки
<div class="number">{len(ranked["white"])}</div>
</div>

</div>
"""

# YouTube card

if youtube_ranked:
    yt_best = youtube_alive[
        youtube_ranked[0]
    ]

    page += f"""
    <section class="youtube">

    <h2>🔴 YouTube Auto</h2>

    <p>Рабочих серверов:
    {len(youtube_ranked)}</p>

    <p>Лучший результат GitHub:
    {yt_best} мс</p>

    <button onclick="copy('youtube-happ.json')">
    Копировать подписку YouTube
    </button>

    </section>
    """

else:
    page += """
    <section class="youtube">
    <h2>🔴 YouTube Auto</h2>
    <p>Нет серверов, прошедших проверку.</p>
    </section>
    """


# General subscription cards

for group in ("all", "white", "black"):
    keys = ranked[group]
    best = alive[keys[0]]

    page += f"""
    <section>

    <h2>{titles[group]}</h2>

    <p>Рабочих серверов:
    {len(keys)}</p>

    <p>Лучший результат GitHub:
    {best} мс</p>

    <button onclick="copy('{group}-happ.json')">
    Копировать подписку Happ
    </button>

    <p>
    <a href="{group}.txt">
    Обычная подписка
    </a>
    </p>

    <p>
    <a href="{group}-base64.txt">
    Base64
    </a>
    </p>

    </section>
    """


# Tor cards

page += "<h2>Tor Bridges</h2>"

for name in (
    "TOP100",
    "ALL",
    "VANILLA",
    "OBFS4",
    "WEBTUNNEL"
):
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
<p>
<small>
Задержка измерена из GitHub Actions.
Результаты через вашего оператора
могут отличаться.

Проверка YouTube не гарантирует
скорость воспроизведения видео.

Tor Bridges и обычные TXT-подписки
не проверяются.
</small>
</p>

<p>
Источник:

<a href="https://github.com/igareck/vpn-configs-for-russia">
igareck/vpn-configs-for-russia
</a>
</p>

<p>
<a href="stats.json">
Статистика проверок JSON
</a>
</p>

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
    page,
    encoding="utf-8"
)

print(
    "VPN Auto 3.0 generated successfully",
    flush=True
)
