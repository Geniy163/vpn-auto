
import json
import re
import base64
import urllib.request
from urllib.parse import quote
from pathlib import Path

OUT = Path("public")
OUT.mkdir(exist_ok=True)

MIRRORS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/",
    "https://bitbucket.org/igareck/vpn-configs-for-russia/raw/main/",
    "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/",
    "https://codeberg.org/igareck/vpn-configs-for-russia/raw/branch/main/",
    "https://raw.githack.com/igareck/vpn-configs-for-russia/main/"
]

SOURCES = {
    "black": [
        "BLACK_VLESS_RUS_mobile",
        "BLACK_VLESS_RUS",
        "BLACK_SS+All_RUS"
    ],
    "white": [
        "Vless-Reality-White-Lists-Rus-Mobile",
        "WHITE-CIDR-RU-all",
        "WHITE-CIDR-RU-checked",
        "WHITE-SNI-RU-all"
    ]
}

def download(path):
    for mirror in MIRRORS:
        try:
            req = urllib.request.Request(
                mirror + quote(path, safe="/"),
                headers={"User-Agent": "VPN-Auto/2.0"}
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read().decode("utf-8-sig")

            if not data.strip():
                continue

            if data.lstrip().startswith("<"):
                continue

            return data

        except Exception:
            continue

    raise RuntimeError("Download failed: " + path)


groups = {}

for group, sources in SOURCES.items():
    profiles = []
    links = {}

    for source in sources:
        try:
            raw = download(source + ".txt")

            found = re.findall(
                r'(?:vless|vmess|ss|trojan|hysteria2|hy2)://[^\s"<>]+',
                raw
            )

            for link in found:
                links.setdefault(link.split("#")[0], link)

            print(source, "links:", len(found))

        except Exception as e:
            print(str(e))

        try:
            if group == "black":
                path = (
                    "Export/Happ/RU_DIRECT/"
                    + source + "_Happ_rudirect.json"
                )
            else:
                path = (
                    "Export/Happ/GLOBAL/"
                    + source + "-Happ-global.json"
                )

            data = json.loads(download(path))

            if isinstance(data, dict):
                data = [data]

            if isinstance(data, list):
                profiles.extend(
                    p for p in data
                    if isinstance(p, dict)
                    and "outbounds" in p
                )

            print(source, "profiles:", len(data))

        except Exception as e:
            print(source, "JSON unavailable:", str(e))

    if not profiles:
        raise RuntimeError("No profiles: " + group)

    groups[group] = profiles

    raw = "\n".join(links.values())

    (OUT / f"{group}.txt").write_text(
        raw, encoding="utf-8"
    )

    (OUT / f"{group}-base64.txt").write_text(
        base64.b64encode(raw.encode()).decode()
    )

    print(group, "total profiles:", len(profiles))

Path("profiles.json").write_text(
    json.dumps(groups, ensure_ascii=False),
    encoding="utf-8"
)

all_links = {}

for group in ("white", "black"):
    for link in (OUT / f"{group}.txt").read_text(
        encoding="utf-8"
    ).splitlines():
        all_links.setdefault(link.split("#")[0], link)

raw = "\n".join(all_links.values())

(OUT / "all.txt").write_text(raw, encoding="utf-8")

(OUT / "all-base64.txt").write_text(
    base64.b64encode(raw.encode()).decode()
)

for name in (
    "TOP100",
    "ALL",
    "VANILLA",
    "OBFS4",
    "WEBTUNNEL"
):
    filename = f"TOR_BRIDGES_{name}.txt"

    try:
        data = download("TOR-BRIDGES/" + filename)

        (OUT / filename).write_text(
            data, encoding="utf-8"
        )

        print("Tor:", filename)

    except Exception as e:
        print(str(e))
