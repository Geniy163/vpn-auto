import base64
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import quote

OUT = Path("public")
OUT.mkdir(exist_ok=True)

MIRRORS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/",
    "https://bitbucket.org/igareck/vpn-configs-for-russia/raw/main/",
    "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/",
    "https://codeberg.org/igareck/vpn-configs-for-russia/raw/branch/main/",
    "https://raw.githack.com/igareck/vpn-configs-for-russia/main/",
]

SOURCES = {
    "black": [
        "BLACK_VLESS_RUS_mobile",
        "BLACK_VLESS_RUS",
        "BLACK_SS+All_RUS",
        "BLACK_SS_WEAK_DPI_RUS",
    ],
    "white": [
        "Vless-Reality-White-Lists-Rus-Mobile",
        "WHITE-CIDR-RU-all",
        "WHITE-CIDR-RU-checked",
        "WHITE-SNI-RU-all",
    ],
}

LINK_RE = re.compile(r'(?:vless|vmess|ss|trojan|hysteria2|hy2)://[^\s"<>]+')


def download(path, preferred_mirror=None):
    mirrors = list(MIRRORS)
    if preferred_mirror in mirrors:
        mirrors.remove(preferred_mirror)
        mirrors.insert(0, preferred_mirror)

    for mirror in mirrors:
        try:
            req = urllib.request.Request(
                mirror + quote(path, safe="/"),
                headers={"User-Agent": "VPN-Auto/4.3"},
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read().decode("utf-8-sig")

            if not data.strip():
                continue

            if data.lstrip().startswith("<"):
                continue

            return data, mirror
        except Exception:
            continue

    raise RuntimeError("Download failed: " + path)


def main():
    groups = {}
    link_sources = {"white": {}, "black": {}}

    for group, sources in SOURCES.items():
        profiles = []
        links = {}

        for source in sources:
            mirror_used = None
            try:
                raw, mirror_used = download(source + ".txt")
                found = LINK_RE.findall(raw)
                for link in found:
                    base_link = link.split("#", 1)[0]
                    links.setdefault(base_link, link)
                    link_sources[group].setdefault(base_link, source)
                print(source, "links:", len(found))
            except Exception as e:
                print(str(e))

            # All distinct Happ exports: GLOBAL and RU_DIRECT may differ in
            # transport settings, so do not choose only one representation.
            paths = (
                [f"Export/Happ/GLOBAL/{source}_Happ_global.json",
                 f"Export/Happ/RU_DIRECT/{source}_Happ_rudirect.json"]
                if group == "black" and source != "BLACK_SS_WEAK_DPI_RUS"
                else [f"Export/Happ/GLOBAL/{source}-Happ-global.json"]
                if group == "white" else []
            )
            for path in paths:
                try:
                    raw_json, _ = download(path, preferred_mirror=mirror_used)
                    data = json.loads(raw_json)
                    if isinstance(data, dict):
                        data = [data]
                    if isinstance(data, list):
                        added = 0
                        for p in data:
                            if isinstance(p, dict) and "outbounds" in p:
                                p["_source"] = source
                                p["_source_path"] = path
                                profiles.append(p)
                                added += 1
                        print(path, "profiles:", added)
                except Exception as e:
                    print("JSON unavailable:", str(e))

        if not profiles and not links:
            raise RuntimeError("No profiles or links: " + group)

        groups[group] = profiles

        raw_txt = "\n".join(links.values())
        (OUT / f"{group}.txt").write_text(raw_txt, encoding="utf-8")
        (OUT / f"{group}-base64.txt").write_text(
            base64.b64encode(raw_txt.encode("utf-8")).decode("ascii"),
            encoding="utf-8",
        )
        print(group, "total profiles:", len(profiles), "unique links:", len(links))

    Path("profiles.json").write_text(
        json.dumps(groups, ensure_ascii=False),
        encoding="utf-8",
    )
    Path("link_sources.json").write_text(
        json.dumps(link_sources, ensure_ascii=False),
        encoding="utf-8",
    )

    all_links = {}
    for group in ("white", "black"):
        for link in (OUT / f"{group}.txt").read_text(encoding="utf-8").splitlines():
            if link.strip():
                all_links.setdefault(link.split("#", 1)[0], link)

    raw_all = "\n".join(all_links.values())
    (OUT / "all.txt").write_text(raw_all, encoding="utf-8")
    (OUT / "all-base64.txt").write_text(
        base64.b64encode(raw_all.encode("utf-8")).decode("ascii"),
        encoding="utf-8",
    )

    for name in ("TOP100", "ALL", "VANILLA", "OBFS4", "WEBTUNNEL"):
        filename = f"TOR_BRIDGES_{name}.txt"
        try:
            data, _ = download("TOR-BRIDGES/" + filename)
            (OUT / filename).write_text(data, encoding="utf-8")
            print("Tor:", filename)
        except Exception as e:
            print(str(e))


if __name__ == "__main__":
    main()
