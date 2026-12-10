
import urllib.request
import base64
import re
from pathlib import Path
from datetime import datetime, timezone

BASE = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/"

SOURCES = {
    "white": [
        "Vless-Reality-White-Lists-Rus-Mobile.txt",
        "WHITE-CIDR-RU-checked.txt"
    ],
    "black": [
        "BLACK_VLESS_RUS.txt",
        "BLACK_VLESS_RUS_mobile.txt"
    ]
}

OUT = Path("public")
OUT.mkdir(exist_ok=True)

groups = {}

for group, sources in SOURCES.items():
    keys = {}

    for source in sources:
        try:
            req = urllib.request.Request(
                BASE + source,
                headers={"User-Agent": "VPN-Auto"}
            )

            with urllib.request.urlopen(req, timeout=60) as response:
                content = response.read().decode("utf-8-sig")

            found = re.findall(r'vless://[^\s"<>]+', content)

            for key in found:
                keys.setdefault(key.split("#")[0], key)

            print(source, len(found))

        except Exception as e:
            print(source, str(e))

    groups[group] = list(keys.values())

    if not groups[group]:
        raise RuntimeError(f"No keys: {group}")

groups["all"] = list({
    key.split("#")[0]: key
    for key in groups["white"] + groups["black"]
}.values())

for name, keys in groups.items():
    content = "\n".join(keys)

    (OUT / f"{name}.txt").write_text(
        content, encoding="utf-8"
    )

    (OUT / f"{name}-base64.txt").write_text(
        base64.b64encode(content.encode()).decode()
    )

    print(name, len(keys))

updated = datetime.now(timezone.utc).strftime(
    "%d.%m.%Y %H:%M UTC"
)

page = """
<!DOCTYPE html>
<html lang="ru">
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPN Auto</title>
<style>
body {
    background: #10131b;
    color: white;
    font-family: Arial, sans-serif;
    max-width: 650px;
    margin: 40px auto;
    padding: 20px;
}
section {
    background: #202633;
    padding: 20px;
    margin: 15px 0;
    border-radius: 16px;
}
button {
    background: #456cf5;
    color: white;
    border: 0;
    padding: 14px;
    border-radius: 10px;
    cursor: pointer;
}
a { color: #aabbff; }
</style>
<h1>VPN Auto</h1>
<p>Автоматические VPN-подписки</p>
"""

names = {
    "white": "Белые списки",
    "black": "Чёрные списки",
    "all": "Все серверы"
}

for name, keys in groups.items():
    page += f"""
    <section>
    <h2>{names[name]}</h2>
    <p>Серверов: {len(keys)}</p>
    <button onclick="copy('{name}.txt')">
    Копировать подписку
    </button>
    <p><a href="{name}-base64.txt">Base64</a></p>
    </section>
    """

page += f"<p>Обновлено: {updated}</p>"

page += """
<p>Источник:
<a href="https://github.com/igareck/vpn-configs-for-russia">
igareck/vpn-configs-for-russia</a></p>
<script>
async function copy(file) {
    await navigator.clipboard.writeText(
        new URL(file, location.href).href
    );
    alert("Ссылка скопирована!");
}
</script>
</html>
"""

(OUT / "index.html").write_text(
    page, encoding="utf-8"
)
