
импорт urllib.запрос
импорт база64
импорт повторно
импорт html
от pathlib импорт Путь
от дата и время импорт дата и время, часовой пояс

БАЗА = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/"

ИСТОЧНИКИ = {
    "белый": [
        "Vless-Reality-White-Lists-Rus-Mobile.txt",
        "WHITE-CIDR-RU-checked.txt"
    ],
    "черный": [
        "BLACK_VLESS_RUS.txt",
        "BLACK_VLESS_RUS_mobile.txt"
    ]
}

ВНЕ = Путь("публичный")
ВНЕ.мкдир(exist_ok=Инственный)

деф скачать(имя файла):
    req = urllib.запрос.Запрос(
        БАЗА + имя файла,
        заголовки={"Пользователь-Агент": "ВПН-Авто/1.0"}
    )
    с урллиб.запрос.urlopen(req, тайм-аут=60) как р:
        возвращаться р.читать().декодировать("утф-8-сиг")

деф извлекать(текст):
    возвращаться повторно.финдалл(r'vless://[^\s"<>]+', текст)

деф уникальный(ключи):
    результат = {}
    для ключ в ключи:
        результат.установитьпо умолчанию(ключ.расколоть("#")[0], ключ)
    возвращаться список(результат.ценности())

деф сохранять(имя, ключи):
    текст = "\н".присоединиться(ключи)
    (ВНЕ / ф"{имя}.текст").написать_текст(
        текст, кодировка="утф-8"
    )
    (ВНЕ / ф"{имя}-base64.txt").написать_текст(
        база64.b64кодирвать(текст.кодировать()).декодировать()
    )

группы = {}

для группа, источники в ИСТОЧНИКИ.предметы():
    ключи = []

    для источник в источники:
        пытаться:
            найденный = извлекать(скачать(источник))
            ключи.продлевать(найденный)
            печать(источник, лен(найденный))
        кроме Исключение как е:
            печать(источник, е)

    группы[группа] = уникальный(ключи)

    if not groups[group]:
        raise RuntimeError(f"No keys: {group}")

groups["all"] = unique(
    groups["white"] + groups["black"]
)

for name, keys in groups.items():
    save(name, keys)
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
<p>Автоматически обновляемые подписки</p>
"""

names = {
    "white": "Белые списки",
    "black": "Обычный VPN",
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
    <p><a href="{name}-base64.txt">
    Подписка Base64</a></p>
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
