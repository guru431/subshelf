# Subshelf screenshots · Скриншоты Subshelf

[English overview](../../README.md) · [Русское описание](../../README.ru.md)

These are unedited Chromium captures of the Russian dashboard in dark mode. The server names, groups, traffic and check results are fictional. Select a screen to open the full PNG.

На снимках показана русская версия панели в тёмной теме без ретуши. Серверы, группы, трафик и результаты проверок вымышлены. Нажмите на название экрана, чтобы открыть оригинал в PNG.

| Screen · Экран | What to look for | Что посмотреть |
| --- | --- | --- |
| [Subscriptions · Подписки](subscriptions.png) | Four groups are published, one awaits its first sync and one is paused. | Четыре подписки опубликованы, одна ждёт первой сборки, ещё одна выключена. |
| [Group editor · Редактор группы](group.png) | Team selects four transports on three servers. The editor estimates 12 compatible links for Happ and six for NekoBox. | У «Команды» выбраны четыре транспорта на трёх серверах. По оценке редактора, для Happ подходят 12 ссылок, для NekoBox — шесть. |
| [Servers · Серверы](servers.png) | Each card lists the groups using that server and its VLESS transports. | На карточках видны группы, которые используют сервер, и доступные транспорты VLESS. |
| [Sync preview · Предпросмотр синхронизации](sync.png) | The new Travel group needs four client entries before it can publish all four links. | Для публикации четырёх ссылок группы «В дороге» нужно создать четырёх клиентов. |
| [Traffic · Трафик](traffic.png) | Seven days of uploads and downloads for Team, with three accounts currently online. | Расход трафика «Команды» за неделю по направлениям и протоколам. Сейчас онлайн три клиента. |
| [Checks · Проверки](checks.png) | H stands for Happ and N for NekoBox. Compare the same transport across four networks. | H обозначает Happ, N — NekoBox. Можно сравнить работу одного транспорта в четырёх сетях. |
| [Channels · Каналы](channels.png) | The home channel connects directly. The office and mobile channels use separate proxies. | Домашний канал работает напрямую. Офис и мобильные сети используют отдельные прокси. |
| [External subscription · Внешняя подписка](external.png) | Provider usage, quota, refresh interval and the nodes from the latest import. | Статистика провайдера, лимит, интервал обновления и узлы из последнего импорта. |
| [Import history · История импортов](imports.png) | Europe gained four nodes and kept all ten from the previous import. | В подписке «Европа» появились четыре новых узла и сохранились все десять из прошлого импорта. |
| [Subscriptions on mobile · Подписки на телефоне](subscriptions-mobile.png) | Status filters, search and the Family card in a single column. | Фильтры по состоянию, поиск и карточка «Семьи» в одну колонку. |
| [Traffic on mobile · Трафик на телефоне](traffic-mobile.png) | The weekly chart and period totals on a narrow screen. | График за неделю и суммарный расход на узком экране. |

The [manifest](manifest.json) records the viewport, theme and language of each capture. The dashboard overview uses **1440 × 1100**, the other desktop views **1440 × 1000** and the touch-enabled phone views **430 × 932**.

В [манифесте](manifest.json) указаны размер окна, тема и язык каждого снимка. Обзор подписок снят при **1440 × 1100**, остальные настольные экраны при **1440 × 1000**, мобильные с эмуляцией касаний при **430 × 932**.

## Reproduce

From the repository root, use a Python 3.11+ virtual environment. If you already have Chromium or Edge, set `SUBS_TEST_CHROMIUM` to its executable path and skip the browser download.

```bash
python -m pip install '.[test,browser]'
python -m playwright install chromium
python tools/capture_screenshots.py
```

The [capture script](../../tools/capture_screenshots.py) creates temporary SQLite databases, runs synchronization against test panels and simulates an external feed. Playwright sends dashboard requests directly to FastAPI's test client and blocks other destinations. No running server or panel credentials are required.

By default the script replaces the captures and manifest in this directory. Use `--output .tmp/screenshots` to preview a new set first.

## Повторная съёмка

Выполните [команды выше](#reproduce) из корня репозитория в виртуальном окружении Python 3.11+. Если Chromium или Edge уже установлен, задайте путь к исполняемому файлу в `SUBS_TEST_CHROMIUM` и пропустите загрузку браузера.

[Скрипт съёмки](../../tools/capture_screenshots.py) создаёт временные базы SQLite, запускает синхронизацию с тестовыми панелями и имитирует импорт внешней подписки. Playwright передаёт запросы панели напрямую тестовому клиенту FastAPI и блокирует обращения к другим адресам. Запускать веб-сервер и указывать данные доступа не требуется.

По умолчанию скрипт заменяет снимки и манифест в этом каталоге. Чтобы сначала просмотреть новый комплект отдельно, добавьте `--output .tmp/screenshots`.
