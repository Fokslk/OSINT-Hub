# OSINT Hub

Локальная веб-панель и CLI для проверки ника, email, домена и телефона по открытым
источникам. Один запуск собирает Sherlock, Maigret, Blackbird, SpiderFoot и проверку
утечек, объединяет находки в общую таблицу и складывает отчёт в Obsidian.

![Веб-панель OSINT Hub](docs/screenshot.jpg)

Всё работает на вашей машине: без аккаунтов, подписок и телеметрии. Наружу уходят только
запросы самих инструментов и проверок утечек.

## Что умеет

- **Четыре сканера за один запуск.** Sherlock и Maigret ищут аккаунты по нику,
  Blackbird — по нику и email, SpiderFoot — по домену и телефону. Утечки проверяются
  параллельно.
- **Одна таблица вместо четырёх отчётов.** Находки сливаются по домену и пути URL,
  у каждой видны источники, уверенность, HTTP-код и время ответа.
- **Проверка Sherlock целиком.** Все проверенные сайты со статусами Claimed, Available,
  Unknown, WAF и Illegal, поиском и фильтрами — видно не только найденное, но и где
  аккаунта нет.
- **Досье цели.** Паспорт телефона (страна, оператор, тип линии, часовой пояс) и
  совпадения по утечкам без паролей и сырых записей.
- **Живой прогресс.** Статус каждого инструмента, длительность, число находок и журнал
  событий; скан можно отменить.
- **Obsidian из коробки.** Карточка цели, отдельная заметка на каждый аккаунт, отчёт
  запуска и сырые CSV/JSON/логи в vault. Граф связей строится сам.
- **Два интерфейса.** Веб-панель для повседневной работы и CLI для скриптов и cron.

## Стек

- Python 3.11+ и стандартная библиотека; из внешнего — только `phonenumbers`.
- Ванильные HTML/CSS/JS без сборки и Node.
- Sherlock, Maigret, Blackbird и SpiderFoot — отдельные инструменты со своими venv.
- Obsidian Markdown как формат результата.

## Установка

Нужны Windows 10/11, Python 3.11+ (проверено на 3.14) и Git. В примерах проект лежит в `E:\osint`;
файлы `.cmd` и Python-код используют пути относительно своей папки, поэтому каталог
можно выбрать любой.

```powershell
git clone https://github.com/Fokslk/OSINT-Hub.git E:\osint
cd E:\osint
py -m pip install -r requirements.txt
```

Дальше поставь рядом четыре инструмента. У каждого свой venv: версии Python у Sherlock,
Maigret, Blackbird и SpiderFoot не пересекаются.

```powershell
# Sherlock — поиск аккаунтов по нику
git clone https://github.com/sherlock-project/sherlock sherlock
py -3.12 -m venv sherlock\.venv
sherlock\.venv\Scripts\python.exe -m pip install -e sherlock

# Maigret — поиск по базе ~18 000 сайтов
git clone https://github.com/soxoj/maigret maigret
py -3.12 -m venv maigret\.venv
maigret\.venv\Scripts\python.exe -m pip install -e maigret

# Blackbird — ник и email по базе WhatsMyName
git clone https://github.com/p1ngul1n0/blackbird blackbird
py -3.13 -m venv blackbird\.venv
blackbird\.venv\Scripts\python.exe -m pip install -r blackbird\requirements.txt

# SpiderFoot — домены, телефоны и дополнительные события
git clone https://github.com/smicallef/spiderfoot spiderfoot
py -3.11 -m venv spiderfoot\.venv
spiderfoot\.venv\Scripts\python.exe -m pip install -r spiderfoot\requirements.txt
```

Если `py -3.12` или `py -3.13` не находится, поставь соответствующую версию Python или
замени команду на `uv venv --python 3.12` и `uv pip install --python ...`. Ожидаемая
структура папок:

```text
osint/
  osint_hub.py
  webui.py
  web/
  sherlock/     (.venv, sherlock.exe)
  maigret/      (.venv, maigret.exe)
  blackbird/    (.venv, blackbird.py)
  spiderfoot/   (.venv, sf.py)
```

## Быстрый старт

```powershell
# CLI: обычный скан
E:\osint\osint.cmd torvalds

# веб-панель
E:\osint\web.cmd
```

`web.cmd` откроет `http://127.0.0.1:8787/`. Сервер слушает только localhost, поэтому
панель доступна лишь с этой машины. Остановка — `Ctrl+C` в окне, где запущен `web.cmd`.
Порт можно сменить: `py E:\osint\webui.py --port 8790`.

## Веб-панель

- форма цели с автоопределением типа: ник, email, домен или телефон;
- режимы «Быстро», «Обычно», «Глубоко» и переключатели инструментов;
- живой прогресс по Sherlock, Maigret, Blackbird, SpiderFoot и утечкам;
- объединённая таблица находок с поиском, фильтрами по источнику и уверенности,
  HTTP-кодом и временем ответа;
- «Проверка Sherlock»: все проверенные сайты, статусы Claimed / Available / Unknown /
  WAF / Illegal, HTTP-код, время ответа и обе ссылки;
- «Досье цели»: паспорт номера и совпадения по утечкам;
- кнопки «Открыть заметку», «Отчёт запуска» и vault.

Одновременно выполняется один скан. Результаты и заметки пишутся в тот же vault, что
и у CLI, — отдельного формата данных у панели нет.

## Режимы

```powershell
# быстрый тест: Sherlock — GitHub и Reddit, Maigret — топ-15
py E:\osint\osint_hub.py torvalds --quick

# обычный: Sherlock ~400 сайтов, Maigret топ-500, SpiderFoot 500+
py E:\osint\osint_hub.py torvalds

# глубокий: Maigret по всем ~18 000 сайтам (долго)
py E:\osint\osint_hub.py torvalds --deep

# только Sherlock + Maigret, без SpiderFoot
py E:\osint\osint_hub.py torvalds --no-spiderfoot

# последовательно, если параллельный запуск ловит блокировки
py E:\osint\osint_hub.py torvalds --sequential

# email: Blackbird, утечки и SpiderFoot
py E:\osint\osint_hub.py user@example.com

# домен: SpiderFoot в пассивном режиме
py E:\osint\osint_hub.py example.com --type domain

# телефон: локальный разбор и модуль SpiderFoot
py E:\osint\osint_hub.py "+7 926 123-45-67"
py E:\osint\osint_hub.py 89261234567 --phone-region RU

# без Blackbird или без проверки утечек
py E:\osint\osint_hub.py torvalds --no-blackbird
py E:\osint\osint_hub.py torvalds --no-leaks
```

По умолчанию дольше всего идёт SpiderFoot — около 9–10 минут: 500+ сайтов, часть
отвечает медленно. Sherlock, Maigret и Blackbird укладываются в 1–2 минуты и работают
параллельно со SpiderFoot. Проверка утечек занимает несколько секунд.

## Телефон и утечки

**Телефон.** Для номеров с `+` или без него (регион из `phone_region`, по умолчанию
`RU`) панель локально определяет страну, оператора, тип линии и часовой пояс через
`phonenumbers`. Sherlock, Maigret и Blackbird для телефона не запускаются: работает
SpiderFoot с модулем `sfp_phone`.

**Утечки.** Проверяются параллельно с аккаунтными сканерами:

- **Hudson Rock** — бесплатный поиск по infostealer-логам для ника и email.
  Сохраняются только метаданные заражений (дата, компьютер, ОС, семейство, IP, число
  сервисов). Пароли и логины не выгружаются.
- **LeakCheck** — публичный поиск по нику: количество записей и имена баз.
- **Have I Been Pwned** — только email и только с личным ключом `hibp_api_key`
  в `config.json`.

Совпадение по нику или email не доказывает, что записи принадлежат цели: это сигнал для
ручной проверки. Запросы к Hudson Rock, LeakCheck и HIBP уходят на внешние сервисы;
всё остальное считается локально.

## Куда сохранять

По умолчанию берётся vault, открытый в Obsidian; если он не найден, используется
`<папка проекта>\vault`. Можно указать существующий vault явно:

```powershell
py E:\osint\osint_hub.py torvalds --vault "E:\хран\New1"
```

Или прописать путь в `config.json` (см. «Настройки»). Внутри vault создаётся только
папка `OSINT Hub`, остальные заметки не трогаются.

## Структура vault

```text
OSINT Hub/
  00 Index.md                 — индекс целей и запусков
  Targets/<цель>.md           — карточка: аккаунты, телефон, утечки
  Accounts/<цель> - <домен>.md— отдельная заметка на каждый аккаунт
  Runs/<дата> <цель>.md       — команды, тайминги, ошибки, логи
  Sources/Sherlock.md         — описание источника
  Sources/Maigret.md
  Sources/Blackbird.md
  Sources/SpiderFoot.md
  Sources/Leaks.md
  Attachments/<цель>/<run>/   — CSV, NDJSON, JSON, логи
```

## Как читаются результаты

- **Sherlock** — CSV читается целиком: `Claimed` идут в таблицу находок, остальные
  статусы (`Available`, `Unknown`, `WAF`, `Illegal`) — в секцию «Проверка Sherlock»
  вместе с HTTP-кодом и временем ответа.
- **Maigret** — NDJSON (`--json ndjson`), только `Claimed`, с confidence и
  извлечёнными ID (имя, локация, подписчики и т.д.).
- **Blackbird** — JSON, только `FOUND`; поисковые и API-URL отфильтровываются.
- **SpiderFoot** — JSON-события `Account on External Site` и прочие события
  (для email/домена попадают в раздел «Прочие события»).
- **Leaks** — Hudson Rock, LeakCheck и HIBP; в таблицу аккаунтов не попадают,
  живут в секции «Утечки» заметки.

У каждой находки в панели видно HTTP-код и время ответа Sherlock, а у Sherlock
в строке инструмента — сколько сайтов проверено. Полный список проверки со всеми
статусами открывается под таблицей результатов.

![Проверка Sherlock: все статусы, HTTP-код и время ответа](docs/sherlock.jpg)

Слияние идёт по нормализованному домену + пути URL, поэтому находка Sherlock, Maigret
и Blackbird на `github.com/user` становится одной строкой с несколькими источниками.
Уверенность:

- `высокая` — Maigret high или находка подтверждена 2+ инструментами;
- `средняя` — Maigret medium или только Sherlock;
- `низкая` — Maigret low или только Blackbird;
- `не проверено` — только SpiderFoot (самый шумный источник).

## Настройки

Создай `<папка проекта>\config.json` при необходимости:

```json
{
  "vault": "E:/хран/New1",
  "results": "E:/osint/results",
  "timeout": 900,
  "maigret_top_sites": 500,
  "parallel": true,
  "account_notes": true,
  "max_account_notes": 500,
  "exclude_nsfw": false,
  "sherlock_local": true,
  "phone_region": "RU",
  "leaks": true,
  "hibp_api_key": ""
}
```

`vault` и `results` можно не указывать — тогда используются папки `vault` и `results`
рядом с `osint_hub.py`. `phone_region` задаёт регион для номеров без `+`.
`hibp_api_key` — личный ключ Have I Been Pwned (без него HIBP пропускается). Флаги
командной строки перекрывают конфиг. `config.json` не коммитится в репозиторий.

## Структура репозитория

- `osint_hub.py` — CLI-оркестратор: запуск инструментов, разбор, слияние, заметки.
- `webui.py` — локальный HTTP-сервер и менеджер сканов для панели.
- `web/` — интерфейс панели: `index.html`, `app.js`, `styles.css`.
- `osint.cmd`, `web.cmd` — запуск CLI и панели в один клик.
- `DESIGN.md`, `PRODUCT.md` — дизайн-контракт и продуктовый контекст.
- `docs/` — скриншоты для README.
- `sherlock/`, `maigret/`, `blackbird/`, `spiderfoot/` — внешние инструменты,
  ставятся отдельно и не входят в репозиторий.
- `vault/`, `results/`, `config.json` — локальные данные, не коммитятся.

## Обновление инструментов

```powershell
git -C E:\osint\sherlock pull
git -C E:\osint\maigret pull
git -C E:\osint\blackbird pull
git -C E:\osint\spiderfoot pull

py -m pip install --upgrade phonenumbers
```

Maigret сам обновляет базу сайтов (в `C:\Users\<user>\.maigret\data.json`). Sherlock
по умолчанию работает с локальной базой (`--local`), чтобы не зависеть от сети;
обновляется вместе с `git pull`. Blackbird обновляет базу WhatsMyName при первом
запуске без `--no-update`; вручную:
`https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json`
в `blackbird\data\wmn-data.json`.

## Ограничения

- Sherlock и Maigret ищут только по никнейму; Blackbird — ник и email;
  домен и телефон — зона SpiderFoot.
- Blackbird даёт ложные срабатывания на поисковых и API-URL; одиночные находки
  помечены «низкая», поисковые URL отфильтровываются. Лицензия Blackbird —
  CC BY-NC-SA 4.0, только некоммерческое использование.
- Hudson Rock и LeakCheck — внешние бесплатные API без гарантии полноты; HIBP требует
  личный ключ. Совпадения по нику/email требуют ручной проверки.
- SpiderFoot даёт много ложных срабатываний — они помечены «не проверено».
- Сайты могут блокировать запросы (Cloudflare, 429): смотри логи в `Runs`.
- NSFW-находки по умолчанию включаются с тегом `osint/nsfw`; отключить:
  `--exclude-nsfw`.
- Заметок аккаунтов может быть много (до `--max-account-notes`, по умолчанию 500).

## Этика

Используй только для своих аккаунтов, пентеста с разрешения и проверки собственных
утечек. Массовый сбор данных о людях без согласия может нарушать законы и ToS сервисов.
Проект не ищет по паспортам, адресам, автомобилям и родственникам и не работает
с сырыми базами утечек.

## Лицензия

MIT. См. [LICENSE](LICENSE).
