# nginx-conf-doctor

[![CI](https://github.com/mrsolo743-dot/nginx-conf-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/mrsolo743-dot/nginx-conf-doctor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Зависимости](https://img.shields.io/badge/зависимости-0-brightgreen)
![Лицензия](https://img.shields.io/badge/license-MIT-green)

Линтер и аудитор конфигурации **nginx**. Он находит дыры в безопасности, слабый TLS, ошибки маршрутизации и упущения в производительности. nginx при этом запускать не нужно, сеть тоже. Есть симулятор «какой `location` обработает этот URL».

Утилита написана на чистом Python (только stdlib), разбирает конфиг вместе со всеми `include` и сообщает о проблемах с точным файлом и строкой. Результат можно вывести в терминал, как аннотации GitHub, в SARIF для Code Scanning или как интерактивный HTML-отчёт.

![HTML-отчёт](docs/screenshot.png)

## Возможности

- **Собственный парсер** с номерами строк и столбцов: кавычки и экранирование, `${var}`, комментарии, `include` с масками (в алфавитном порядке, как в nginx), поиск циклов. Абсолютные пути `/etc/nginx/…` переносятся на папку конфига, поэтому скопированный с сервера конфиг проверяется как есть.
- **50 правил** в семи категориях: синтаксис, безопасность, TLS/HTTPS, проксирование, маршрутизация, корректность, производительность. Правила учитывают наследование директив, в том числе коварное поведение `add_header` и `proxy_set_header`.
- **Симулятор запросов** `match`. Выбирает `server` по `listen` и `server_name` (точное имя, маски `*.`/`.*`, regex, `default_server`), затем `location` строго по алгоритму nginx (`=`, `^~`, regex по порядку, вложенные location). Показывает итоговый файл на диске, URI для бэкенда и ход рассуждений.
- **Карта сайтов** `graph`: server → location → upstream в Mermaid, Graphviz DOT или JSON.
- **`dump`**: развёрнутый конфиг со всеми include, как `nginx -T`, текстом или JSON-деревом.
- **Отчёты**: `text` (с цветом), `json`, `github` (аннотации в PR), `sarif` (GitHub Code Scanning), `markdown` (комментарий к PR), автономный интерактивный `html` с фильтрами, просмотром файлов, картой и тёмной темой.
- **Для CI**: `--fail-on error|warning|info|never`, `--min-score`, оценка 0–100, коды выхода 0/1/2.
- **Настройка**: файл `.nginx-conf-doctor.json` (отключение правил, смена уровня, свои директивы сторонних модулей, порог HSTS) и комментарии `# ncd-ignore правило` и `# ncd-disable-file правило` прямо в конфиге.
- **Демо**: интернет-магазин «до» (оценка 0/100, 42 находки) и «после» (100/100).

## Пример вывода

```text
$ nginx-conf-doctor check examples/before
nginx-conf-doctor 1.0.0 — nginx.conf (3 файла, 3 server, контекст main)

conf.d/shop.conf
    29:9   error   alias-traversal  location /static без '/' на конце и alias /var/www/shop/static/ с '/' — запрос /static../ выйдет за пределы каталога
             → Согласуйте слэши: `location /static/ { alias /var/www/static/; }`.
    34:9   warning add-header-inheritance  add_header в этом блоке отменяет наследование заголовков из server (строка 12): потеряются Strict-Transport-Security, X-Content-Type-Options
             → Повторите нужные заголовки в блоке или вынесите их в файл и подключайте через include.
    54:9   error   proxy-ssrf  хост в proxy_pass зависит от данных запроса ($arg_url) — возможен SSRF
             → Выбирайте бэкенд через map с белым списком значений.
…
8 ошибок, 16 предупреждений, 18 замечаний · оценка 0/100
```

```text
$ nginx-conf-doctor match examples/before https://shop.example.com/upload/a.php.jpg --trace
https://shop.example.com/upload/a.php.jpg
  server:   conf.d/shop.conf:12 — server_name shop.example.com (точное имя)
  location: ~ \.php (conf.d/shop.conf:48, совпадение: regex)
  обработчик: fastcgi_pass
    fastcgi_pass: unix:/run/php/php-fpm.sock
  ход выбора:
    · самый длинный префикс: location / (строка 24)
    · regex location ~ ^/v2/ (строка 39) не совпал
    · совпал regex: location ~ \.php (строка 48) — первый по порядку
```

Картинка с расширением `.php.jpg` уходит в PHP-FPM, и правило `regex-location-unanchored` как раз об этом.

## Установка

Нужен Python 3.9+, сторонних зависимостей нет.

```bash
git clone https://github.com/mrsolo743-dot/nginx-conf-doctor.git
cd nginx-conf-doctor
pip install .            # появится команда nginx-conf-doctor
# или без установки:
python -m nginx_conf_doctor --help
```

## Запуск

```bash
nginx-conf-doctor check /etc/nginx/nginx.conf             # весь конфиг с include
nginx-conf-doctor check sites-available/shop.conf         # отдельный сайт (контекст определится сам)
nginx-conf-doctor check nginx/ -f html -o report.html      # интерактивный отчёт
nginx-conf-doctor check nginx/ -f sarif -o nginx.sarif     # для GitHub Code Scanning
nginx-conf-doctor check nginx/ --fail-on warning --min-score 80

nginx-conf-doctor match nginx/ https://site.ru/static/app.js http://10.0.0.5/ --trace
nginx-conf-doctor graph nginx/ -f mermaid > map.mmd
nginx-conf-doctor dump nginx/                              # как nginx -T
nginx-conf-doctor rules                                    # список правил
nginx-conf-doctor explain add-header-inheritance           # подробно о правиле с примерами
nginx-conf-doctor demo ncd-demo                            # демо-конфиги before/after
nginx-conf-doctor init                                     # создать .nginx-conf-doctor.json
```

Коды выхода: `0`: всё хорошо; `1`: есть находки уровня `--fail-on` или оценка ниже `--min-score`; `2`: ошибка запуска (нет файла, плохие настройки, неизвестное правило).

### Настройки `.nginx-conf-doctor.json`

Файл ищется в папке конфига и выше. Пример лежит в [`.nginx-conf-doctor.example.json`](.nginx-conf-doctor.example.json):

```json
{
  "disable": ["worker-processes-fixed"],
  "severity": {"missing-security-headers": "warning"},
  "extra_directives": ["more_set_headers"],
  "hsts_min_age": 31536000,
  "fail_on": "warning",
  "min_score": 80
}
```

Подавить одну находку можно комментарием:

```nginx
autoindex on;   # ncd-ignore autoindex-on
# ncd-ignore proxy-host-header
proxy_set_header Host $http_host;
# ncd-disable-file gzip-disabled
```

### GitHub Actions

```yaml
- run: pip install git+https://github.com/mrsolo743-dot/nginx-conf-doctor.git
- run: nginx-conf-doctor check deploy/nginx -f github --fail-on warning
```

## Правила

| Правило | Уровень | Категория | Описание |
|---|---|---|---|
| `deprecated-directive` | warning | Синтаксис | Устаревшая директива |
| `directive-context` | error | Синтаксис | Директива в недопустимом контексте |
| `duplicate-directive` | error | Синтаксис | Повтор директивы в блоке |
| `include-cycle` | error | Синтаксис | Циклический include |
| `include-not-found` | error | Синтаксис | Файл include не найден |
| `syntax-error` | error | Синтаксис | Синтаксическая ошибка |
| `unknown-directive` | warning | Синтаксис | Неизвестная директива |
| `alias-traversal` | error | Безопасность | Path traversal через alias (off-by-slash) |
| `allow-deny-order` | warning | Безопасность | Недостижимые allow/deny |
| `autoindex-on` | warning | Безопасность | Включён листинг каталогов |
| `client-max-body-unbounded` | warning | Безопасность | Размер тела запроса не ограничен |
| `dotfiles-exposed` | warning | Безопасность | Скрытые файлы (.git, .env) доступны |
| `missing-security-headers` | info | Безопасность | Нет защитных заголовков |
| `php-fastcgi-unsafe` | warning | Безопасность | PHP через FastCGI без проверки файла |
| `regex-location-unanchored` | warning | Безопасность | Regex location без якоря $ |
| `server-tokens` | warning | Безопасность | Версия nginx видна клиентам |
| `stub-status-public` | warning | Безопасность | Статистика nginx открыта всем |
| `hsts-missing` | warning | TLS/HTTPS | Нет HSTS |
| `hsts-no-always` | info | TLS/HTTPS | HSTS без always |
| `hsts-short-max-age` | info | TLS/HTTPS | Короткий max-age у HSTS |
| `http-not-redirected` | info | TLS/HTTPS | HTTP не перенаправляется на HTTPS |
| `listen-http2-deprecated` | info | TLS/HTTPS | Устаревший параметр listen … http2 |
| `ssl-missing-certificate` | error | TLS/HTTPS | HTTPS-сервер без сертификата |
| `ssl-weak-ciphers` | error | TLS/HTTPS | Слабые шифры |
| `ssl-weak-protocols` | error | TLS/HTTPS | Устаревшие версии SSL/TLS |
| `proxy-host-header` | info | Проксирование | Host передаётся как $http_host |
| `proxy-missing-forwarded` | info | Проксирование | Бэкенд не узнает IP клиента |
| `proxy-pass-uri-in-regex` | error | Проксирование | URI в proxy_pass внутри regex location |
| `proxy-pass-variable-no-resolver` | warning | Проксирование | proxy_pass с переменной без resolver |
| `proxy-ssrf` | error | Проксирование | Адрес бэкенда из данных запроса (SSRF) |
| `undefined-upstream` | error | Проксирование | Ссылка на несуществующий upstream |
| `upstream-empty` | error | Проксирование | Пустой upstream |
| `duplicate-default-server` | error | Маршрутизация | Два default_server на одном порту |
| `duplicate-location` | error | Маршрутизация | Повтор location |
| `duplicate-server-name` | warning | Маршрутизация | Конфликт server_name |
| `no-default-server` | info | Маршрутизация | Нет явного default_server |
| `rewrite-to-return` | info | Маршрутизация | rewrite вместо return |
| `root-in-location` | info | Маршрутизация | root только внутри location |
| `add-header-inheritance` | warning | Корректность | add_header теряет заголовки уровнем выше |
| `if-is-evil` | warning | Корректность | Опасные директивы внутри if в location |
| `limit-zone-undefined` | error | Корректность | Лимит ссылается на несуществующую зону |
| `limit-zone-unused` | info | Корректность | Зона лимитов не используется |
| `log-format-undefined` | error | Корректность | Неизвестный формат лога |
| `proxy-header-inheritance` | warning | Корректность | proxy_set_header теряет заголовки уровнем выше |
| `gzip-disabled` | info | Производительность | Сжатие gzip не включено |
| `ssl-session-cache-missing` | info | Производительность | Нет кэша TLS-сессий |
| `upstream-keepalive-http10` | warning | Производительность | keepalive не работает: HTTP/1.0 |
| `upstream-no-keepalive` | info | Производительность | Нет keepalive к бэкенду |
| `worker-connections-low` | info | Производительность | Мало worker_connections |
| `worker-processes-fixed` | info | Производительность | Фиксированное число воркеров |

## Запуск тестов

```bash
pip install -e ".[dev]"
python -m playwright install chromium   # для браузерного теста HTML-отчёта (необязательно)
python -m pytest -q
```

291 тест: лексер, парсер и include, алгоритм выбора location и server, каждое правило на «плохом» и «хорошем» конфиге, конфиг проверки, все форматы отчётов, CLI, демо и HTML-отчёт в настоящем Chromium (без Playwright этот файл пропускается).

## Структура проекта

```text
nginx-conf-doctor/
├── nginx_conf_doctor/
│   ├── lexer.py        # токены с позициями (кавычки, ${var}, комментарии)
│   ├── parser.py       # дерево директив, include, контексты, ncd-ignore, dump
│   ├── locmatch.py     # выбор server/location как в nginx, симулятор URL
│   ├── knowledge.py    # справочник директив, контекстов, слабых шифров
│   ├── findings.py     # модель находки и реестр правил
│   ├── engine.py       # запуск правил, настройки, оценка
│   ├── rules/          # правила: syntax, security, tls, proxy, routing, correctness, performance
│   ├── report/         # text/json/github/sarif/markdown и html.py
│   ├── graph.py        # карта server → location → upstream
│   ├── demo.py         # демо-конфиги before/after
│   └── cli.py          # командная строка
├── tests/              # pytest (+ Playwright для HTML)
├── examples/           # before/ и after/ — демо-магазин
├── docs/               # скриншот и пример HTML-отчёта
├── .github/workflows/ci.yml
├── ИНСТРУКЦИЯ.md       # как проверить и загрузить на GitHub
└── ОБЪЯСНЕНИЕ.md       # как устроен код
```

## Ограничения

- Это статический анализ: переменные, `map` и `if` во время запроса не вычисляются, а сторонние модули известны только по списку `extra_directives`.
- Регулярные выражения PCRE в `match` проверяются через модуль `re` Python. Именованные группы `(?<name>)` переводятся автоматически, а редкие PCRE-конструкции могут не поддерживаться (такой location будет пропущен с пояснением в `--trace`).
- Окончательную проверку перед перезагрузкой всё равно делает `nginx -t`.

## Лицензия

MIT, см. [LICENSE](LICENSE).
