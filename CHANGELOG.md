# Changelog

## [1.0.0] — 2026-12-13

Первый релиз.

- Парсер конфигурации nginx с номерами строк, include с масками, поиском циклов и переносом `/etc/nginx/…` на папку конфига.
- 50 правил в 7 категориях (синтаксис, безопасность, TLS, проксирование, маршрутизация, корректность, производительность).
- Симулятор `match`: выбор server и location по алгоритму nginx, путь к файлу, URI для бэкенда, ход выбора.
- `graph` (Mermaid/DOT/JSON), `dump` (как `nginx -T`), `rules`, `explain`, `demo`, `init`.
- Отчёты text/JSON/GitHub/SARIF/Markdown/интерактивный HTML; `--fail-on`, `--min-score`, оценка 0–100.
- Настройки `.nginx-conf-doctor.json`, комментарии `# ncd-ignore` и `# ncd-disable-file`.
