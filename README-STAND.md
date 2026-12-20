# Стенд лабораторной работы БРПО: VAmPI (П2)

Локальный стенд на базе уязвимого REST API приложения **VAmPI** (Python, Flask, Connexion, SQLAlchemy, PyJWT, SQLite) для выполнения модулей 1-6 сводной лабораторной работы по дисциплине «Безопасная разработка программного обеспечения» (БРПО).

## 1. Исходный проект (фиксированная версия)

- **Приложение:** П2 - VAmPI (Python, Flask, REST API, JWT)
- **Исходный репозиторий:** https://github.com/erev0s/VAmPI
- **Зафиксированный хеш коммита:** `9d79f9dc3cdab2ed27028d52586bf2368cff3aa6` (ветка `master`, от 09.12.2026)
- **Импорт:** исходники перенесены первым коммитом без истории исходного репозитория.

## 2. Зафиксированные версии окружения и инструментов

Тег `latest` не используется ни в одном образе и конфигурации.

| Компонент / инструмент | Зафиксированная версия / образ | Назначение |
| --- | --- | --- |
| ОС хоста | macOS (Apple Silicon `arm64`, 16 ГБ ОЗУ, 10 ядер) | Рабочая станция |
| Среда контейнеризации | Colima `0.10.3` (4 CPU, 8 ГБ ОЗУ, 30 ГБ диск, VZ + Rosetta) | Локальный Docker-движок |
| Docker CLI / Engine | CLI `29.10.2`, Server `29.5.2`, Docker Compose `v5.8.1` | Сборка и запуск контейнеров |
| Базовый образ приложения | `python:3.11.11-alpine3.21` (`sha256:d5e2fc72296647869f5eeb09e7741088a1841195059de842b05b94cb9d3771bb`) | Сборка и запуск VAmPI |
| Образ стенда | `brpo-vampi:1.0.0` | Контейнеры `vampi-vulnerable` и `vampi-secure` |
| Trivy (SBOM, модуль 2 и 6) | `aquasec/trivy:0.58.2` | Генерация CycloneDX SBOM для кода и образа |
| Dependency-Track (модуль 2) | API `dependencytrack/apiserver:4.12.3`, UI `dependencytrack/frontend:4.12.3`, PostgreSQL `postgres:16.6-alpine` | Анализ SBOM и уязвимостей компонентов |
| Semgrep (модуль 3 и 6) | `semgrep/semgrep:1.102.0` (`--metrics=off`) | Статический анализ (SAST) и taint-правила |
| Gitleaks (модуль 5 и 6) | `ghcr.io/gitleaks/gitleaks:v8.22.1` | Поиск секретов в pre-commit, истории Git и CI |
| pre-commit (модуль 5) | `4.7.0` (хук `gitleaks` ревизии `v8.22.1`) | Локальный перехват секретов до коммита |
| CI/CD раннер (модуль 6) | GitHub Actions self-hosted runner (macOS `arm64`) | Выполнение `.github/workflows/devsecops.yml` |

## 3. Порты стенда

| Сервис Compose | Контейнер | Порт на хосте | Порт в контейнере | Назначение |
| --- | --- | --- | --- | --- |
| `vampi-vulnerable` | `vampi-vulnerable` | `5002` | `5000` | Основной уязвимый стенд (`vulnerable=1`), REST API + Swagger UI (`http://localhost:5002/ui/`) |
| `vampi-secure` | `vampi-secure` | `5001` | `5000` | Контрольный стенд (`vulnerable=0`) для сверки штатного поведения API |

## 4. Переменные окружения

Перед запуском (после модуля 5) скопируйте шаблон `.env.example` в `.env` (файл `.env` исключен из Git через `.gitignore`) и задайте значения:

| Переменная | Обязательность | Описание |
| --- | --- | --- |
| `vulnerable` | да (в Compose) | `1` - уязвимый режим, `0` - защищенный режим |
| `tokentimetolive` | да (в Compose) | Время жизни JWT-токена в секундах (в стенде `3600`) |
| `port` | опционально | Порт приложения внутри контейнера (по умолчанию `5000`) |
| `SECRET_KEY` | да (после модуля 5) | Секретный ключ подписи JWT (HS256), вынесен из `config.py` в `.env` |
| `BRPO_SERVICE_TOKEN` | опционально | Служебный токен приложения, вынесенный из кода в переменную окружения |

## 5. Запуск стенда с нуля

```bash
# 1. Клонировать репозиторий и перейти в каталог
git clone <URL_репозитория> brpo-vampi-lab
cd brpo-vampi-lab

# 2. (Опционально, после модуля 5) Создать локальный файл переменных .env
cp .env.example .env

# 3. Собрать образ и запустить стенд через Docker Compose
docker compose up -d --build

# 4. Проверить статус контейнеров и потребление памяти
docker compose ps
docker stats --no-stream

# 5. Инициализировать тестовую базу данных SQLite
curl -s http://127.0.0.1:5002/createdb
curl -s http://127.0.0.1:5001/createdb

# 6. Проверить ответ API и открыть Swagger UI
curl -s http://127.0.0.1:5002/
# В браузере: http://localhost:5002/ui/
```

## 6. Остановка стенда

```bash
docker compose down
```

> Проверено: файл `.env` исключен из Git, а `pre-commit` с `gitleaks v8.22.1` блокирует случайные секреты до коммита.
