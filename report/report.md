# ОТЧЕТ ПО ЛАБОРАТОРНОЙ РАБОТЕ

по дисциплине «Безопасная разработка программного обеспечения» (БРПО)

**Комплексный анализ защищенности, устранение уязвимостей и построение DevSecOps CI-конвейера на базе веб-приложения VAmPI (П2)**

Модули 1-6: поверхность атаки и DFD, SBOM и Dependency-Track, SAST Semgrep с собственным taint-правилом, анализ и устранение уязвимостей, управление секретами (pre-commit + Gitleaks), автоматизированный CI-конвейер GitHub Actions с self-hosted раннером

**Выполнил:** магистрант 2 курса, группа М09КИИ-25, Двойневский Владислав Вадимович

**Проверил:** Карапетьянц Марк

**Репозиторий проекта:** https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab

Федеральная территория «Сириус», 2026

---

## Содержание

- 1. Модуль 1. Стенд и поверхность атаки
  - 1.1. Состав системы и фактическое потребление памяти
  - 1.2. Сетевые точки доступа
  - 1.3. Точки входа приложения
  - 1.4. Данные, роли пользователей и секреты
  - 1.5. Границы доверия и диаграмма потоков данных (DFD уровня 1)
- 2. Модуль 2. Компоненты, SBOM и Dependency-Track
  - 2.1. Сравнение SBOM кода и SBOM образа (таблица А.4)
  - 2.2. Реестр 10 наиболее опасных уязвимостей и приоритизация (таблица А.1)
- 3. Модуль 3. Статический анализ (SAST)
  - 3.1. Подбор локального набора из 20 правил semgrep-rules
  - 3.2. Собственное taint-правило, тесты и анализ пропуска (FN) стандартных правил
  - 3.3. Прогон «до настройки» и триаж находок (таблица А.2)
  - 3.4. Настройка Semgrep, сравнение «до/после» (таблица А.3) и проверка после исправления
- 4. Модуль 4. Анализ, устранение и верификация уязвимостей
  - 4.1. Уязвимость 1: SQL-инъекция в User.get_user (OWASP A05:2025, CWE-89)
  - 4.2. Уязвимость 2: BOLA в update_password (OWASP A01:2025, CWE-639)
  - 4.3. Проверка корректного отказа после исправления и укрепление контейнера
- 5. Модуль 5. Управление секретами (pre-commit и Gitleaks)
  - 5.1. Собственные правила в .gitleaks.toml
  - 5.2. Демонстрация жизненного цикла pre-commit
  - 5.3. Аудит истории Git (gitleaks dir против gitleaks git) и политика .gitleaksignore
  - 5.4. Классификация существующих секретов и вынос SECRET_KEY в .env
- 6. Модуль 6. Конвейер CI (GitHub Actions и self-hosted runner)
  - 6.1. Архитектура конвейера и правила этапа контроля (quality-gate)
  - 6.2. Прогон 1: успешное выполнение на исправленном коде (ветка main)
  - 6.3. Прогон 2: остановка конвейера при обходе pre-commit флагом --no-verify
- 7. Ссылка на репозиторий и использованные источники


## 1. Модуль 1. Стенд и поверхность атаки

В качестве объекта исследования выбран проект П2 - VAmPI (Vulnerable API, стек Python, Flask, Connexion, SQLAlchemy, PyJWT, SQLite). Исходный код взят из репозитория https://github.com/erev0s/VAmPI на зафиксированном коммите 9d79f9dc3cdab2ed27028d52586bf2368cff3aa6 и импортирован в GitHub-репозиторий https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab без переноса исходной истории Git (на период работы локального self-hosted раннера репозиторий был закрытым согласно разделу 3.2, после отключения раннера переведен в публичный доступ для проверки). Все инструменты, контейнеры и проверки разворачивались и выполнялись строго локально на рабочей станции macOS Apple Silicon (16 ГБ ОЗУ, 10 ядер) под управлением Colima 0.10.3 (4 CPU, 8 ГБ ОЗУ, 30 ГБ диск), Docker Engine 29.5.2 и Docker Compose v5.8.1. Тег latest не использовался ни в одном образе и ни в одной конфигурации; телеметрия сканеров отключена.

В соответствии с разделом 3.2 задания история коммитов формировалась последовательно: первым коммитом 37234e0 добавлены исходники VAmPI, вторым коммитом c6fd72a (до настройки pre-commit) в config.py внесен синтетический служебный токен формата brpo_<32 hex>, третьим коммитом 86133ec токен удален из кода и заменен чтением переменной окружения BRPO_SERVICE_TOKEN, четвертым коммитом 68dc668 зафиксирован базовый образ python:3.11.11-alpine3.21, добавлены docker-compose.yml и инструкция воспроизведения стенда README-STAND.md. Последующие модули 2-6 оформлены отдельными логическими коммитами (см. рисунок 1).

![История коммитов репозитория brpo-vampi-lab (git log --oneline)](images/m1_git_log.png)

_Рисунок 1 - История коммитов репозитория brpo-vampi-lab (git log --oneline)_


### 1.1. Состав системы и фактическое потребление памяти

Стенд разворачивается файлом docker-compose.yml и состоит из двух изолированных контейнеров на базе собранного образа brpo-vampi:1.0.0: основного уязвимого экземпляра vampi-vulnerable (vulnerable=1, порт хоста 5002) и контрольного экземпляра vampi-secure (vulnerable=0, порт хоста 5001) для сверки штатного поведения API. Базовый образ python:3.11.11-alpine3.21 зафиксирован по точному криптографическому дайджесту. База данных SQLite хранится внутри файловой системы каждого контейнера по пути /vampi/database/database.db, отдельный контейнер СУБД не требуется. Состав стенда и замеры потребления памяти (docker stats --no-stream) сведены в таблице 1 и подтверждены на рисунках 2 и 3.

**Таблица 1 - Состав системы стенда VAmPI и измеренное потребление памяти**

| Контейнер | Образ и дайджест | Версии | Назначение | ОЗУ (факт) |
| --- | --- | --- | --- | --- |
| vampi-vulnerable | brpo-vampi:1.0.0 (базовый python:3.11.11-alpine3.21@sha256:d5e2fc72296647869f5eeb09e7741088a1841195059de842b05b94cb9d3771bb) | VAmPI 9d79f9dc, Python 3.11.11, Flask 2.2.2, Connexion 2.14.2, SQLAlchemy 2.0.2, PyJWT 2.6.0 | Основной уязвимый стенд REST API + Swagger UI (vulnerable=1, tokentimetolive=3600), локальная БД SQLite | 98.11 MiB (1.24% от 7.738 GiB) |
| vampi-secure | brpo-vampi:1.0.0 (базовый python:3.11.11-alpine3.21@sha256:d5e2fc72296647869f5eeb09e7741088a1841195059de842b05b94cb9d3771bb) | VAmPI 9d79f9dc, Python 3.11.11, Flask 2.2.2, Connexion 2.14.2, SQLAlchemy 2.0.2, PyJWT 2.6.0 | Контрольный защищенный стенд REST API (vulnerable=0, tokentimetolive=3600) для сравнения поведения | 97.68 MiB (1.23% от 7.738 GiB) |
| Итого стенд приложения | Среда выполнения: Colima 0.10.3 (4 CPU, 8 ГБ RAM, VZ) | Docker Engine 29.5.2, Compose v5.8.1 | Два контейнера приложения (встроенная БД SQLite без сетевого сокета) | 195.79 MiB (~0.19 GiB) |

![Интерфейс Swagger UI работающего стенда VAmPI по адресу http://localhost:5002/ui/](images/m1_app_swagger.png)

_Рисунок 2 - Интерфейс Swagger UI работающего стенда VAmPI по адресу http://localhost:5002/ui/_

![Статус контейнеров стенда (docker compose ps) и фактическое потребление памяти (docker stats --no-stream)](images/m1_docker_ps_stats.png)

_Рисунок 3 - Статус контейнеров стенда (docker compose ps) и фактическое потребление памяти (docker stats --no-stream)_


### 1.2. Сетевые точки доступа

Для выявления расхождений между декларативной конфигурацией и реальным сетевым состоянием выполнено сравнение портов из docker-compose.yml с прослушиваемыми сокетами на хосте (lsof -iTCP -sTCP:LISTEN -P -n) и внутри контейнера (netstat -tlnp). Результаты представлены в таблице 2 и на рисунке 4.

**Таблица 2 - Сравнение объявленных и реально прослушиваемых сетевых портов стенда**

| Сервис | В Compose | На хосте (lsof) | В контейнере (netstat) | Расхождения и замечания |
| --- | --- | --- | --- | --- |
| vampi-vulnerable | 5002:5000 | TCP *:5002 (colima-ssh / Docker proxy) | 0.0.0.0:5000 (PID 1 python app.py) | Запись "5002:5000" без префикса 127.0.0.1 публикует порт на всех сетевых интерфейсах хоста (*:5002). В локальной сети стенд доступен извне; для защиты следует явно указывать "127.0.0.1:5002:5000". |
| vampi-secure | 5001:5000 | TCP *:5001 (colima-ssh / Docker proxy) | 0.0.0.0:5000 (PID 1 python app.py) | Аналогичное расширенное связывание на все интерфейсы хоста (*:5001). Рекомендуется ограничить публикацию до 127.0.0.1:5001:5000. |
| Внутренний DNS Docker | Не объявлен | Не опубликован | 127.0.0.11:43861 (loopback контейнера) | Служебный embedded DNS Docker Engine; доступен только внутри сетевого пространства имен контейнера, наружу не экспонируется. |
| СУБД SQLite | Не объявлен | Отсутствует | Отсутствует (файловая БД /vampi/database/database.db) | Сетевой порт БД отсутствует; риск прямого сетевого доступа к СУБД снят, но остается доступ через ФС контейнера. |

![Проверка прослушиваемых портов на хосте (lsof) и внутри контейнера vampi-vulnerable (netstat -tlnp)](images/m1_ports.png)

_Рисунок 4 - Проверка прослушиваемых портов на хосте (lsof) и внутри контейнера vampi-vulnerable (netstat -tlnp)_


### 1.3. Точки входа приложения

По спецификации OpenAPI (openapi_specs/openapi3.yml), исходному коду обработчиков (api_views/main.py, api_views/users.py, api_views/books.py) и проверке в браузере инвентаризированы все 15 точек входа VAmPI (14 маршрутов REST API и веб-интерфейс документации Swagger UI). Полный перечень приведен в таблице 3.

**Таблица 3 - Точки входа (Entry Points) приложения VAmPI**

| № | Метод | Путь | Аутентификация | Принимаемые данные | Способ обнаружения |
| --- | --- | --- | --- | --- | --- |
| 1 | GET | / | Нет | Нет (возвращает статус и ссылку на /ui/) | openapi3.yml, api_views/main.py |
| 2 | GET | /ui/ | Нет | HTTP-запросы к интерактивной документации Swagger UI | Браузер, config.py (Connexion) |
| 3 | GET | /createdb | Нет | Нет (пересоздает таблицы и заполняет БД тестовыми данными) | openapi3.yml, api_views/main.py |
| 4 | GET | /users/v1 | Нет | Нет (список всех пользователей: username, email) | openapi3.yml, api_views/users.py |
| 5 | GET | /users/v1/_debug | Нет | Нет (отладочный дамп всех полей пользователей, включая пароли и флаг admin) | openapi3.yml, api_views/users.py |
| 6 | POST | /users/v1/register | Нет | JSON: username, password, email (в уязвимом режиме также принимает admin - Mass Assignment) | openapi3.yml, api_views/users.py |
| 7 | POST | /users/v1/login | Нет | JSON: username, password; возвращает JWT Bearer (HS256) | openapi3.yml, api_views/users.py |
| 8 | GET | /me | Да (JWT Bearer) | Заголовок Authorization: Bearer <JWT> | openapi3.yml, api_views/users.py |
| 9 | GET | /users/v1/{username} | Нет | Параметр пути username (в уязвимом режиме подставляется напрямую в SQL) | openapi3.yml, models/user_model.py |
| 10 | DELETE | /users/v1/{username} | Да (JWT Admin) | Параметр пути username, заголовок Authorization: Bearer <JWT> | openapi3.yml, api_views/users.py |
| 11 | PUT | /users/v1/{username}/email | Да (JWT Bearer) | Параметр пути username, JSON: email, заголовок Authorization | openapi3.yml, api_views/users.py |
| 12 | PUT | /users/v1/{username}/password | Да (JWT Bearer) | Параметр пути username, JSON: password, заголовок Authorization (до фикса уязвима к BOLA) | openapi3.yml, api_views/users.py |
| 13 | GET | /books/v1 | Нет | Нет (список названий книг и владельцев) | openapi3.yml, api_views/books.py |
| 14 | POST | /books/v1 | Да (JWT Bearer) | JSON: book_title, secret; заголовок Authorization | openapi3.yml, api_views/books.py |
| 15 | GET | /books/v1/{book_title} | Да (JWT Bearer) | Параметр пути book_title, заголовок Authorization (до фикса возможен доступ к чужому secret) | openapi3.yml, api_views/books.py |


### 1.4. Данные, роли пользователей и секреты

Классификация обрабатываемых активов, ролевой модели и используемых секретов (без раскрытия значений секретов) представлена в таблице 4. Наличие паролей в открытом виде в SQLite и открытого маршрута /users/v1/_debug делает компрометацию базы или неавторизованный доступ критически опасными.

**Таблица 4 - Данные, роли пользователей и секреты приложения VAmPI**

| Категория | Сущность / элемент | Хранение / расположение | Особенности и риски |
| --- | --- | --- | --- |
| Данные БД | Таблица users (id, username, password, email, admin) | /vampi/database/database.db (SQLite внутри контейнера) | Пароли хранятся в открытом виде (plaintext, без хеширования и соли); уязвимы при SQLi и через /_debug |
| Данные БД | Таблица books (id, book_title, secret_content, user_id) | /vampi/database/database.db (SQLite внутри контейнера) | Содержит приватное поле secret_content, связанное с владельцем записи |
| Роль 1 | Анонимный пользователь (Anonymous) | Без токена Authorization | Имеет доступ к /, /ui/, /createdb, /users/v1, /users/v1/_debug, /users/v1/{username}, /books/v1, регистрации и входу |
| Роль 2 | Авторизованный пользователь (Regular User, admin=False) | JWT Bearer (claim sub = username, алгоритм HS256) | Доступ к /me, изменению email/пароля, созданию и чтению книг; не должен модифицировать чужие учетные записи |
| Роль 3 | Администратор (Admin, admin=True) | Флаг users.admin в SQLite, проверяется по sub из JWT | Дополнительно имеет право удаления пользователей через DELETE /users/v1/{username} |
| Секрет 1 | Ключ подписи JWT (SECRET_KEY) | Исходно захардкожен в config.py:13; в модуле 5 вынесен в локальный .env (вне Git) и передается через env_file | Значение не приводится; компрометация позволяет подделать JWT для любого пользователя, включая admin |
| Секрет 2 | Служебный токен приложения (BRPO_SERVICE_TOKEN) | В коммите c6fd72a помещен в config.py:14, в коммите 86133ec переведен на чтение из переменной окружения | Значение не приводится; остался в истории Git (используется для демонстрации аудита истории в модуле 5) |
| Секрет 3 | Учетные данные тестовых пользователей | models/user_model.py:95-97 (инициализация /createdb) | Тестовые фикстуры стенда; в боевой системе недопустимы |


### 1.5. Границы доверия и диаграмма потоков данных (DFD уровня 1)

В системе выделены 4 основные границы доверия (TB1-TB4), пересечение которых требует обязательных защитных механизмов (таблица 5). Архитектура потоков данных представлена на DFD уровня 1 в нотации Йордана - Де Марко (лекция 8) на рисунке 5.

**Таблица 5 - Границы доверия стенда VAmPI и требуемые защитные меры**

| Граница | Зоны по обе стороны | Передаваемые данные | Требуемые защитные меры |
| --- | --- | --- | --- |
| TB1 | Клиент / браузер (недоверенная зона) <-> Сетевой стек хоста и проброс портов Docker | Внешние HTTP-запросы, JSON-тела, заголовки Authorization, HTTP-ответы API и Swagger UI | Привязка портов стенда строго к 127.0.0.1, терминация TLS (HTTPS) в промышленной среде, ограничение частоты запросов (rate limiting), отключение /_debug и /createdb в проде |
| TB2 | HTTP/OpenAPI слой (Connexion / Flask) <-> Бизнес-логика (api_views/*, token_validator) | Параметры маршрутов ({username}, {book_title}), JSON-пейлоады, JWT Bearer-токены | Строгая валидация схем OpenAPI, проверка криптографической подписи и срока действия JWT, серверная проверка владения объектом (resp["sub"] == username), запрет Mass Assignment |
| TB3 | Логика приложения и ORM (SQLAlchemy) <-> Хранилище данных (SQLite database.db) | SQL-запросы чтения/записи таблиц users и books, возвращаемые кортежи данных | Параметризованные SQL-запросы или безопасные вызовы ORM (исключение конкатенации строк), хеширование паролей (Argon2/bcrypt), разграничение прав доступа к файлу БД |
| TB4 | Контейнер vampi-* <-> Операционная система хоста и Docker Engine (Colima) | Системные вызовы ядра Linux, переменные окружения (SECRET_KEY), файловая система образа | Запуск процесса контейнера от непривилегированного пользователя (USER vampi, uid=1000), запрет хранения секретов в образе, передача секретов через .env / защищенное хранилище, минимизация пакетов ОС |

![Диаграмма потоков данных (DFD уровня 1) системы VAmPI с границами доверия TB1-TB4](images/dfd_level1_vampi.png)

_Рисунок 5 - Диаграмма потоков данных (DFD уровня 1) системы VAmPI с границами доверия TB1-TB4_


## 2. Модуль 2. Компоненты, SBOM и Dependency-Track

Для анализа состава программного обеспечения (SCA) сгенерированы два перечня компонентов (SBOM) в стандарте CycloneDX 1.6 с помощью локального контейнерного сканера aquasec/trivy:0.58.2 (дайджест sha256:665030f4d33a82c1e8d9d5e0453365842236723c1ee5cc3becca698268e66a56) с отключенной телеметрией (TRIVY_DISABLE_TELEMETRY=true):

- artifacts/sbom-fs.cdx.json - SBOM исходного кода репозитория (режим trivy fs --format cyclonedx), зафиксировал 8 компонентов (корневой проект и 7 прямых зависимостей из requirements.txt);
- artifacts/sbom-image.cdx.json - SBOM собранного Docker-образа brpo-vampi:1.0.0 (режим trivy image --skip-files "**/auditwheel.cdx.json" --format cyclonedx), зафиксировал 66 компонентов. Флаг --skip-files исключил дублирующий встроенный метафайл колеса greenlet-3.5.6.dist-info/sboms/auditwheel.cdx.json, вызывавший ошибку строгой валидации схемы CycloneDX в Dependency-Track.

Локально через Docker Compose развернут OWASP Dependency-Track версии 4.12.3 (dependencytrack/apiserver:4.12.3, dependencytrack/frontend:4.12.3, postgres:16.6-alpine). Измеренное потребление памяти в работе составило 2.86 GiB (apiserver 2.628 GiB, postgres 233.6 MiB, frontend 4.6 MiB). Для анализа активирован источник Google OSV (экосистемы PyPI и Alpine), созданы два проекта - VAmPI-Code и VAmPI-Image, в которые загружены соответствующие SBOM (рисунки 6 и 7). После выгрузки результатов контейнеры Dependency-Track остановлены для экономии ОЗУ.

![Проекты VAmPI-Code и VAmPI-Image в локальном интерфейсе OWASP Dependency-Track 4.12.3](images/m2_dtrack_projects.png)

_Рисунок 6 - Проекты VAmPI-Code и VAmPI-Image в локальном интерфейсе OWASP Dependency-Track 4.12.3_

![Выявленные уязвимости проекта VAmPI-Image в OWASP Dependency-Track 4.12.3](images/m2_dtrack_image_vulns.png)

_Рисунок 7 - Выявленные уязвимости проекта VAmPI-Image в OWASP Dependency-Track 4.12.3_


### 2.1. Сравнение SBOM кода и SBOM образа (таблица А.4)

Сводное сравнение результатов анализа двух проектов в Dependency-Track приведено в таблице А.4. Помимо уровней Critical, High, Medium и Low в выводе Google OSV присутствуют записи без присвоенной оценки CVSS (Unassigned): 1 в проекте кода и 12 в проекте образа, они включены в общее число уязвимостей.

**Таблица А.4 - Сравнение результатов Dependency-Track для двух SBOM**

| Показатель | SBOM кода (VAmPI-Code) | SBOM образа (VAmPI-Image) |
| --- | --- | --- |
| Компонентов всего | 8 | 66 |
| Уязвимостей всего | 30 | 82 |
| Critical | 2 | 2 |
| High | 12 | 28 |
| Medium | 12 | 32 |
| Low | 3 | 8 |
| Unassigned (без оценки CVSS в OSV) | 1 | 12 |
| Интегральный Risk Score (Dependency-Track) | 124 | 324 |
| Уязвимости, которых нет в другом SBOM | 0 | 52 |

Разница между двумя SBOM составляет 58 дополнительных компонентов (66 против 8) и 52 дополнительные уязвимости (82 против 30), обнаруженные исключительно в образе:

- Только в SBOM образа (58 компонентов, 52 уязвимости): во-первых, слой операционной системы базового образа python:3.11.11-alpine3.21 добавил 1 компонент ОС (Alpine 3.21.3) и 37 системных APK-пакетов, которые принесли 15 уязвимостей ОС (в пакетах busybox 1.37.0-r12, musl 1.2.5-r9 и zlib 1.3.1-r2). Во-вторых, при сборке pip install в образе развернуты все 28 Python-пакетов (7 прямых + 18 транзитивных runtime-зависимостей + 3 инструмента сборки pip 24.0, setuptools 65.5.1, wheel 0.45.1), тогда как файл requirements.txt содержит только 7 прямых строк. Эти 21 дополнительный Python-пакет принесли 37 уязвимостей (в основном в транзитивном Werkzeug 2.2.3 и системных инструментах pip, setuptools, wheel).
- Только в SBOM кода (0 компонентов, 0 уязвимостей): в исходном репозитории VAmPI отсутствуют отдельные dev-манифесты (requirements-dev.txt, pyproject.toml с группами test/lint), поэтому все 7 прямых зависимостей из requirements.txt полностью вошли и в собранный образ.
- Ключевой практический вывод: анализ только манифеста requirements.txt скрывает 63.4% всех уязвимостей готового контейнера (52 из 82), включая уязвимости в транзитивном WSGI-сервере Werkzeug (цепочка connexion==2.14.2 -> Werkzeug==2.2.3 и Flask==2.2.2 -> Werkzeug==2.2.3) и в базовой библиотеке musl libc.


### 2.2. Реестр 10 наиболее опасных уязвимостей и приоритизация (таблица А.1)

Из 82 выявленных записей отобраны 10 наиболее критичных уязвимостей (4 в прямых зависимостях приложения и 6 в транзитивных Python-пакетах и пакетах ОС базового образа). Каждый идентификатор CVE/GHSA, версия исправления и балл CVSS проверены напрямую в первоисточниках (GitHub Advisory Database, OSV и NVD), вероятности эксплуатации EPSS получены через API FIRST (https://api.first.org/data/v1/epss), наличие в каталоге CISA KEV проверено по актуальной выгрузке каталога (версия от 18.12.2026). Пути транзитивных зависимостей извлечены из метаданных установленных пакетов в контейнере (importlib.metadata).

К реестру применена заданная политика приоритизации: KEV - закрытие за 24 часа; CVSS >= 9.0 и EPSS >= 0.5 - за 72 часа; CVSS >= 7.0 в прямой зависимости - в течение спринта; остальные - в бэклог. Ни одна из 10 записей не входит в CISA KEV и не достигает порога EPSS >= 0.5 (максимальный EPSS 0.03397 у Werkzeug CVE-2024-34069), поэтому 4 уязвимости в прямых зависимостях PyJWT и Flask отнесены к сроку «в течение спринта», а 6 транзитивных и системных уязвимостей - в «бэклог» (таблица А.1).

**Таблица А.1 - Реестр 10 наиболее опасных уязвимостей компонентов VAmPI (с проверкой по первоисточникам)**

| № | Идентификатор (CVE / GHSA) | Компонент и версия | Испр. в | Где | Прямая / транзитивная | CVSS | EPSS | KEV | Срок по политике | Первоисточник |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | CVE-2026-102268 / GHSA-ffc3-869f-jxw9 | PyJWT==2.6.0 | 2.14.0 | код, образ | прямая (requirements.txt) | 9.1 (v3.1) | 0.00266 | Нет | в течение спринта | https://github.com/advisories/GHSA-ffc3-869f-jxw9 |
| 2 | CVE-2023-30861 / GHSA-m2qf-hxjv-5gpq | Flask==2.2.2 | 2.3.2 | код, образ | прямая (requirements.txt) | 7.5 (v3.1) | 0.01250 | Нет | в течение спринта | https://github.com/advisories/GHSA-m2qf-hxjv-5gpq |
| 3 | CVE-2026-32597 / GHSA-752w-5fwx-jx9f | PyJWT==2.6.0 | 2.12.0 | код, образ | прямая (requirements.txt) | 7.5 (v3.1) | 0.00294 | Нет | в течение спринта | https://github.com/advisories/GHSA-752w-5fwx-jx9f |
| 4 | CVE-2026-102271 / GHSA-p4g4-x82p-q773 | PyJWT==2.6.0 | 2.14.0 | код, образ | прямая (requirements.txt) | 7.4 (v3.1) | 0.00215 | Нет | в течение спринта | https://github.com/advisories/GHSA-p4g4-x82p-q773 |
| 5 | CVE-2024-6345 / GHSA-cx63-2mw6-8hw5 | setuptools==65.5.1 | 70.0.0 | образ | транзитивная (образ python:3.11.11-alpine3.21) | 8.8 (v3.1) | 0.01978 | Нет | бэклог | https://github.com/advisories/GHSA-cx63-2mw6-8hw5 |
| 6 | CVE-2026-40200 / ALPINE-CVE-2026-40200 | musl==1.2.5-r9 | 1.2.5-r11 | образ | ОС-пакет (alpine 3.21.3) | 8.1 (v3.1) | 0.00182 | Нет | бэклог | https://osv.dev/vulnerability/ALPINE-CVE-2026-40200 |
| 7 | CVE-2026-8643 / GHSA-wf93-45jw-7689 | pip==24.0 | 26.1.2 | образ | транзитивная (образ python:3.11.11-alpine3.21) | 8.0 (v3.1) | 0.00320 | Нет | бэклог | https://github.com/advisories/GHSA-wf93-45jw-7689 |
| 8 | CVE-2026-22184 / ALPINE-CVE-2026-22184 | zlib==1.3.1-r2 | 1.3.2-r0 | образ | ОС-пакет (alpine 3.21.3) | 7.8 (v3.1) | 0.00442 | Нет | бэклог | https://osv.dev/vulnerability/ALPINE-CVE-2026-22184 |
| 9 | CVE-2025-47273 / GHSA-5rjg-fvgr-3xxf | setuptools==65.5.1 | 78.1.1 | образ | транзитивная (образ python:3.11.11-alpine3.21) | 7.7 (v4.0) | 0.01620 | Нет | бэклог | https://github.com/advisories/GHSA-5rjg-fvgr-3xxf |
| 10 | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | Werkzeug==2.2.3 | 3.0.3 | образ | транзитивная (connexion==2.14.2 -> Werkzeug; Flask==2.2.2 -> Werkzeug) | 7.5 (v3.1) | 0.03397 | Нет | бэклог | https://github.com/advisories/GHSA-2g68-c3qc-8985 |


## 3. Модуль 3. Статический анализ (SAST)

Статический анализ исходного кода выполнен локально в контейнере semgrep/semgrep:1.102.0 (дайджест sha256:cef085245254d15c66d96be413c730f0b458823a1d0c39afbc12f705b664ce8f) с параметрами --metrics=off (полный отказ от облака и телеметрии) и --no-rewrite-rule-ids (сохранение коротких идентификаторов правил для однозначного сопоставления в отчетах и аннотациях nosemgrep).


### 3.1. Подбор локального набора из 20 правил semgrep-rules

Из официального репозитория semgrep/semgrep-rules (зафиксированный коммит bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3) отобраны 20 правил по трем направлениям: 5 правил языка Python (semgrep/rules/language/), 7 правил по классам уязвимостей OWASP/CWE (semgrep/rules/owasp/) и 8 правил под стек Flask/Docker (semgrep/rules/stack/). Перечень правил с точными ссылками на источники приведен в таблице 6.

**Таблица 6 - Локальный набор из 20 правил Semgrep (источник: semgrep/semgrep-rules@bcee624f)**

| № | Категория | Локальный файл правила | Источник (github.com/semgrep/semgrep-rules/blob/bcee624f.../) |
| --- | --- | --- | --- |
| 1 | language | semgrep/rules/language/eval-detected.yaml | .../python/lang/security/audit/eval-detected.yaml |
| 2 | language | semgrep/rules/language/exec-detected.yaml | .../python/lang/security/audit/exec-detected.yaml |
| 3 | language | semgrep/rules/language/dangerous-subprocess-use-audit.yaml | .../python/lang/security/audit/dangerous-subprocess-use-audit.yaml |
| 4 | language | semgrep/rules/language/formatted-sql-query.yaml | .../python/lang/security/audit/formatted-sql-query.yaml |
| 5 | language | semgrep/rules/language/bind.yaml | .../python/lang/security/audit/network/bind.yaml |
| 6 | owasp | semgrep/rules/owasp/sqlalchemy-execute-raw-query.yaml | .../python/sqlalchemy/security/sqlalchemy-execute-raw-query.yaml |
| 7 | owasp | semgrep/rules/owasp/jwt-exposed-data.yaml | .../python/jwt/security/audit/jwt-exposed-data.yaml |
| 8 | owasp | semgrep/rules/owasp/directly-returned-format-string.yaml | .../python/flask/security/audit/directly-returned-format-string.yaml |
| 9 | owasp | semgrep/rules/owasp/open-redirect.yaml | .../python/flask/security/open-redirect.yaml |
| 10 | owasp | semgrep/rules/owasp/insecure-deserialization.yaml | .../python/flask/security/insecure-deserialization.yaml |
| 11 | owasp | semgrep/rules/owasp/detected-jwt-token.yaml | .../generic/secrets/security/detected-jwt-token.yaml |
| 12 | owasp | semgrep/rules/owasp/jwt.yaml | .../generic/secrets/gitleaks/jwt.yaml |
| 13 | stack | semgrep/rules/stack/debug-enabled.yaml | .../python/flask/security/audit/debug-enabled.yaml |
| 14 | stack | semgrep/rules/stack/app-run-param-config.yaml | .../python/flask/security/audit/app-run-param-config.yaml |
| 15 | stack | semgrep/rules/stack/hardcoded-config.yaml | .../python/flask/security/audit/hardcoded-config.yaml |
| 16 | stack | semgrep/rules/stack/flask-api-method-string-format.yaml | .../python/flask/security/flask-api-method-string-format.yaml |
| 17 | stack | semgrep/rules/stack/missing-user.yaml | .../dockerfile/security/missing-user.yaml |
| 18 | stack | semgrep/rules/stack/missing-user-entrypoint.yaml | .../dockerfile/security/missing-user-entrypoint.yaml |
| 19 | stack | semgrep/rules/stack/missing-apk-no-cache.yaml | .../dockerfile/best-practice/missing-apk-no-cache.yaml |
| 20 | stack | semgrep/rules/stack/dockerfile-source-not-pinned.yaml | .../dockerfile/audit/dockerfile-source-not-pinned.yaml |


### 3.2. Собственное taint-правило, тесты и анализ пропуска (FN) стандартных правил

В качестве уязвимости (а) выбрана SQL-инъекция (CWE-89, OWASP A05:2025) в методе User.get_user (models/user_model.py:72-73), где внешний параметр пути username подставляется через f-строку в переменную user_query и передается в db.session.execute(text(user_query)). Проверка показала, что ни одно из 20 стандартных правил (включая sqlalchemy-execute-raw-query и formatted-sql-query) эту уязвимость не находит - зафиксирован пропуск (False Negative, FN). Причина пропуска на уровне механики: в SQLAlchemy 2.0 строковый SQL обязан быть обернут в функцию sqlalchemy.sql.text(...), тогда как стандартное правило sqlalchemy-execute-raw-query ищет прямую передачу f-строки или конкатенации в execute(...) и не отслеживает поток данных через обертку text($SQL).

Для закрытия данного FN написано обобщенное правило в режиме анализа потока данных (mode: taint) semgrep/rules/custom/sqlalchemy-tainted-text-sqli.yaml (идентификатор custom-sqlalchemy-tainted-text-sqli). Правило не привязано к имени функции get_user или маршруту /users/v1/{username}: источниками (pattern-sources) выступают объекты flask.request / request и параметры функций Python; приемником (pattern-sinks) служит аргумент $SQL внутри вызовов $SESS.execute(text($SQL), ...) и эквивалентных форм sqlalchemy.sql.text / sqlalchemy.text; санитайзерами (pattern-sanitizers) выступают строгие приведения типов int(...), float(...), bool(...), uuid.UUID(...). К правилу написан набор из 4 тестов в semgrep/tests/custom/sqlalchemy-tainted-text-sqli.py (2 срабатывания ruleid: и 2 безопасных случая ok:, включая исправленный параметризованный вариант). Команда semgrep --test завершилась со статусом 1/1: All tests passed (рисунок 8).

![Проверка собственного taint-правила custom-sqlalchemy-tainted-text-sqli через semgrep --test](images/m3_semgrep_test.png)

_Рисунок 8 - Проверка собственного taint-правила custom-sqlalchemy-tainted-text-sqli через semgrep --test_


### 3.3. Прогон «до настройки» и триаж находок (таблица А.2)

Первый прогон «до настройки» (коммит 067d614, отчет artifacts/semgrep-before.json) выполнен за 2.93 с и выявил 9 находок: 5 уровня ERROR, 0 уровня WARNING и 4 уровня INFO. Наибольшее число срабатываний дало правило dockerfile-source-not-pinned (2 срабатывания) и пара секрет-правил на демонстрационном JWT в OpenAPI-спецификации (detected-jwt-token и jwt - 2 срабатывания на одной строке). Поскольку находок меньше 20, выполнен полный триаж всех 9 срабатываний (таблица А.2): 5 подтвержденных (TP) и 4 ложных (FP), исходная точность Precision = 5 / (5 + 4) = 55.6%.

**Таблица А.2 - Триаж всех 9 находок Semgrep из прогона «до настройки» (artifacts/semgrep-before.json)**

| № | Правило | CWE | Файл и строка | Уровень | Статус | Обоснование | Действие |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | custom-sqlalchemy-tainted-text-sqli | CWE-89 | models/user_model.py:73 | ERROR | TP | Параметр username из HTTP-пути попадает в f-строку внутри text() и execute() без параметризации | Исправить (модуль 3/4) |
| 2 | avoid_hardcoded_config_SECRET_KEY | CWE-798 | config.py:13 | ERROR | TP | В коде захардкожен статический ключ подписи JWT (SECRET_KEY), позволяющий подделывать токены | Исправить (вынести в .env в модуле 5) |
| 3 | missing-user | CWE-250 | Dockerfile:17 | ERROR | TP | В финальной стадии Dockerfile отсутствует инструкция USER, приложение стартует от root (uid=0) | Исправить (добавить USER vampi) |
| 4 | missing-user-entrypoint | CWE-250 | Dockerfile:16 | ERROR | TP | ENTRYPOINT ["python"] выполняется от root без сброса привилегий (связано с № 3) | Исправить (добавить USER vampi) |
| 5 | dockerfile-source-not-pinned | CWE-829 | Dockerfile:8 | INFO | TP | Финальная стадия FROM python:3.11.11-alpine3.21 зафиксирована по тегу, но без @sha256-дайджеста | Оставить в отчете (INFO, контроль воспроизводимости) |
| 6 | dockerfile-source-not-pinned | CWE-829 | Dockerfile:1 | INFO | FP | Сборочная стадия AS builder не попадает в финальный runtime-образ, дублирует замечание по той же базе | Доработать правило (pattern-not AS builder) |
| 7 | missing-apk-no-cache | CWE-459 | Dockerfile:2 | INFO | FP | Команда apk --update add выполняется в одноразовой стадии builder; /var/cache/apk не копируется в финальный образ | Подавить (# nosemgrep с обоснованием) |
| 8 | detected-jwt-token | CWE-798 | openapi_specs/openapi3.yml:193 | ERROR | FP | Демонстрационный пример JWT из документации Swagger (John.Doe), не является реальным секретом приложения | Исключить через .semgrepignore |
| 9 | jwt | CWE-798 | openapi_specs/openapi3.yml:193 | INFO | FP | Дублирующее срабатывание gitleaks-шаблона на тот же пример JWT в openapi3.yml:193 | Исключить через .semgrepignore |

Подробный разбор подтвержденных находок (5 TP, при требовании не менее 4):

- TP-1 (custom-sqlalchemy-tainted-text-sqli, CWE-89, models/user_model.py:73): источник - параметр username функции get_user, получаемый из маршрута GET /users/v1/{username}; приемник - db.session.execute(text(user_query)). Сценарий риска: манипуляция предикатом WHERE и извлечение произвольных строк таблицы users (включая пароли). Рекомендация: использовать параметризованный запрос text("SELECT username, email FROM users WHERE username = :username") с передачей словаря параметров или метод ORM filter_by.
- TP-2 (avoid_hardcoded_config_SECRET_KEY, CWE-798, config.py:13): источник - строковая константа в коде; приемник - конфигурация Flask/PyJWT vuln_app.app.config["SECRET_KEY"]. Сценарий риска: любой обладатель исходного кода способен выпустить валидный JWT с claim sub="admin". Рекомендация: перенести секрет в переменную окружения (.env вне Git) с генерацией стойкого случайного ключа.
- TP-3 и TP-4 (missing-user и missing-user-entrypoint, CWE-250, Dockerfile:16-17): процесс python app.py в контейнере запускается с uid=0 (root). Сценарий риска: при компрометации процесса приложения злоумышленник получает полные права внутри контейнера и упрощает побег из контейнера. Рекомендация: создать системного пользователя vampi (adduser -D -H -s /sbin/nologin vampi), передать права на /vampi и указать USER vampi до ENTRYPOINT/CMD.
- TP-5 (dockerfile-source-not-pinned, CWE-829, Dockerfile:8): финальная инструкция FROM python:3.11.11-alpine3.21 использует неизменяемый тег версии, но без криптографического @sha256-дайджеста. Сценарий риска: теоретическая подмена тега в реестре образов. Рекомендация: фиксировать дайджест базового образа в README-STAND.md и при промышленном деплое указывать FROM python:3.11.11-alpine3.21@sha256:...

Подробный разбор ложных срабатываний (4 FP, при требовании не менее 3):

- FP-1 и FP-2 (detected-jwt-token и jwt, openapi_specs/openapi3.yml:193): обе находки относятся к одному и тому же демонстрационному токену в разделе example документации OpenAPI (с истекшим сроком действия и фиктивным владельцем John.Doe). Подавлено добавлением каталога openapi_specs/ в .semgrepignore с комментарием обоснования.
- FP-3 (missing-apk-no-cache, Dockerfile:2): команда apk --update add bash nano g++ исполняется исключительно на сборочном этапе AS builder; в финальный образ копируются только /usr/local/lib и /usr/local/bin, поэтому кэш пакетов /var/cache/apk в итоговый образ не попадает. Подавлено встроенным комментарием # nosemgrep: missing-apk-no-cache на строке Dockerfile:3 с явным пояснением на строке выше.
- FP-4 (dockerfile-source-not-pinned, Dockerfile:1): дублирующее срабатывание на промежуточной стадии AS builder того же базового образа. Подавлено доработкой правила semgrep/rules/stack/dockerfile-source-not-pinned.yaml с добавлением pattern-not: FROM $IMAGE:$VERSION AS builder.


### 3.4. Настройка Semgrep, сравнение «до/после» (таблица А.3) и проверка после исправления

В рамках настройки (коммит f8f9f1f) применены все три механизма: файл .semgrepignore (исключены semgrep/, artifacts/, report/, openapi_specs/), точечное подавление # nosemgrep в Dockerfile и доработка правил. Помимо исключения AS builder, доработано правило semgrep/rules/stack/debug-enabled.yaml: стандартная версия требовала import flask в том же файле и пропускала запуск Connexion-приложения vuln_app.run(..., debug=True) в app.py:19 (еще один реальный FN). Добавление ветки from config import $APP позволило обнаружить активный режим отладки (CWE-489, WARNING). Повторный прогон «после настройки» сохранен в artifacts/semgrep-after.json и artifacts/semgrep-after.sarif (рисунок 9, таблица А.3). Точность выросла с 55.6% до 100.0%, при этом не потеряна ни одна реальная уязвимость и закрыт дополнительный FN.

**Таблица А.3 - Сравнение результатов Semgrep «до» и «после» настройки**

| Показатель | До настройки (067d614) | После настройки (f8f9f1f) |
| --- | --- | --- |
| Всего находок | 9 | 6 |
| ERROR / WARNING / INFO | 5 / 0 / 4 | 4 / 1 / 1 |
| Подтвержденные (TP) | 5 | 6 |
| Ложные (FP) | 4 | 0 |
| Точность TP / (TP + FP) | 55.6% | 100.0% |
| Время анализа, с | 2.93 | 2.60 |

![Повторный прогон Semgrep «после настройки» с генерацией semgrep-after.json и semgrep-after.sarif](images/m3_semgrep_after.png)

_Рисунок 9 - Повторный прогон Semgrep «после настройки» с генерацией semgrep-after.json и semgrep-after.sarif_

После устранения уязвимости (а) в models/user_model.py (коммит 92d18da) выполнена контрольная проверка собственным правилом custom-sqlalchemy-tainted-text-sqli на версии файла до исправления (f8f9f1f) и на исправленной версии (рисунок 10): правило стабильно выявляет 1 находку в коде до исправления и возвращает 0 находок на исправленном параметризованном коде.

![Подтверждение работы правила custom-sqlalchemy-tainted-text-sqli: 1 срабатывание до исправления и 0 после исправления](images/m3_sqli_fixed_verify.png)

_Рисунок 10 - Подтверждение работы правила custom-sqlalchemy-tainted-text-sqli: 1 срабатывание до исправления и 0 после исправления_


## 4. Модуль 4. Анализ, устранение и верификация уязвимостей

Для глубокого анализа и устранения выбраны две уязвимости разных классов из разных категорий OWASP Top 10:2025: (1) SQL-инъекция (уязвимость а из модуля 3, класс OWASP A05:2025 / CWE-89) и (2) нарушение авторизации на уровне объектов BOLA (класс OWASP A01:2025 / CWE-639). Дополнительно в том же исправляющем коммите 92d18da закрыт запуск контейнера от root (CWE-250) добавлением непривилегированного пользователя vampi (uid=1000) в Dockerfile.


### 4.1. Уязвимость 1: SQL-инъекция в User.get_user (OWASP A05:2025, CWE-89)

- Классификация: OWASP Top 10:2025 - A05:2025 (Injection); CWE-89 (Improper Neutralization of Special Elements used in an SQL Command).
- Расположение до исправления (коммит f8f9f1f): models/user_model.py, строки 70-76 (метод User.get_user, вызывается обработчиком GET /users/v1/{username} в api_views/users.py).
- Условия возникновения: режим работы стенда vulnerable=1; маршрут доступен анонимно без JWT-аутентификации, параметр пути username передается в метод без проверки и санитизации.
- Причина на уровне механики: строка SQL формируется интерполяцией f-строки Python (f"SELECT * FROM users WHERE username = '{username}'") и напрямую передается в sqlalchemy.sql.text() и db.session.execute(). Из-за смешения плоскости данных и плоскости инструкций СУБД SQLite парсит управляющие символы внутри username (одинарные кавычки, логические операторы, UNION SELECT) как часть грамматики SQL-запроса, а не как строковый литерал. Кроме того, формирование JSON-ответа вручную через оператор % создавало дополнительный риск нарушения структуры JSON.
- Последствия для CIA: Конфиденциальность (Высокий) - чтение произвольных записей таблиц users и books, включая незахешированные пароли и приватное поле secret_content; Целостность (Средний) - в ряде конфигураций возможны побочные эффекты и обход логики фильтрации; Доступность (Низкий/Средний) - ресурсоемкие подзапросы и ошибки парсинга SQL.
- Критерий успешного устранения: СУБД компилирует шаблон запроса заранее со связанным параметром (:username), а любые спецсимволы в параметре пути обрабатываются строго как текст, приводя к безопасному ответу HTTP 404 User not found при отсутствии точного совпадения имени.

Фрагмент кода «было» (models/user_model.py:70-81, коммит f8f9f1f):

```python
@staticmethod
def get_user(username):
    if vuln:  # SQLi Injection
        user_query = f"SELECT * FROM users WHERE username = '{username}'"
        query = db.session.execute(text(user_query))
        ret = query.fetchone()
        if ret:
            fin_query = '{"username": "%s", "email": "%s"}' % (ret[1], ret[3])
        else:
            fin_query = None
    else:
        fin_query = User.query.filter_by(username=username).first()
    return fin_query
```

Фрагмент кода «стало» (models/user_model.py:70-77, коммит 92d18da):

```python
@staticmethod
def get_user(username):
    # Remediated CWE-89 (SQL Injection): parameterized query with bound parameter
    stmt = text("SELECT username, email FROM users WHERE username = :username")
    ret = db.session.execute(stmt, {"username": username}).fetchone()
    if ret:
        return json.dumps({"username": ret[0], "email": ret[1]})
    return None
```


### 4.2. Уязвимость 2: BOLA в update_password (OWASP A01:2025, CWE-639)

- Классификация: OWASP Top 10:2025 - A01:2025 (Broken Access Control); OWASP API Security Top 10 - API1:2023 (Broken Object Level Authorization, BOLA); CWE-639 (Authorization Bypass Through User-Controlled Key).
- Расположение до исправления (коммит f8f9f1f): api_views/users.py, строки 179-196 (функция update_password, маршрут PUT /users/v1/{username}/password).
- Условия возникновения: наличие валидного JWT-токена любого обычного пользователя (например, name1) и работа стенда в режиме vulnerable=1.
- Причина на уровне механики: обработчик корректно проверяет криптографическую подпись JWT функцией token_validator(request.headers.get("Authorization")), получая идентификатор аутентифицированного субъекта в поле resp["sub"]. Однако при выборе целевой учетной записи в БД используется не resp["sub"], а неконтролируемый параметр URL-пути username (User.query.filter_by(username=username).first()), без проверки равенства resp["sub"] == username. Таким образом, этап аутентификации выполнен, а этап объектной авторизации полностью отсутствует.
- Последствия для CIA: Целостность (Высокий) - несанкционированная смена пароля любой учетной записи, включая администратора admin; Конфиденциальность (Высокий) - последующий вход под учетной записью жертвы и доступ к ее приватным книгам и функциям удаления пользователей; Доступность (Высокий) - блокировка легитимного владельца учетной записи.
- Критерий успешного устранения: при несовпадении resp["sub"] и параметра пути username сервер немедленно отклоняет запрос кодом HTTP 403 Forbidden до обращения к БД, а обновление пароля выполняется строго для записи с username=resp["sub"].

Фрагмент кода «было» (api_views/users.py:179-197, коммит f8f9f1f):

```python
def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        if request_data.get('password'):
            if vuln:  # Unauthorized update of password of another user
                user = User.query.filter_by(username=username).first()
                if user:
                    user.password = request_data.get('password')
                    db.session.commit()
                else:
                    return Response(error_message_helper("User Not Found"), 400, mimetype="application/json")
```

Фрагмент кода «стало» (api_views/users.py:179-203, коммит 92d18da):

```python
def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    # Remediated CWE-639 (BOLA / Broken Object Level Authorization):
    if resp['sub'] != username:
        return Response(
            error_message_helper("Forbidden: cannot modify another user's password."),
            403,
            mimetype="application/json",
        )
    if request_data and request_data.get('password'):
        user = User.query.filter_by(username=resp['sub']).first()
        if not user:
            return Response(error_message_helper("User Not Found"), 404, mimetype="application/json")
        user.password = request_data.get('password')
        db.session.commit()
        return Response(json.dumps({'status': 'success', 'Password': 'Updated.'}), 204, mimetype="application/json")
```


### 4.3. Проверка корректного отказа после исправления и укрепление контейнера

После пересборки образа и перезапуска стенда (docker compose up -d --build) проведена серия проверочных запросов на работающем контейнере vampi-vulnerable (порт 5002), результаты зафиксированы на рисунке 11:

- Проверка непривилегированного запуска контейнера: команда docker exec vampi-vulnerable id вернула uid=1000(vampi) gid=1000(vampi).
- Проверка CWE-89 (SQLi): штатный запрос GET /users/v1/name1 возвращает HTTP 200 и JSON-профиль name1; запрос со спецсимволом одинарной кавычки в параметре пути (/users/v1/name1%27) не нарушает синтаксис SQL и возвращает корректный отказ HTTP 404 {"message": "User not found", "status": "fail"}.
- Проверка CWE-639 (BOLA): попытка авторизованного пользователя name1 изменить пароль учетной записи admin через PUT /users/v1/admin/password завершается корректным отказом HTTP 403 {"message": "Forbidden: cannot modify another user's password.", "status": "fail"}; изменение собственного пароля PUT /users/v1/name1/password при этом продолжает работать штатно (HTTP 204).

![Контрольная проверка исправлений CWE-89, CWE-639 и непривилегированного запуска (uid=1000) на пересобранном стенде](images/m4_postfix_verify.png)

_Рисунок 11 - Контрольная проверка исправлений CWE-89, CWE-639 и непривилегированного запуска (uid=1000) на пересобранном стенде_


## 5. Модуль 5. Управление секретами (pre-commit и Gitleaks)

Для перехвата утечек секретов на машине разработчика установлен pre-commit 4.7.0, создан файл .pre-commit-config.yaml с зафиксированной ревизией хука gitleaks v8.22.1 (args: ["--config=.gitleaks.toml"]), и хук активирован командой pre-commit install. В CI-конвейере (модуль 6) используется тот же конфиг .gitleaks.toml с контейнерным образом ghcr.io/gitleaks/gitleaks:v8.22.1.


### 5.1. Собственные правила в .gitleaks.toml

В файле .gitleaks.toml задана секция [extend] с параметром useDefault = true (сохраняет все встроенные детекторы Gitleaks) и описаны 3 собственных правила под специфику проекта и фреймворка Flask. Для каждого правила настроены списки исключений (allowlist), чтобы безопасные шаблоны (${VAR}, <placeholder>, changeme) не вызывали ложных срабатываний. Все три правила протестированы на положительных и отрицательных контрольных файлах (3 из 3 срабатываний на секретах, 0 на шаблонах). Сводка правил приведена в таблице 7.

**Таблица 7 - Собственные правила поиска секретов в .gitleaks.toml (с положительными и безопасными примерами)**

| ID правила | Регулярное выражение | Пример, который ловится (синтетический) | Шаблон, который НЕ ловится |
| --- | --- | --- | --- |
| brpo-service-token | \bbrpo_[0-9a-fA-F]{32}\b | TOKEN = "brpo_a1b2c3d4e5f60718293a4b5c6d7e8f90" | BRPO_SERVICE_TOKEN=${BRPO_SERVICE_TOKEN}; brpo_<token>; brpo_0000...0000 |
| flask-hardcoded-secret-key | (?i)(?:app\.config\[['"]SECRET_KEY['"]\]\|SECRET_KEY)\s*=\s*['"]([^'"\n]{4,})['"] | app.config['SECRET_KEY'] = 'prod_s3cr3t_k3y_vampi' | SECRET_KEY = '${SECRET_KEY}'; SECRET_KEY = '<placeholder>'; SECRET_KEY = 'changeme' |
| db-connection-string-credentials | (?i)\b(?:postgres(?:ql)?\|mysql\|mariadb\|mongodb(?:\+srv)?\|redis\|amqp)://[^/\s:@'"]+:([^/\s@'"]+)@[^\s'"]+ | postgresql://vampi_app:Sup3rStr0ngP@ss@db.local:5432/vampi | postgresql://app_user:${DB_PASS}@db:5432/vampi; postgresql://user:<placeholder>@db/app; ...:changeme@db |


### 5.2. Демонстрация жизненного цикла pre-commit

Проверка перехвата выполнена в полном цикле «секрет найден -> коммит отменен -> секрет удален -> коммит прошел» (рисунок 12). При попытке закоммитить временный файл demo_secret.py с синтетическим токеном brpo_... хук pre-commit завершил операцию с кодом возврата 1 (Failed, правило brpo-service-token, значение замаскировано как REDACTED) и заблокировал создание коммита. После удаления временного файла и фиксации легитимного изменения в README-STAND.md проверка завершилась кодом 0 (Passed, коммит ad7c43b; аналогичная проверка также подтверждена коммитом f7b7b85).

![Цикл работы pre-commit с хуком Gitleaks v8.22.1: блокировка коммита с секретом и успешный чистый коммит](images/m5_precommit_cycle.png)

_Рисунок 12 - Цикл работы pre-commit с хуком Gitleaks v8.22.1: блокировка коммита с секретом и успешный чистый коммит_


### 5.3. Аудит истории Git (gitleaks dir против gitleaks git) и политика .gitleaksignore

Сканирование рабочего дерева (gitleaks dir) и полной истории коммитов (gitleaks git) наглядно показало, почему удаление секрета в последующем коммите не устраняет утечку (рисунок 13). В текущих файлах (gitleaks dir) служебный токен brpo_... не обнаруживается (0 находок), однако при обходе истории коммитов (gitleaks git, отчет сохранен с маскированием в artifacts/gitleaks-history.json) Gitleaks выявил 3 исторические находки:

- Коммит c6fd72ab (config.py:14, правило brpo-service-token) - синтетический служебный токен, добавленный по разделу 3.2 и удаленный в коммите 86133ec;
- Коммит 37234e0d (config.py:13, правило flask-hardcoded-secret-key) - исходный статический SECRET_KEY из импортированного кода VAmPI;
- Коммит 37234e0d (openapi_specs/openapi3.yml:193, встроенное правило jwt) - демонстрационный пример JWT из документации OpenAPI.

Правильный порядок действий при обнаружении утечки секрета в истории Git: (1) немедленная ротация и отзыв скомпрометированного секрета на стороне целевого сервиса, так как копии коммита могли остаться в форках, кэшах CI или на машинах разработчиков; (2) аудит журналов доступа за окно компрометации; (3) перевод кода на чтение секрета из защищенного хранилища или переменных окружения; (4) при необходимости - переписывание истории через git filter-repo с принудительной отправкой (force push) и повторным клонированием у всей команды. Поскольку в данной лабораторной работе история первых коммитов проверяется преподавателем, а исторические значения уже ротированы или являются тестовыми, в качестве политики CI выбран и реализован файл .gitleaksignore с тремя точными отпечатками (fingerprints) этих исторических находок. Это решение позволяет сохранить полное сканирование истории (gitleaks git) в CI и гарантированно блокировать любой новый секрет в любом коммите или файле.

![Сравнение gitleaks dir и gitleaks git (artifacts/gitleaks-history.json) и применение политики .gitleaksignore](images/m5_gitleaks_dir_vs_git.png)

_Рисунок 13 - Сравнение gitleaks dir и gitleaks git (artifacts/gitleaks-history.json) и применение политики .gitleaksignore_


### 5.4. Классификация существующих секретов и вынос SECRET_KEY в .env

Выполнена инвентаризация секретов, присутствовавших в исходном проекте VAmPI (таблица 8). Действующий ключ подписи JWT (SECRET_KEY) вынесен из config.py:13 в локальный файл .env (исключенный из Git через .gitignore), подключенный к контейнерам через секцию env_file в docker-compose.yml; для воспроизводимости добавлен безопасный шаблон .env.example (коммит a34d294). Проверка внутри запущенного контейнера подтвердила, что SECRET_KEY корректно загружается из окружения (длина 48 символов).

**Таблица 8 - Классификация секретов, найденных в приложении VAmPI**

| Секрет | Расположение | Класс | Принятая мера |
| --- | --- | --- | --- |
| SECRET_KEY (подпись JWT HS256) | Исходно config.py:13 | Действующий | Вынесен из кода в локальный .env (в .gitignore), подключен через env_file в docker-compose.yml; в коде добавлен безопасный fallback os.urandom(32).hex(); добавлен шаблон .env.example |
| SERVICE_TOKEN (формат brpo_...) | Коммит c6fd72a, config.py:14 | Тестовый (ротированный) | Переведен на os.environ.get("BRPO_SERVICE_TOKEN", "") в коммите 86133ec; исторический отпечаток учтен в .gitleaksignore |
| Пример JWT в OpenAPI | openapi_specs/openapi3.yml:193 | Шаблон (пример документации) | Не является секретом приложения; исключен из SAST (.semgrepignore) и учтен в .gitleaksignore для истории |
| Учетные записи init_db_users | models/user_model.py:95-97 | Тестовый (фикстура /createdb) | Используются только на учебном стенде для генерации тестовой БД SQLite; в боевом контуре маршрут /createdb подлежит удалению |


## 6. Модуль 6. Конвейер CI (GitHub Actions и self-hosted runner)

Все проверки безопасности объединены в автоматизированный конвейер .github/workflows/devsecops.yml (коммит 40c6920, уточнение области сканирования ветки в 55a5f93), который запускается при отправке коммитов в ветки main и demo/**, при создании Pull Request в main и вручную через workflow_dispatch. Конвейер выполнялся на локальном GitHub Actions self-hosted runner v2.339.1 (mac-mini-vladislav-brpo), подключенном к репозиторию https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab на время, когда репозиторий был закрытым.

Меры безопасности самого конвейера и раннера: на весь период подключения локального self-hosted раннера репозиторий оставался закрытым (исключено выполнение кода из сторонних pull request на локальной машине), а после завершения прогонов раннер был остановлен и удален из настроек GitHub перед открытием репозитория для проверки; все образы инструментов жестко зафиксированы по версиям (ghcr.io/gitleaks/gitleaks:v8.22.1, semgrep/semgrep:1.102.0, aquasec/trivy:0.58.2); телеметрия инструментов отключена (TRIVY_DISABLE_TELEMETRY=true, SEMGREP_SEND_METRICS=off, --metrics=off); Gitleaks запускается с флагом --redact, гарантирующим, что значения обнаруженных секретов не попадают ни в журнал CI, ни в артефакты; секреты конвейера в YAML не хранятся.


### 6.1. Архитектура конвейера и правила этапа контроля (quality-gate)

Структура стадий и заданий конвейера полностью соответствует таблице требований модуля 6 (таблица 9).

**Таблица 9 - Стадии, задания и политика блокировки CI-конвейера .github/workflows/devsecops.yml**

| Стадия | Задание (Job) | Инструмент (версия) | Поведение при находках | Артефакты |
| --- | --- | --- | --- | --- |
| pre-build | pre-build: Secret Scan (Gitleaks) | ghcr.io/gitleaks/gitleaks:v8.22.1 (fetch-depth: 0, .gitleaks.toml, .gitleaksignore) | Блокирует конвейер (exit 1 -> build и последующие стадии не стартуют) | gitleaks-report (gitleaks-ci.json, redacted) |
| pre-build | pre-build: SAST (Semgrep) | semgrep/semgrep:1.102.0 (--metrics=off, 20 правил + custom) | Не блокирует напрямую; отчет передается в quality-gate | sast-reports (semgrep-ci.json, semgrep-ci.sarif) |
| build | build: Application Image | Docker Build (brpo-vampi:ci-<sha8>) | Выполняется только после успеха secret-scan и sast-semgrep | Локальный образ передается в post-build |
| post-build | post-build: Image SBOM (Trivy) | aquasec/trivy:0.58.2 (TRIVY_DISABLE_TELEMETRY=true, CycloneDX) | Не блокирует; сохраняет актуальный SBOM собранного образа | image-sbom (sbom-image-ci.cdx.json) |
| quality-gate | quality-gate: SAST Control | Python-валидатор отчета semgrep-ci.json | Блокирует конвейер (exit 1) при нарушении политики SAST | Итоговый статус контроля в журнале задания |

Правила блокировки на этапе quality-gate (задание quality-gate: SAST Control): скрипт загружает артефакт sast-reports/semgrep-ci.json и останавливает сборку с кодом возврата 1, если выполняется хотя бы одно из двух условий: (1) имеется хотя бы одно срабатывание собственного taint-правила custom-sqlalchemy-tainted-text-sqli (уязвимость а); (2) имеется хотя бы одна неподавленная находка уровня severity == "ERROR". Находки уровней WARNING (например, debug-enabled в учебном стенде) и INFO (dockerfile-source-not-pinned) выводятся в журнал для прозрачности, но сборку не блокируют.


### 6.2. Прогон 1: успешное выполнение на исправленном коде (ветка main)

Прогон № 50633831855 на ветке main (https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab/actions/runs/50633831855) успешно прошел все 5 заданий (рисунок 14): pre-build: Secret Scan (Gitleaks) - 34 с, pre-build: SAST (Semgrep) - 26 с, build: Application Image - 18 с, post-build: Image SBOM (Trivy) - 1 мин 3 с, quality-gate: SAST Control - 29 с. В журнале quality-gate зафиксирован итог: total=2 | ERROR=0 | WARNING=1 | INFO=1, QUALITY GATE PASSED. Все три артефакта (gitleaks-report, sast-reports, image-sbom) загружены в GitHub Actions.

![Успешный прогон CI-конвейера № 50633831855 на исправленном коде (ветка main)](images/m6_ci_success.png)

_Рисунок 14 - Успешный прогон CI-конвейера № 50633831855 на исправленном коде (ветка main)_


### 6.3. Прогон 2: остановка конвейера при обходе pre-commit флагом --no-verify

Для проверки защиты на уровне CI при обходе локального хука pre-commit создана отдельная демонстрационная ветка demo/secret-bypass-check, в которую с флагом git commit --no-verify добавлен файл ci_secret_bypass_demo.py с синтетическим токеном формата brpo_<32 hex> (коммит 82d3be2). В прогоне № 50634482037 (https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab/actions/runs/50634482037) задание pre-build: Secret Scan (Gitleaks) за 28 с обнаружило утечку по правилу brpo-service-token (leaks found: 1, exit code 1, значение в отчете и логе замаскировано как REDACTED) и заблокировало конвейер (рисунок 15). Последующие задания build: Application Image, post-build: Image SBOM (Trivy) и quality-gate: SAST Control были автоматически пропущены (skipped), что подтвердило работоспособность эшелонированной защиты «pre-commit + CI».

![Остановленный прогон CI-конвейера № 50634482037 (ветка demo/secret-bypass-check) после коммита секрета с --no-verify](images/m6_ci_blocked_secret.png)

_Рисунок 15 - Остановленный прогон CI-конвейера № 50634482037 (ветка demo/secret-bypass-check) после коммита секрета с --no-verify_


## 7. Ссылка на репозиторий и использованные источники

Полный исходный код стенда, конфигурации сканеров и CI, набор правил и тестов Semgrep, артефакты прогонов (SBOM, JSON/SARIF, история Gitleaks) и данный отчет размещены в репозитории GitHub: https://github.com/vladislavdvoinevsky-eng/brpo-vampi-lab (на время работы локального self-hosted раннера репозиторий был закрытым, после завершения прогонов CI и удаления раннера переведен в публичный режим для проверки; ветка main содержит чистый исправленный код и зеленый прогон CI, демонстрационная ветка demo/secret-bypass-check содержит остановленный прогон CI № 50634482037).

1. ГОСТ Р 56939-2024. Защита информации. Разработка безопасного программного обеспечения. Общие требования.
2. ГОСТ Р 71207-2024. Защита информации. Разработка безопасного программного обеспечения. Статический анализ программного обеспечения. Общие требования.
3. OWASP Top 10:2025. URL: https://owasp.org/Top10/2025/
4. OWASP Cheat Sheet Series (Threat Modeling, SQL Injection Prevention, Authorization). URL: https://cheatsheetseries.owasp.org/
5. VAmPI - Vulnerable API (исходный проект, коммит 9d79f9dc). URL: https://github.com/erev0s/VAmPI
6. Trivy SBOM Documentation (v0.58.2). URL: https://trivy.dev/latest/docs/supply-chain/sbom/
7. OWASP CycloneDX Specification v1.6. URL: https://cyclonedx.org/specification/overview/
8. OWASP Dependency-Track v4.12.3. URL: https://dependencytrack.org/
9. Semgrep Documentation & Official Rules Repository (commit bcee624f). URL: https://github.com/semgrep/semgrep-rules
10. Gitleaks v8.22.1. URL: https://github.com/gitleaks/gitleaks
11. pre-commit Framework v4.7.0. URL: https://pre-commit.com/
12. GitHub Actions & Self-hosted Runners Documentation. URL: https://docs.github.com/actions
13. Первоисточники данных об уязвимостях: GitHub Advisory Database (https://github.com/advisories), OSV (https://osv.dev/), NVD (https://nvd.nist.gov/), FIRST EPSS API (https://api.first.org/data/v1/epss), CISA KEV Catalog (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
