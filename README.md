# ics-guard

Микросервисный паттерн защиты управляющих команд АСУ ТП, передаваемых по протоколу Modbus TCP.

Система добавляет криптографическую аутентификацию источника, контроль целостности и защиту от атак повторного воспроизведения (replay) без модификации логики SCADA и ПЛК — с помощью пары прозрачных прокси (`cmd-signer` и `cmd-verifier`), использующих HMAC на базе ГОСТ Р 34.11-2012 («Стрибог-256»).

## Архитектура

```text
SCADA (эмулятор)
   │  Modbus TCP
   ▼
cmd-signer ───────► key-service (HTTPS + Bearer token)
   │  подписанный кадр (source_id, counter, timestamp, HMAC-Стрибог-256)
   ▼
cmd-verifier (active/standby через Kubernetes Lease)
   ├──► key-service   (получение ключей и синхронизация счётчиков)
   ├──► audit-service (журналирование событий безопасности)
   ▼  Modbus TCP (только проверенные команды)
PLC (эмулятор)
```

### Компоненты

| Компонент | Назначение |
|---|---|
| `cmd-signer` | Прокси на стороне оператора: перехватывает команды Modbus TCP, добавляет метаданные (`source_id`, монотонный счётчик, метку времени) и вычисляет HMAC-Стрибог-256. |
| `cmd-verifier` | Прокси перед ПЛК: проверяет подпись, окно свежести и уникальность счётчика; работает в схеме **активный / горячий резерв** (Kubernetes Lease) и пропускает к ПЛК только валидные кадры. |
| `key-service` | Хранение и выдача ключей источников, ротация ключей и персистентное состояние счётчиков (HTTPS + Bearer token). |
| `audit-service` | Приём, сохранение в JSONL и просмотр событий безопасности (успешные проверки, неверный MAC, повтор, устаревший кадр). |
| `emulators/scada`, `emulators/plc` | Эмуляторы SCADA-клиента и ПЛК с поддержкой Modbus TCP для стендовых испытаний. |
| `monitoring/` | Дашборды Grafana и утилита `scada_probe.py` для непрерывного контроля задержки и переключения активной реплики. |

## Структура репозитория

```text
ics-guard/
├── common/           # Протокол защищённых кадров, HMAC-Стрибог-256, HTTP/TLS-утилиты
├── services/         # Микросервисы: cmd_signer, cmd_verifier, key_service, audit_service
├── emulators/        # Эмуляторы SCADA и ПЛК (Modbus TCP)
├── deploy/           # Dockerfile, docker-compose и манифесты Kubernetes (+ NetworkPolicy)
├── monitoring/       # Дашборды Grafana и зонд scada_probe.py
├── scripts/          # Скрипты генерации секретов, сборки, локального запуска и деплоя
└── tests/
    ├── unit/         # Модульные тесты криптографии и выбора лидера
    └── scenarios/    # Интеграционные сценарии безопасности и отказоустойчивости (1–8)
```

## Требования

- Python `>= 3.12`
- `openssl` (для генерации локального CA, TLS-сертификатов и ключей)
- Для контейнерного / кластерного запуска: Docker, Docker Compose, Kubernetes (`kubectl`)

## Быстрый старт

### 1. Подготовка окружения и секретов

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

./scripts/gen-secrets.sh
```

Сгенерированные ключи и сертификаты сохраняются в `secrets/` (каталог исключён из Git).

### 2. Локальный запуск (без контейнеров)

```bash
./scripts/run-native.sh start
./scripts/run-native.sh scenarios          # запуск сценариев 1–4
./scripts/run-native.sh scada --help       # отправка команд через эмулятор SCADA
./scripts/run-native.sh stop
```

### 3. Запуск в Docker Compose

```bash
./scripts/build-images.sh
./scripts/compose-local.sh up -d
./scripts/compose-local.sh ps
./scripts/compose-local.sh down
```

### 4. Развёртывание в Kubernetes

Скрипт `scripts/deploy.sh` создаёт пространства имён (`plant`, `ics-guard`, `monitoring`), загружает секреты, применяет `NetworkPolicy`, разворачивает микросервисы, ПЛК, Prometheus и Grafana и ожидает перехода `cmd-verifier` в режим активный/резерв:

```bash
# Если IP узла кластера не включён в TLS-сертификат:
# EXTRA_SANS="IP:<NODE_IP>" ./scripts/gen-secrets.sh --renew-tls

./scripts/deploy.sh
./scripts/compose-host.sh up -d            # запуск cmd-signer на хосте оператора
./scripts/check-networkpolicy.sh           # проверка сетевой изоляции
```

## Тестирование

### Модульные тесты

```bash
pytest
```

### Интеграционные сценарии

| № | Сценарий | Что проверяется |
|---|---|---|
| 1 | `s1_legit` | Прохождение легитимной подписанной команды к ПЛК |
| 2 | `s2_foreign_key` | Блокировка команды, подписанной чужим ключом |
| 3 | `s3_replay` | Блокировка повторной отправки перехваченного кадра |
| 4 | `s4_stale` | Блокировка кадра с просроченной меткой времени |
| 5 | `s5_latency` | Измерение задержки обработки команд |
| 6 | `s6_replay_other_ip` | Блокировка повтора при отправке с другого IP-адреса |
| 7 | `s7_failover_replay` | Сохранение защиты от повтора после отказа активного `cmd-verifier` |
| 8 | `s8_failover_time` | Измерение времени переключения на резервную реплику |

## Мониторинг

- Метрики микросервисов собираются **Prometheus** (`deploy/k8s/monitoring/prometheus.yaml`).
- Готовые дашборды для **Grafana** расположены в каталоге `monitoring/`:
  - `grafana-dashboard.json` — общие метрики проверки команд и отказов;
  - `grafana-scada-probe.json` — мониторинг задержки и переключения лидера;
  - `grafana-test-results.json` — сводка результатов тестовых сценариев.
