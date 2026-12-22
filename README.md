# WOPI Host для Microsoft Office Online Server 2019

Production-ready WOPI-хост на Debian 12/13 (Python 3.11+, FastAPI, uvicorn, SQLite,
файловое хранилище). Хост **хранит** документы `docx/xlsx/pptx` и предоставляет их
OOS по модели pull: браузер грузит iframe OOS, а OOS сам вызывает REST API хоста
(CheckFileInfo / GetFile / PutFile / LOCK…). Хост **не проксирует** трафик OOS.

Источники истины по протоколу:

* WOPI REST API: <https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/>
* Свойства CheckFileInfo: <https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/files/checkfileinfo>
* Развёртывание OOS: <https://learn.microsoft.com/en-us/officeonlineserver/>
* WOPI Validator: <https://github.com/Microsoft/Office-Online-Test-Tools-and-Documentation>

---

## 1. Архитектура

```
Браузер ──HTTPS──▶ nginx ──▶ uvicorn/FastAPI (этот хост)
   │                              ▲
   │ iframe (form_post:           │ REST (pull): CheckFileInfo, GetFile,
   ▼  WOPISrc+access_token)       │        PutFile, LOCK/UNLOCK/…, proof-подписи
OOS farm (Windows Server 2019) ───┘
```

* **Метаданные и блокировки** — SQLite (`WOPI_DB_PATH`, WAL). Переживают рестарт сервиса.
* **Файлы** — `WOPI_FILES_ROOT`: атомарная запись `tmp → fsync → os.replace`.
* **Версии** — SHA256 контента; меняется при каждом изменении файла (OOS кэширует по `Version`).
* **Токены** — короткоживущие HMAC-SHA256 (`file_id + user + exp`), проверяются на каждом
  WOPI-запросе; в логах не появляются.
* **Proof keys** — RSA-валидация `X-WOPI-Proof`/`X-WOPI-ProofOld` по алгоритму MS,
  с поддержкой ротации (`oldmodulus/oldexponent`) и допуском timestamp ±20 минут.
  Включена по умолчанию; отключение — только через двойной dev-флаг
  (`WOPI_PROOF_KEYS_ENABLED=false` + `WOPI_ALLOW_DISABLE_PROOF=true`).
* **Discovery** — XML берётся из `OOS_DISCOVERY_URL`, кэшируется, обновляется по TTL и при
  ошибках валидации proof. URL фреймов нигде не хардкодятся.

## 2. Структура репозитория

```
app/                код приложения (config, storage, locks, tokens, proof, discovery, routers)
templates/ static/ UI (список файлов, страница открытия с iframe)
tests/              pytest (контракты, блокировки, токены, put-file)
deploy/             wopi-host.service, nginx-wopi.conf
scripts/            check_config.py — проверка конфигурации перед деплоем
.env.example        шаблон конфигурации
Makefile            цели: install, dev, test, deploy, service-*, logs
```

## 3. Быстрый старт (dev, HTTP, без реального OOS)

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip make
make dev          # http://localhost:8000
```

Для dev-стенда без OOS укажите заглушку `OOS_DISCOVERY_URL`; флаги отключения proof
уже заданы в цели `make dev`. **В продакшене оба флага должны быть выключены.**

## 4. Установка на чистый Debian 12 (production)

### 4.1 Пользователь и каталоги

```bash
sudo useradd --system --home-dir /var/lib/wopi-host --shell /usr/sbin/nologin wopi
sudo mkdir -p /opt/wopi-host /var/lib/wopi-host/files
sudo chown -R wopi:wopi /var/lib/wopi-host
```

### 4.2 Код и зависимости

```bash
sudo git clone <repo-url> /opt/wopi-host      # или rsync через `make deploy`
cd /opt/wopi-host
sudo python3 -m venv .venv && sudo chown -R wopi:wopi .venv
sudo -u wopi .venv/bin/pip install -r requirements.txt
```

### 4.3 Конфигурация

```bash
sudo cp .env.example .env
sudo chown root:wopi .env && sudo chmod 640 .env
sudo nano .env        # обязательно: WOPI_HOST_BASE_URL, WOPI_SECRET_KEY, OOS_DISCOVERY_URL
openssl rand -hex 32  # значение для WOPI_SECRET_KEY
set -a; . ./.env; set +a; .venv/bin/python scripts/check_config.py
```

Ключевые переменные (полный список — `.env.example`):

| Переменная | Значение по умолчанию | Комментарий |
| --- | --- | --- |
| `WOPI_HOST_BASE_URL` | — | Публичный https-URL хоста; должен резолвиться и быть доступен **с серверов OOS** |
| `OOS_DISCOVERY_URL` | — | `https://<oos-fqdn>/hosting/discovery` |
| `WOPI_SECRET_KEY` | dev-fallback | HMAC-секрет токенов; обязателен в prod |
| `WOPI_TOKEN_TTL_SECONDS` | 3600 | Время жизни access_token |
| `WOPI_LOCK_TTL_SECONDS` | 1800 | По спецификации WOPI максимум 30 мин |
| `WOPI_MAX_FILE_SIZE_BYTES` | 250 MiB | Лимит хранилища |
| `WOPI_PUT_MAX_BODY_BYTES` | 250 MiB | Должен совпадать с `client_max_body_size` nginx |
| `WOPI_PROOF_KEYS_ENABLED` | true | Не отключать в prod |
| `WOPI_ALLOW_INSECURE_TLS` | false | Только изолированные стенды с self-signed OOS |

### 4.4 TLS

OOS требует валидный TLS на хосте. Варианты:

* **Внутренний CA**: выдайте сертификат для FQDN хоста, корневой сертификат внутреннего
  CA импортируйте на **каждый** сервер фермы OOS в
  `Local Computer → Trusted Root Certification Authorities`.
* **Let's Encrypt**:
  `sudo apt install certbot && sudo certbot certonly --webroot -w /var/www/certbot -d wopi.example.local`
  (нужен публичный DNS для имени хоста).

### 4.5 nginx

```bash
sudo apt install -y nginx
sudo cp deploy/nginx-wopi.conf /etc/nginx/conf.d/wopi.conf
sudo nano /etc/nginx/conf.d/wopi.conf    # server_name + пути к сертификатам
sudo nginx -t && sudo systemctl reload nginx
```

Проверьте: `client_max_body_size` ≥ `WOPI_PUT_MAX_BODY_BYTES`, иначе Word получит 413 от nginx.

### 4.6 systemd

```bash
sudo cp deploy/wopi-host.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wopi-host
curl -k https://localhost/               # должен вернуть HTML со списком файлов
journalctl -u wopi-host -n 50            # startup-лог с correlation id
```

Проверка переживания рестарта (блокировки и файлы в SQLite/на диске):

```bash
sudo systemctl restart wopi-host && journalctl -u wopi-host -n 10
```

## 5. Чек-лист администратора OOS (Windows Server 2019)

Выполняется на ферме OOS в PowerShell:

- [ ] **Разрешить редактирование для этого хоста** (без этого Word откроется только на чтение):

  ```powershell
  New-OfficeOnlineServerBinding `
      -Location "https://wopi.example.local" `
      -FriendlyName "Debian WOPI Host" `
      -EditingEnabled $true `
      -ViewingEnabled $true `
      -InternalViewingEnabled $true `
      -InternalEditingEnabled $true `
      -AllowHTTP $false
  Get-OfficeWebAppsHost   # если задан allow-list — домен хоста должен попадать в список:
  Set-OfficeWebAppsHost -Domain "example.local"
  ```

  Документация: <https://learn.microsoft.com/en-us/officeonlineserver/enable-steps-and-configure-office-online-server>

- [ ] **OpenFromUrlEnabled** — включать только для тестового прогона через `/op/generate.aspx`;
  в проде держать `False` (`Set-OfficeWebAppsFarm -OpenFromUrlEnabled:False`).
- [ ] **Доверие сертификату хоста** — корневой сертификат, подписавший сертификат хоста,
  установлен в Trusted Root на **каждом** WAC-сервере фермы.
  Проверка с сервера OOS: `Invoke-WebRequest https://wopi.example.local/` без ошибки TLS.
- [ ] **NTP**: расхождение времени OOS ↔ хост > 20 минут ломает proof-валидацию
  (`X-WOPI-TimeStamp`). На обоих концах — один источник времени.
- [ ] **Сетевой доступ**: с серверов OOS открыт tcp/443 на хост (firewall Windows, security group).
- [ ] После изменения binding полезно `Restart-Service WACSM` для мгновенного подхвата конфига.

## 6. Смоук-тест

### 6.1 Через UI хоста (основной путь)

1. Открыть `https://wopi.example.local/` → загрузить `.docx`.
2. Переход на `/files/{id}/open?mode=edit` → форма авто-сабмитится в iframe OOS
   (`access_token`, `access_token_ttl` в мс epoch, `WOPISrc` — URL-кодированный абсолютный
   `https://…/wopi/files/{id}`).
3. Правка в Word → Ctrl+S → проверить: лог содержит успешный PutFile, размер изменился,
   `Version` новый:

   ```bash
   curl -sk "$BASE/wopi/files/$ID?access_token=$TOKEN" | jq '.Version, .Size'
   ```

Аналогично проверить `.xlsx` (Excel) и `.pptx` (PowerPoint).

### 6.2 Через /op/generate.aspx (диагностика OOS)

На сервере OOS открыть `http://localhost:80/op/generate.aspx`, указать прямой URL документа
(при временно включённом `OpenFromUrlEnabled`) — это проверяет, что OOS в принципе может
получить и отрисовать файл, отдельно от полного WOPI-цикла.

### 6.3 Прямые проверки REST с одного из серверов OOS

```powershell
$tok = "<valid access_token>"   # возьмите из формы /files/{id}/open (source iframe)
Invoke-RestMethod "https://wopi.example.local/wopi/files/test.docx?access_token=$tok"
```

Ожидаемый JSON включает `BaseFileName`, `Size`, `Version`, `UserCanWrite`,
`SupportsLocks`, `SupportsGetLock`, `SupportsUpdate`, `SupportsRename`,
`SupportsExtendedLockLength`, `HostEditUrl`, `HostViewUrl`, `PostMessageOrigin`.

### 6.4 WOPI Validator

```powershell
# См. https://github.com/Microsoft/Office-Online-Test-Tools-and-Documentation
cd .\bin
.\wopivalidate.ps1 -WopiEndpoint "https://wopi.example.local/wopi/files/" `
                   -AccessToken "<token>" -LogLevel verbose
```

Целевые группы: File Properties, GetFile, PutFile, Locking, Folder Operations
(PutRelative/Rename). Все конфликтные 409-кейсы должны проходить; proof-группы — только при
`WOPI_PROOF_KEYS_ENABLED=true` и синхронизированном времени.

## 7. Troubleshooting

### 7.1 Где смотреть логи

| Компонент | Где |
| --- | --- |
| Хост | `journalctl -u wopi-host -f` (JSON, поле `cid` = X-WOPI-CorrelationId) |
| nginx | `/var/log/nginx/wopi.access.log`, `wopi.error.log` |
| OOS | ULS Viewer: категории **Office Online**/**Wac**; логи по умолчанию `C:\ProgramData\Microsoft\Office\Office Web Apps\Logs` |
| IIS на OOS | `%SystemDrive%\inetpub\logs\LogFiles` (ошибки 5xx при вызовах к хосту) |

Клиент/OOS могут прислать `X-WOPI-CorrelationId`; хост сохраняет его, возвращает в ответе
и добавляет в каждую строку лога — тот же id ищите в ULS-логах OOS рядом по времени.

### 7.2 Типовые симптомы

| Симптом | Причина | Что делать |
| --- | --- | --- |
| «File is in use» сразу после открытия | Зависший лок прошлой сессии (conflict 409) | Ждать TTL 30 мин; в логе хоста `lock_conflict`; проверьте корректность UNLOCK с верным X-WOPI-Lock |
| Proof key mismatch / WAC 500 на GetFile/PutFile | Расхождение времени > 20 мин; ротация ключей в discovery; прокси меняет URL/Host между подписанием и проверкой | NTP на обеих машинах; nginx передаёт `X-Forwarded-Proto` и не переписывает Host; рестарт хоста обновит discovery-кэш |
| `401 invalid_token` | Токен истёк (TTL) или смена секрета | Увеличить `WOPI_TOKEN_TTL_SECONDS`; перезагрузить страницу открытия |
| 413 при сохранении большого файла | nginx `client_max_body_size` меньше тела PutFile | Поднять лимит синхронно с `WOPI_PUT_MAX_BODY_BYTES` |
| Только просмотр, нет правки | Binding на OOS без `-EditingEnabled` | См. чек-лист §5, затем `Restart-Service WACSM` |
| «Access to this file is blocked» на OOS | Allow-list `Get-OfficeWebAppsHost` не содержит домен хоста | Добавить домен в `-Domain` |
| 404 на /wopi/files/... | `WOPI_HOST_BASE_URL` не совпадает с реальным внешним URL (от него строится WOPISrc) | Исправить .env, `systemctl restart wopi-host` |
| «Discovery unavailable» на странице открытия | Хост не может скачать XML с OOS (TLS/DNS/firewall) | С хоста: `curl https://<oos>/hosting/discovery`; починить маршрут/доверие |

### 7.3 Безопасность (реализовано)

* Path traversal в `file_id` запрещён (строгая валидация в `app/storage.py`).
* Секреты/токены не логируются; размеры запросов ограничены.
* CSP `frame-src 'self' <OOS_ORIGIN>`; `X-Content-Type-Options: nosniff`; HSTS на nginx.
* Proof-валидация fail-closed: заголовок есть, подпись не проходит → запрос отклоняется.
* Отключение proof возможно только при `WOPI_PROOF_KEYS_ENABLED=false` **и**
  `WOPI_ALLOW_DISABLE_PROOF=true` одновременно (dev-стенд).
* Ротация `WOPI_SECRET_KEY` инвалидирует все выданные токены.

## 8. Тесты

```bash
make test   # pytest: CheckFileInfo-контракт, машина состояний блокировок (все 409),
            # PutFile с конфликтом лока, невалидные/просроченные токены, MaxExpectedSize
```

Интеграция с реальным OOS (proof от живых ключей, сквозное сохранение Word/Excel/PPT,
WOPI Validator) выполняется на стенде — см. §6.

## 9. Эксплуатация

* **Бэкапы**: `tar czf backup.tgz /var/lib/wopi-host` (SQLite WAL + atomic rename делают
  горячий бэкап консистентным; остановка сервиса не требуется).
* **Обновление**: `make deploy && sudo systemctl restart wopi-host` — файлы и блокировки сохраняются.
* **Масштабирование**: сервис рассчитан на один uvicorn-worker; горизонтальное
  масштабирование требует внешнего shared-хранилища блокировок (Redis/Postgres) —
  SQLite поверх общей NFS недопустим.
