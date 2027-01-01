# Public product accounts: контракт I1 и допуск

Статус: I1 backend [выпущен 2026-11-07](releases/2026-11-07-public-accounts.md) на schema 2. Реальная доставка OTP отложена пользователем; клиентские blocking updates этим не разрешаются. Общий scope — tracking `linkasu/crm#1`, Identity `linkasu/linka.identity#5`. Совместимость, ограждение и оставшиеся gates описаны в [runbook](public-account-release.md).

## Interface модуля

| Метод / путь | Назначение |
| --- | --- |
| `GET /v1/public/registration-capability` | Read-only advisory snapshot для точных product/policy, без Bearer; отдельная default-off активация |
| `POST /v1/public/email/challenges` | Registered product, purpose `product_registration`, request UUID, email, client nonce, self/representative; installation refresh capability в Authorization |
| `POST /v1/public/email/challenges/{id}/verify` | Code, nonce и product в том же installation context |
| `POST /v1/public/account-sessions/refresh` | Вращаемая capability устройства; replay отзывает её session family |
| `POST /v1/public/account-sessions/revoke` | Текущая онлайн-сессия; локальные данные не стираются |
| `PUT /v1/public/account-profile` | Versioned заявленная роль и необязательный грубый регион; без диагноза и данных ребёнка |
| `POST /v1/internal/product-directory/query` | Private workload `crm:product-directory:read`, только разрешённый product; минимальные контакты страницами |
| `POST /v1/internal/product-directory/check` | Тот же private workload: текущая проверка выданных contact references, не разрешение на рассылку |

Сервер выбирает audiences/scopes и проверяет закрытый product allowlist. Workload credentials не попадают в приложение. Existing anonymous installation routes/V2 остаются совместимыми; сами по себе они не подтверждают регистрацию аккаунта.

### HTTP и credentials

- Bootstrap: `POST /v1/public/installations` с `preference: unknown` создаёт installation без consent, suppression и Metrics JWT (`metrics_token: null`). `policy_version` и `recorded_at` остаются обязательными; `unknown` не означает согласие. Installation refresh JWT позволяет начать OTP, но не заменяет account JWT.
- Begin принимает строго `{request_id, product_id, email, purpose, client_nonce, holder_role}`: request UUIDv4, purpose `product_registration`, nonce — 32 случайных байта в canonical unpadded base64url (43 символа), holder role `self`/`representative`. Bearer — installation refresh JWT. Первый ответ `202`: `{contract_version: 1, challenge_id, status: queued, expires_at, resend_after}`; это постановка в очередь максимум на 48 часов, не подтверждение доставки или наличия аккаунта. Begin не резервирует дневную квоту SMTP. Exact retry уже принятого запроса служит status poll: не списывает бюджет, не сбрасывает время или место в очереди; изменённое тело с прежним request ID — `409`. Нового GET-маршрута и новых DTO-полей нет.
- Public challenge `status`: `queued` для ожидающего requested job, `pending` после SMTP claim и при delivered/delivery_uncertain, `verified` после consumption; остальные terminal statuses — `delivery_failed`, `expired`, `locked`, `cancelled`. В `queued` поле `expires_at` означает неизменный queue deadline, в `pending` — фактический deadline кода. Окно OTP 10 минут начинается при claim, а не при Begin; private verification и challenge обновляются атомарно. Poll не продлевает ни одно окно.
- Verify с тем же installation bearer принимает `{product_id, code, client_nonce}`, code — строка из шести цифр. Ответ `200` (как и refresh): `{contract_version: 1, product, account_key, installation_key, account_profile, account_token, refresh_token, refresh_expires_at, registration_receipt, metrics_token}`. Сейчас `metrics_token` всегда `null`, и это не мешает регистрации. `account_token` — `{access_token, token_type: Bearer, expires_at}`, отдельный короткоживущий account JWT, не Metrics JWT.
- Refresh требует **account refresh capability**, opaque canonical base64url, не installation JWT и не account JWT; тело строго `{}`. Сохранять новую capability атомарно вместо прежней. Revoke требует **account JWT** и `{}`, ответ `{revoked: true}`. Registration receipt подписана для локального доступа, никогда не передаётся как online bearer; account/installation/metrics/receipt purposes невзаимозаменяемы.
- Profile требует account JWT и `{version, holder_role, country?, region?}`. `version` — ожидаемая текущая версия (CAS); конфликт даёт `409`, успех возвращает полный `{product, account_key, version, holder_role, country, region, updated_at}` с новой версией. Страна/регион — только заявленные коды вида `RU`/`RU-MOW`, регион должен соответствовать стране; omission/пустая строка очищают значение. Нет email, произвольного адреса или вывода географии из IP.
- Public account endpoints требуют один `Authorization`, `application/json`, non-null object до 4 KiB, без query и неизвестных полей; все ответы `Cache-Control: no-store`. Ошибки JSON `{error}`: `400 invalid_request`/`challenge_rejected`, `401 invalid_credential`, `403 forbidden`/`forbidden_origin`, `409 conflict`, `429 rate_limited` с целочисленным `Retry-After` в секундах, `503 account_unavailable`.
- Public `OPTIONS` для каждого public route передаётся приложению. Только точные origins из `PUBLIC_INSTALLATION_ALLOWED_ORIGINS`; разрешены `GET, POST, PUT, OPTIONS` и headers `Authorization, Content-Type`. Нет cookies/`Access-Control-Allow-Credentials`. Native clients не отправляют Origin. Directory не использует public CORS и не принимает public account credentials.
- Directory query: `{product_id?, cursor?, limit?}`; product можно опустить только у single-product workload, limit 0/omission = 25, максимум 50. Ответ `{contract_version: 1, product, entries, next_cursor?, data_as_of}`; opaque cursor привязан к продукту. Entry: `{account_key, contact_reference, email, origin, verified_at, holder_role, country, region, version, telemetry_preference, permissions}`. Email раскрывается только этому scoped workload; `account_key` — alias directory/telemetry audience, не public account audience.
- Directory check: `{product_id?, references}` (1..50 уникальных contact references), ответ `{contract_version: 1, product, results, checked_at}`. Каждый result содержит `contact_reference`, `state: active|inactive|unknown`; при active — `account_key`, `version`, `permissions`, иначе `reason`. Permissions по `news/research/service`: `status: unknown|granted|withdrawn` и evidence/policy/time при наличии; `unknown` не даёт права отправки. Query/check — JSON object до 64 KiB, без query и неизвестных полей; ошибки `400`, `401`, `403`, `409`, `503 directory_unavailable`.

### Environment и пауза регистрации

`.env.example` оставляет `PUBLIC_ACCOUNT_ENABLED=false`, `PUBLIC_ACCOUNT_PRODUCTS` и секреты пустыми. При включении нужны зарегистрированные `PRODUCTS_JSON`/`PUBLIC_INSTALLATION_PRODUCTS`, `TOKEN_MAX_TTL >= 5m`, утверждённый `PUBLIC_ACCOUNT_POLICY_VERSION`, `PUBLIC_ACCOUNT_OTP_KEY_ID` (default `otp-v1`), независимый `PUBLIC_ACCOUNT_OTP_KEY_BASE64` (canonical standard base64, 32..128 байт), `PUBLIC_ACCOUNT_SMTP_ADDR` (`host:port`), `PUBLIC_ACCOUNT_SMTP_USER`, `PUBLIC_ACCOUNT_SMTP_PASSWORD`, `PUBLIC_ACCOUNT_SMTP_FROM` (bare email). Реальные секреты — только из защищённого хранилища.

`PUBLIC_ACCOUNT_PRODUCTS` — разделённый `;` signup allowlist, подмножество `PUBLIC_INSTALLATION_PRODUCTS`. Пустой список при включённом broker останавливает begin/verify, но не refresh/revoke/profile уже созданных сессий. `PUBLIC_ACCOUNT_ENABLED=false` выключает account broker целиком; это не эквивалент паузы signup. `PUBLIC_ACCOUNT_DAILY_LIMIT` (default 200, диапазон 1..10000) ограничивает попытки SMTP за rolling 24h и отдельно число requested/delivering jobs в общей очереди. При заполнении очереди новый Begin не принят: `429 rate_limited`, `Retry-After: 60`; exact retry уже queued запроса остаётся status poll без нового списания. Перед SMTP claim резервируются rolling-24h budget и темп 1/s; очередь растягивается внутри действующих квот, не увеличивает их. Другие cloud SMTP users продолжают делить provider quotas. Эти ограничения не включают маркетинг или историческую рассылку и не являются capacity approval.

## Read-only registration capability

`GET /v1/public/registration-capability?product_id=linka-looks&policy_version=<account-policy>` не требует Bearer, не принимает body и не создаёт installation, challenge, session или доставку. Разрешены ровно по одному `product_id` и `policy_version`, без лишних ключей: product соответствует `^[a-z][a-z0-9_-]{1,63}$`, policy — canonical trimmed UTF-8 длиной 1..100 символов, без `@` и управляющих символов. Некорректный query/body даёт `400 invalid_request`; валидный, но не разрешённый product/policy — `200` с `false`, без раскрытия allowlists.

Ответ содержит ровно пять полей и всегда `Cache-Control: no-store`:

```json
{"contract_version":1,"product_id":"linka-looks","policy_version":"product-registration-v1","registration_available":false,"account_contract_version":1}
```

`PUBLIC_REGISTRATION_CAPABILITY_ENABLED` — отдельный optional boolean, default `false`, не включает account broker. Без него, без broker или readiness dependency ответ остаётся `false`, без DB/SMTP-проверок. В deployment/environment этот change флаг не включает. Перед отдельной активацией обязательны квалифицированный deployed registration flow, реальный OTP smoke и достаточная provider capacity; публикация source или `/readyz: 200` этого не доказывают.

В ручном workflow dispatch `registration_capability` — optional boolean с default `false`: только normal deployment передаёт `PUBLIC_REGISTRATION_CAPABILITY_ENABLED`, и для каждого deployment требуется заново явно выбрать opt-in. Maintenance игнорирует этот input; включение account broker остаётся независимым. Наличие input и его opt-in не подтверждают квалификацию delivery/OTP/provider capacity и не заменяют отдельное одобрение deployment точного артефакта.

При активации проверяются разрешённые product/policy, свежая доступность **этого экземпляра** delivery worker, existing DB schema, свободные rolling-квоты `otp-send:daily` за 24 часа и `otp-send:global` за секунду, затем bounded no-send SMTP connection/verified TLS/AUTH/QUIT. Нет `MAIL`, `RCPT`, `DATA`, вызовов `Send`/`Process`, reservations, auth-quota writes или persisted health tables. Наблюдение worker сначала unknown, недоступно при busy/error/panic/clock rollback или возрасте завершённого успешного Process от 15 секунд. Известная ошибка доставки не снимается пустыми успешными polls: требуется принятая SMTP и сохранённая доставка. Quota `RetryAt` блокирует отдельно; новая ошибка во время проверки отсекается failure generation.

Общий cooperative context budget — 2 секунды; зависимости обязаны соблюдать cancellation. Unknown/stale/error/timeout/cancel означает `false`. Положительного cache нет. На экземпляр действует отдельный capability token bucket capacity 1/refill 30 секунд (`429`, `Retry-After: 30`) и прежний shared public limiter (`Retry-After: 1`). `OPTIONS` принимает GET query без readiness/probe; `HEAD` возвращает `405`, `Allow: GET, OPTIONS`, до проверки.

`true` — только point-in-time advisory snapshot: не резервирует будущую квоту, не доказывает здоровье других экземпляров/процессов и не гарантирует доставку на конкретный mailbox. Known local delivery failure не выдаётся за успех, но no-send probe не заменяет operational delivery evidence. Клиент трактует missing/404, malformed, error и timeout как unavailable/offline; этот source change не вводит клиентский startup gate и не меняет offline-сеанс или logout.

Совместимость: новая RAM-only health state не меняет schema и старые delivery/claim/retry/counter semantics; новый binary использует прежние данные, старый binary не знает optional flag/route. `/readyz` и I1 DTO остаются прежними. Production deploy/enablement, Metrics V3 и клиентский допуск — отдельные gates.

## Матрица локального доступа

| Состояние | Общение без сети | Онлайн | Telemetry |
| --- | --- | --- | --- |
| registration_required / challenge_pending | Нет; прежние данные сохранены | Только bounded registration/recovery | Нет |
| registered + проверенная квитанция | Да | Только с живой сессией | Только с отдельным consent и подходящим credential |
| session_expired | Да, по квитанции | Refresh или повторный OTP | Отправка только после восстановления полномочий |
| secure storage failure | Явное восстановление без удаления данных | Повторная аутентификация | Нет plaintext fallback |

Квитанция — свидетельство, не онлайн-полномочие ([ADR 0001](adr/0001-offline-registration-receipt.md)). Не собирать письма/контент речи в telemetry. `metrics_token` может отсутствовать до готовности соответствующего transport; account access не подменяет его.

## Инварианты реализации

- Очередь OTP: максимум 48 часов от первоначального Begin; код действителен 10 минут от SMTP claim. Begin сохраняет contact anti-abuse 6/15m и resend не чаще 60 секунд независимо от переноса provider reservation на claim. Product/contact/global budgets сохраняются сервером; смена installation UUID не отменяет contact/global budget. Не более пяти проверяемых неверных OTP-попыток. Generic response не сообщает о существовании аккаунта.
- Purpose/product/installation/nonce/email binding перепроверяются в одной serializable-транзакции с registration, linkage, выдачей device session и consumption. KMS, случайные capabilities и подпись готовятся вне retry. Ошибка audit/session write не оставляет частично зарегистрированный аккаунт.
- Requested/claimed delivery, successful delivery и подтверждение кода — разные факты. SMTP acceptance не означает verified. Явный отрицательный SMTP 4xx с доказанным отсутствием acceptance откладывает тот же job на 5 минут: encrypted code сохраняется, исходные request CreatedAt, 48-часовой deadline и место в очереди не сбрасываются; следующий claim открывает новое 10-минутное окно кода. `mailAttempts` монотонен, квота консервативно не возвращается. Network/EOF и иная неопределённая доставка никогда не запускают автоматический повтор SMTP; поздний sender не возвращает consumed/cancelled challenge в active. По 48-часовому queue deadline ожидание заканчивается terminal expiry с очисткой proof/code.
- Повторное подтверждение того же email в продукте возвращает прежний account; чужой product/installation не может присвоить proof. Исправление email создаёт новый flow; поздний callback старого flow не меняет текущую регистрацию.
- Refresh: device-scoped rotating capability; replay закрывает family, не удаляет офлайн-данные. Все онлайн-операции проверяют активность session/account, одной проверки подписи недостаточно.
- Private CRM directory выдаёт только разрешённые продукты, product alias, защищённый контакт и минимальные признаки. Недельная копия не является текущим полномочием отправки. Withdrawal/delete и telemetry opt-out различны; invalidation должна охватывать account и installation aliases.

## Все писатели и совместимость

Затрагиваются существующие private email begin/attest/complete/cleanup, registration/deduplication/linkInstallation, public installation/preference, privacy erasure и worker claims. Новые public challenge/session/profile writers должны использовать те же typed records/transaction helpers, без альтернативной записи аккаунтов.

Порядок shared writes: challenge/лимиты → verification → blind indexes → person/account/installation → product registration/session → consume/audit. Внешние эффекты запрещены внутри SDK retry. Неверный OTP должен сохранить attempts, но не identity/session writes.

Новая durable схема требует отдельной совместимости: старый binary на новой версии отказывается Ready; новый binary до миграции также fail-closed. Existing identity/installation rows не превращаются автоматически в public product registration или consent. Перед продвижением версии нужны rehearsal, ограждение всех HTTP/workload/worker writers и запрет автоматического rollback на несовместимый binary; текущий deployment workflow допускает только schema 1 и не является готовым rollout для новой схемы.

## Acceptance до включения клиентов

1. Неверный purpose/product/nonce/code, expiry, concurrent verify и refresh replay отвергаются; failure injection откатывает registration+session+consume вместе.
2. Реальный изолированный YDB подтверждает rollback, deduplication, recovery и privacy writers; fake-only проверки не являются durable evidence.
3. Разные audiences не взаимозаменяемы: account access / installation refresh / metrics JWT / квитанция. В payload нет email, global person ID, key material.
4. Установка обновления не стирает данные; до OTP gate закрыт, после OTP локальная работа сохраняется без сети и при истёкшей online-сессии. Проверить secure storage failure и stale responses на каждой платформе.
5. Проверены реальный sender, provider quotas, растягивание очереди, claim-time OTP deadline и общий темп. Реальный letter/OTP smoke **отложен пользователем и остаётся обязательным непройденным gate**; локальные тесты его не заменяют. Действующие 200 писем/rolling 24h и 1/s не являются подтверждением достаточной мощности для массового rollout. Не включать массово и не выпускать app-blocking updates до допуска. Marketing campaigns и первая историческая рассылка остаются отдельно выключенными (`false`) по решению пользователя.
6. Для Paper Board сохраняется policy gate, Покажи KMP — за подтверждением canonical repo. Не выпускать блокирующие обновления приложений до работающего I1 и обязательных проверок.

## Receipt interoperability: синтетический корпус

Канонический публичный корпус — [`internal/token/testdata/registration_receipt_v1.json`](../internal/token/testdata/registration_receipt_v1.json), SHA256 `bb626ba6d3b8de57e5b4a55e4ac710cd73e4315665b61537cf3e77f5b8c1c0c3`. Формат закреплён существующим Identity commit `bfc4587c0ed8caf8172f15b369df1afa21e1cb90`, tree `9539a8984356615ccfb2ca03308fa6d32e7e422d`. Только public toy seed существующего `accountTestSigner` (32 байта `0x07`, `kid: test`, issuer `identity.test`; чужая подпись — toy seed `0x08`), вымышленные aliases и публичный JWK без private fields: это не production keys или trust store.

- `valid`: server receipt и context binding приняты.
- `wrong_issuer`, `wrong_audience`, `wrong_key`, `unknown_kid`: server receipt и context binding отвергнуты.
- `wrong_product`, `wrong_installation`: raw Go `VerifyRegistrationReceipt` принимает подписанную квитанцию; caller отвергает её по точному product/installation binding.

Корпус сгенерирован OpenSSL; [`TestRegistrationReceiptContractVectors`](../internal/token/registration_receipt_vectors_test.go) должен независимо подтвердить побайтовое равенство существующему Go `signPayload`, verification и отсутствие expiry при Unix 1/4000000000. Это станет квалификацией только после успешного hosted CI точного source head. Планируемый клиентский тест Looks `src/electron/tests/unit/account-receipt-contract.spec.ts` с идентичной копией `src/electron/tests/fixtures/account-contract.json` пока не заявлен merged или qualified. Source/client interoperability не доказывает реальный OTP, shipping strict parser или реализацию защищённого cache и не включает клиентский gate.
