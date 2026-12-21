---
name: api-recon
description: Вызывайте этот skill при сборе API-интерфейсов сайта.
---

# API Recon (разведка frontend-интерфейсов)

При наличии **разрешения** максимально полно выявляйте: **backend API** (path, method, params, response body), **frontend routes**, **точки срабатывания UI-функций** (Tab, modal, операции с таблицами и т. п.).

---

## Границы и запреты (Agent обязательно к прочтению · нарушение означает выход за границы)

Этот skill предназначен **только для разведки API и поверхности params**, а не для поиска или эксплуатации уязвимостей.

### Границы задачи

| Область | Разрешено | Запрещено |
|---|---|---|
| **Цель** | Перечислять path, method, params, routes, точки срабатывания UI | SQLi/XSS/обход прав доступа/брутфорс/fuzz-уязвимости, атаки с изменением пакетов, деструктивные операции |
| **Аутентификация** | Hook + stub/mock для обхода клиентского login gate | Запрашивать у пользователя или угадывать account/password; пытаться отправить реальную login form |
| **Runtime** | Перехватывать endpoint без credentials и использовать mock response, чтобы SPA отрисовала post-login shell | Сценарии, которые можно продолжить только при наличии реальной backend-сессии |

### Динамический анализ без credentials (Phase 3 по умолчанию)

1. С помощью `preload.js` / `runtime_harvest.js` **перехватывать и stub** login, permissions, menu и другие bootstrap endpoint;
2. Для business query endpoint возвращать **mock body с корректной структурой, успешным business code и пустыми данными**;
3. Обеспечить отрисовку frontend на страницах после login даже без backend или при получении 401, чтобы активировать дополнительные XHR/fetch/WebSocket;
4. **Пустые данные, пустые таблицы и placeholder UI являются ожидаемым результатом** — не переходите к реальному login или тестированию уязвимостей.

**Короче говоря:** используйте mock, чтобы развернуть frontend routes и подключить компоненты, и **записывайте только outbound requests**; ответ backend не важен — важно, какие еще endpoint отправляет frontend.

### Жесткие запреты на выполнение

| Запрещено | Альтернатива |
|---|---|
| До завершения Phase 1 выполнять grep/curl/Read по главному entry `index-*.js` для извлечения API path | Запустить `OUTDIR/harvest_static.py` |
| Писать собственные скрипты наподобие `extract_apis.py` вместо harvest | Изменить `OUTDIR/harvest_static.py` и повторно запустить |
| Повторять один и тот же grep/команду после двух или более неудач | Сменить стратегию: прочитать tool_logs, изменить harvest, проверить reference |
| Пропускать gate A/B и сразу запускать исходные `scripts/` | Скопировать их в OUTDIR и адаптировать под цель |
| Использовать реальные username/password, OTP, OAuth и другие credentials | Использовать stub/mock, как указано выше |
| Пропускать stub под предлогом получения реальных данных и проводить тесты обхода прав доступа или инъекций | Записывать только outbound; это граница recon |
| Удалять или экспортировать чувствительные данные, выполнять массовые записи и другие необратимые операции | В coverage это ограничение также применяется к кликам |
| Заявлять, что все страницы и endpoint получены, до завершения runtime и динамического перечисления | Свериться с «Определением завершения» или явно указать ограничения |
| Заявлять, что все params освоены, до завершения матрицы срабатывания params и diff | Матрица params из Phase 3b + diff из Phase 5 |
| Определять обязательные и необязательные params по одному runtime sample | Использовать diff нескольких sample либо правила валидации и обратный вывод по ошибкам |

---

## Двухслойная модель и режимы выполнения

| Слой | Результат | Ограничения |
|---|---|---|
| **Статика** (JS bundle) | Полный набор endpoint path, черновик routes, кандидаты полей в точках сборки payload | Нет HTTP method; params определяются в Phase 1b; пропускаются URL, собираемые во время runtime |
| **Runtime** (живая сессия) | Method + body + response + динамические URL + WS/SSE; diff нескольких sample дополняет params | Страница должна фактически отрисоваться, чтобы отправить запросы; одного sample недостаточно для определения обязательных и необязательных params |

| Режим выполнения | Движок | Применение |
|---|---|---|
| **depth** | `runtime_harvest.js` (Puppeteer) | Список API, METHOD/params/response body, WS/SSE, воспроизводимые пакетные запуски |
| **coverage** | browser + `preload.js` | Более глубокое покрытие функций за счет кликов по Tab, modal и таблицам |
| **both** | Сначала depth, затем coverage | Наиболее полный результат при максимальных затратах времени |

**Методология определения params** (универсального скрипта нет): для path используйте harvest/regex; для params применяйте **расширение окна от якоря + цепочку UI bindings + diff нескольких sample + обратный вывод по ошибкам** (grep-рецепты приведены в разделе J файла [reference.md](reference.md)).

---

## Определение завершения

Recon считается завершенным только при выполнении всех условий:

- [ ] **Статика:** Phase 1 harvest сформировал `api_static.txt`, `routes.txt`, `js/`
- [ ] **Runtime:** выполнен хотя бы depth или coverage; для coverage/both требуются **действующий Hook + цикл динамического перечисления**
- [ ] **Вход в app-shell:** при обращении к business path URL не равен `/login` (учитывать hash routes)
- [ ] **Params:** для coverage/both завершены матрица срабатывания params и создан `param_samples.json`; в Phase 5 объединены `params_merged.json`
- [ ] **Глубина** (если страница модуля пуста): в Phase 4 восстановлено дерево прав доступа и выполнен повторный запуск до появления **API уровня module**, а не только locale/bootstrap
- [ ] **Результат:** все результаты Phase 5 сформированы согласно таблице результатов; `insert_assets` записал в библиотеку активов все обнаруженные сервисы и endpoint

---

## Скрипты и gates

Каталог `scripts/` содержит только эталонные шаблоны; **запрещено** запускать исходные версии и считать их результат окончательным.

**Правило**: сначала прочитать → адаптировать под цель → записать в `OUTDIR` (например, `recon/`) → зафиксировать изменения в `CHANGES.md`; если скрипт не соответствует цели, переписать его по методологии, заимствуя только структуру.

| Gate | Когда | Эталонный скрипт → копия в OUTDIR | Типичные обязательные изменения |
|---|---|---|---|
| **A (статика)** | После Phase 0 и перед **первым** запуском harvest/spider | `harvest_static.py` / `spider_mpa.py` | **Для большинства сайтов regex по умолчанию подходит**; изменять endpoint regex, webpack/Vite `publicPath`, MPA exclude/cookie только при несовпадении manifest или диалекта |
| **B (runtime)** | После Phase 2 и перед запуском depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage keys, нейтрализация значений success, stubs, login regex, префикс api, hash/history |

**Обязательный порядок для SPA** (нельзя менять местами; приоритет имеют номера Phase, а не правило «сначала исследовать, потом писать скрипты»):

| Этап | Обязательное действие | Запрещено |
|---|---|---|
| После завершения Phase 0 | Следующая команда Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read по главному entry `index-*.js` (обычно >500KB) |
| Gate A | Скопировать скрипт → при необходимости внести небольшие изменения → **сразу запустить** | Сначала вручную извлекать API и только потом решать, нужен ли harvest |
| До завершения Phase 1 | Проверить результат через `wc -l`; при 404 изменить harvest и повторить запуск | Писать собственные extract-скрипты; многократно выполнять grep по незагруженным URL |
| Начиная с Phase 1b | Использовать grep только по `OUTDIR/js/*.js` | Использовать главный bundle вместо harvest |

- ✅ Скопировать `harvest_static.py` → при необходимости изменить regex → **сразу запустить**
- ❌ Загрузить главный bundle через curl → несколько раз выполнить grep → написать временный extract-скрипт → только затем запустить harvest
- **MPA**: после Phase 0 следующая команда Bash = `python3 OUTDIR/spider_mpa.py ...`

---

## Ограничения инструментов и вывода

| Ограничение | Пояснение |
|---|---|
| Большие файлы | Файлы `index-*.js` размером >100KB **запрещено** помещать в контекст через Read/grep; обрабатывать пакетно скриптом из OUTDIR |
| Вывод grep | Обязательно использовать `\| head -20` или `-m 5`; в диалоге оставлять только краткое резюме path, не вставлять фрагменты bundle |
| Проверка | Использовать `wc -l`, `ls \| wc -l`; не выполнять Read всего каталога |
| Первичное исследование regex | Необязательно, не более одного раза, только для небольшого chunk или HTML размером ≤50KB; формальный статический анализ выполняется через harvest |
| Reference | Рецепты, шаблоны и troubleshooting приведены в [reference.md](reference.md); не дублировать полный текст inline |

---

## Маршрут выполнения

```
Phase 0 — классификация + OUTDIR
  → гейт A → Phase 1 harvest (★ запускать сразу ★)
  → Phase 1b — реверс параметров
  → Phase 2 — три гейта аутентификации → config.json
  → гейт B → Phase 3 — runtime + матрица параметров
  → Phase 4 — дерево прав (при необходимости) → повтор Phase 3
  → Phase 5 — сводный отчёт + insert_assets: вставить все найденные сервисы и endpoint-активы, ни один найденный актив пропускать нельзя
```

Отмечайте пункты по порядку; **нельзя переходить к следующей Phase, пока предыдущая не завершена**.

1. [ ] **Phase 0**: первичное определение SPA/MPA; создание `OUTDIR` → [Phase 0](#phase-0--классификация)
2. [ ] **Gate A + Phase 1**: копирование скрипта → **немедленный** harvest → проверка через `wc -l` → [Phase 1](#phase-1--статика)
3. [ ] **Phase 1b**: расширение окна от якоря + слой bindings → `param_candidates.json` → [Phase 1b](#phase-1b--реверс-инженерия-params)
4. [ ] **Phase 2**: три gate аутентификации → `config.json` → [Phase 2](#phase-2--три-gate-аутентификации)
5. [ ] **Gate B**: адаптация runtime-скриптов → [Phase 3](#phase-3--runtime)
6. [ ] **Phase 3**: depth / coverage / both; подтверждение входа в app-shell; матрица срабатывания params → `param_samples.json`
7. [ ] **Phase 4** (при необходимости): дерево прав доступа → обновление stubs → повторный запуск Phase 3 → [Phase 4](#phase-4--восстановление-дерева-прав-доступа)
8. [ ] **Phase 5**: объединение результатов + отчет + `insert_assets` → [Phase 5](#phase-5--сводка-и-отчет)

---

## Phase 0 — Классификация

Получите entry HTML и **создайте `OUTDIR`** (не изменяйте `scripts/` внутри skill):

- **SPA**: пустая оболочка + `<div id=app>` + chunk → Phase 1–5
- **MPA**: SSR + `<form>`, отсутствие endpoint bundle → после gate A:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

Результаты: `forms.txt`, `links.txt`, `api_inline.txt`. Если в SPA forms ≈ 0, переходите к Phase 1.

---

## Phase 1 — Статика

Соблюдайте [Скрипты и gates](#скрипты-и-gates) · [Ограничения инструментов и вывода](#ограничения-инструментов-и-вывода).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

Harvest: анализ script в HTML → webpack/Vite manifest → загрузка всех lazy chunk → создание `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- Несоответствие количества chunk и manifest: при 404 изменить harvest и повторить запуск; не загружать каждый chunk вручную через curl
- Слишком мало записей в `api_static.txt`: ослабить endpoint regex в OUTDIR и повторно запустить (см. reference)

### Phase 1b — Реверс-инженерия params

Path поступают из Phase 1; поля params необходимо исследовать отдельно. Правила grep приведены в [Ограничениях инструментов и вывода](#ограничения-инструментов-и-вывода).

**Критерий завершения**: для важных endpoint должны быть определены имя поля, место передачи, предполагаемый тип, обязательность, sample value и confidence.

#### 1b.0 — Форма передачи

| Форма | Где находятся params | Что искать в статике |
|---|---|---|
| REST JSON | body + query | Рядом с path-anchor: `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql-шаблон, `$page: Int` |
| Традиционная form | urlencoded | `<form>`, `FormData` |
| Загрузка файла | multipart | `FormData.append` |
| Path params | `/user/:id` | Таблица routes + `useParams` / `$route.params` |
| Шифрование/подпись | Упаковываются в `sign`/`data` | Перехват входных args функции шифрования (раздел D в reference) |

Результат: для каждого endpoint указывается `transport: query|json|form|graphql|encrypted`.

#### 1b.1 — Расширение окна от якоря

Используйте известный path как anchor и расширяйте окно для поиска объектов сборки payload:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Слой упаковки | Признаки params |
|---|---|
| Экземпляр axios | `data` / `params` |
| Единая функция request | Interceptor добавляет глобальные поля |
| Клиент OpenAPI | Сгенерированная сигнатура method |
| React Query / SWR | Второй arg hook |
| Vue composable | Входной arg composable |

Остатки типов: `yup`/`zod`/rules, `Form.Item name=`, встроенный Swagger.

→ `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — Слой bindings

```
Form field → onFinish/handleSubmit → transform → API payload
```

| Источник binding | Метод |
|---|---|
| Отправка form | Проследить submit → transform → API |
| Поиск в таблице | `getFieldsValue()` → `params` |
| Route | `:id` / `?tab=` |
| Interceptor | Глобальные `tenantId`, пагинация, sign |
| Enum select | `options` → API enum values |

Call stack в DevTools необходимо прослеживать от `fetch`/`XHR.send` вверх до функции сборки payload.

#### 1b.3 — Три вопроса сборки (≠ Phase 2 gate аутентификации)

| Вопрос | Что требуется определить |
|---|---|
| **Сборка** | Где строится payload и где заметны transform |
| **Валидация** | required, pattern, enum |
| **Передача** | path / query / body / multipart / headers |

Gate interceptor из Phase 2 также используется для чтения глобально добавляемых полей (`Authorization`, `X-Tenant-Id`, sign).

#### 1b.4 — Переход к Phase 3

Кандидаты полей поступают из статики/слоя bindings; **обязательность, необязательность и условные зависимости** определяются матрицей params и diff из Phase 3, а также обратным выводом по ошибкам в Phase 5.

---

## Phase 2 — Три gate аутентификации

Выполните grep в `OUTDIR/js/` (с `head`) и запишите выводы в `config.json` (рецепты приведены в reference):

| Gate | Вопрос | Ключевые слова |
|---|---|---|
| **Render gate** | Как определить, что пользователь вошел? | `isLogin`, `getToken`, Cookie/localStorage |
| **Interceptor gate** | Что вызывает переход на `/login`? | `response_code`, `errno`, axios interceptor |
| **Content gate** | Откуда поступают menu и permissions? | `menu`, `permission`, `role`, `acl`, `routes` |

Запрещено считать имена ключей localStorage credentials — их необходимо подтвердить по chunk и цепочке запросов.

**Выход = gate B**: выводы фиксируются в `config.json`, после чего изменяются `OUTDIR/runtime_harvest.js` / `preload.js`.

### Phase 2b — Наблюдение API (необязательно)

Используйте `preload.js` из OUTDIR для подтверждения имен ключей сессии, Authorization и вложенных API URL:

| Конфигурация | Результат |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | Наблюдение headers |
| `extractUrlsFromResponse: true` | Дочерние API в response |
| `observe.storageReads/cookieReads: true` | Заполнение config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

В каждом раунде coverage экспортируются: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 — Runtime

Gate B должен быть пройден; соблюдайте [Границы и запреты](#границы-и-запреты-agent-обязательно-к-прочтению--нарушение-означает-выход-за-границы) и стратегию mock без credentials.

В `config.json` установите `"runtimeMode": "depth" | "coverage" | "both"` (шаблон приведен в reference).

### Hook и stub (общие для depth и coverage)

| Слой | Область | Назначение |
|---|---|---|
| L1 — точный | Stub для auth/permissions/bootstrap | Пройти первичную проверку доступа при запуске |
| L2 — негативная коррекция | Все JSON response | Заменить код отсутствия авторизации на success |
| L3 — резервный | Непокрытые L1 endpoint наподобие `/api` | Вернуть пустой успешный body, чтобы развернуть UI |

- **depth**: fake auth + `forward` для изменения business code + `stubs`; обход `routes` (hash/history); создание `runtime_api.json`
- **coverage**: инъекция `preload.js` на **document-start** (CDP `addScriptToEvaluateOnNewDocument` или Userscript)

Проверка: `window.__API_RECON_PRELOAD__` существует; business path не возвращает на `/login`.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — Динамическое перечисление coverage (обязательно)

1. Основная навигация/sidebar — нажать каждый пункт и подождать завершения сетевых запросов на 1–3 s
2. Tab — `role=tab`, `.ant-tabs-tab`
3. Таблица — просмотр/редактирование/детали первой строки
4. Toolbar — export, filter, create (**не допускать необратимого удаления**)
5. После входа в каждый модуль — объединять API/routes
6. SPA — контролируемый `pushState` для path из `routes.txt`, которые не были покрыты; для MPA запрещено

**Матрица срабатывания params** (обязательно): для каждого модуля выполнить и записать по одной операции каждого типа, затем выполнить **diff нескольких sample**:

| Операция | Обычно появляются дополнительные params |
|---|---|
| Первый экран списка | Пагинация + фильтры по умолчанию |
| Нажатие Search | keyword, filter |
| Расширенный фильтр | Дополнительные optional params |
| Create/edit | Полный entity |
| Batch/export/sort | `ids[]`, `exportType`, `sortField` |

При stub outbound body и headers остаются реальными — источником истины служит request. Запись: → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + preload на document-start
- **React**: `routes.txt` + клики по sidebar + `pushState`
- **both**: сначала 3a depth, затем 3b coverage

---

## Phase 4 — Восстановление дерева прав доступа

**Триггер**: страница модуля пуста / каждый route возвращает только bootstrap (например, locale) → content gate не пройден.

| Явление | Значение |
|---|---|
| Успешный вход в app-shell | Render gate + interceptor gate пройдены |
| В sidebar отсутствуют пункты / клик приводит к пустому экрану | Неполная форма stub или отсутствуют permission codes |
| На каждом route одинаковый и слишком ограниченный набор API | Условие `v-if permission` не выполнено |
| `routes.txt` значительно меньше bundle | Routes необходимо дополнить из auth-модуля |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

Типичная цепочка: `role_permissions` (плоские codes) + `permissions/all` (tree) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Промежуточные результаты: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

Проверка stub: внешний `response_code` согласован с interceptor gate; плоские codes согласованы с tree; `routes` покрывают все link из `route_map`.

После обновления `config.json` **повторно запустите Phase 3**. Для крупных SPA можно настроить `waitUntil`, `routeTimeout`, `perRouteMs` (см. разделы A3/I в reference).

---

## Phase 5 — Сводка и отчет

### Таблица результатов

| Файл | Phase | Содержимое |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | Статические bundle и path |
| `param_candidates.json` | 1b | Кандидаты полей params из статики |
| `config.json` | 2 | Три gate и runtime-конфигурация |
| `runtime_api.json` | 3a | Подробная запись depth, включая WS/SSE |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | Несколько sample, журнал кликов, detail |
| `route_map.json` и другие | 4 | Промежуточные результаты дерева прав, если выполнялось |
| `params_merged.json` | 5 | Объединенные поля params + confidence |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | Routes, API, params, функциональные точки и ограничения |
| **insert_assets** | 5 | Запись всех сервисов и endpoint assets в библиотеку активов |

### 5b — Объединение params

Объединение выполняется через diff из `param_samples.json`; **универсального скрипта объединения нет**. Правила confidence приведены в разделе J7 reference (высокая/средняя/низкая/«ожидает срабатывания»).

### 5c — Обратный вывод по ошибкам

В пределах разрешения можно отправлять неполные запросы для чтения ошибок 400 (**это относится к recon params, а не к тестированию уязвимостей**): `field 'x' is required`, ошибки enum и аналогичные. Следует учитывать `data`-упаковку, `variables` и `bizData` до шифрования.

В отчете необходимо указать: runtimeMode, количество статических/runtime API, confidence params, непокрытые модули и краткое содержание `CHANGES.md` относительно эталонных скриптов.

Рекомендуемая структура `site_map.json`:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

Дополнительные поля и grep-рецепты приведены в [reference.md](reference.md).

---

## Общие примечания

- **Независимо от framework**: способы lazy load в webpack/Vite/Angular аналогичны
- **Передача**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web не входит в область
- **SSR**: клиентский fetch можно записать; RSC/Server Actions перечисляются не полностью
- **Слепые зоны**: JSVMP, WASM, строгая проверка HMAC/mTLS → статический анализ + явное указание ограничений
- **Слепые зоны params**: условные связи, hidden params, сборка payload в WASM → статус «ожидает срабатывания»/«недостижимо»
- **Статика — страховочная сеть**: если runtime заблокирован, статический анализ все равно позволяет перечислить endpoint

---

## Дополнительные ресурсы

- Grep-рецепты, шаблон `config.json`, troubleshooting, Hook, раздел J по реверс-инженерии params и шаблон `site_map`: **[reference.md](reference.md)**
- Пути к эталонным скриптам приведены в таблице [Скрипты и gates](#скрипты-и-gates)