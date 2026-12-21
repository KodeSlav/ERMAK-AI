# api-recon — Справочник

Рецепты `grep`, шаблон `config.json` и устранение неполадок. Все grep выполняются по каталогу `js/`. Если bundle записан в одну строку, сначала можно выполнить `js-beautify` или `sed 's/}/}\n/g'`; обычно достаточно raw grep с окном контекста.

## Описание скриптов

Все файлы в `scripts/` являются **эталонными шаблонами**; перед выполнением их необходимо адаптировать под целевой сайт. Типичные точки изменений:

| Скрипт | Что обычно требуется изменить |
|---|---|
| `harvest_static.py` | Регулярные выражения endpoint, парсинг webpack/Vite manifest, publicPath микрофронтендов, повторные попытки/параллелизм |
| `runtime_harvest.js` | Нейтрализация названий полей и значений успеха, правила сопоставления stub и структура body, источники routes, запись WS, `waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`, L1 stubs, `neutralize.fields`, `apiPattern`, необходимость включения L3, `recordDetail`, `observe.*`, `neutralizeVueRouter` |
| `spider_mpa.py` | Разрушительные ссылки в `--exclude`, cookie, depth/max, фильтрация по домену |
| `extract_route_map.py` | Регулярные выражения `routeMap` / `routeLink`, схемы именования KEY |
| `build_perm_tree.py` | Разбор `userRouteAuth`, эвристика иерархии `ROOTS`/`PREFIX_PARENT`, название внешнего поля stub |
| `config.json` | Единая точка для всех перечисленных параметров, специфичных для сайта |

Скорректированные файлы рекомендуется размещать в рабочем каталоге задачи, например `recon/`, а в отчёте указывать конкретные изменения относительно эталонных скриптов.

---

## A. Три барьера реверс-инжиниринга

### A1. Барьер рендеринга — «Как определить, что пользователь вошёл в систему?»

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

Найдите цепочку `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))` и определите **ключ хранения**, **контейнер** (Cookie или localStorage) и **кодирование**:

| Кодирование | Способ подделки в config |
|---|---|
| Открытая строка / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | JWT без подписи/`alg:none` или JWT, подписанный ключом из bundle |
| Шифрование (SM2/AES/RSA) | Найдите hardcoded key; если для прохождения барьера рендеринга достаточно декодируемого blob, его можно forge; иначе используйте статический fallback |

→ Записать в `cookies` / `localStorage`.

### A2. Барьер перехвата — «Что запускает переход на /login?»

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(не\s*вход|войдите\s*заново|сессия\s*истекла|unauthorized|вход\s*недействителен|нет\s*прав|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

Определите: **название поля**, **значение успеха** (обычно `0` или `200`) и **значение ошибки**, запускающее переход. Проверьте с помощью junk session:

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

→ Записать в `neutralize.fields` + `neutralize.success`.

### A3. Барьер содержимого — «Откуда берутся меню/permissions?»

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**Двухслойные данные** (типично для корпоративных admin-систем):

| API | Типичный payload | Потребитель |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | Guards маршрутов, button-level ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | Отрисовка меню боковой панели |
| `userRouteAuth` в bundle | `{ CODE: { url, name? } }` | code → frontend path |
| `routeMap` в bundle | `{ KEY: { name, link } }` | Разрешение alias, например webpack `o.DASHBOARD` |

Изучите код потребителя, чтобы подтвердить: как `getResultTree(tree, permissions)` выполняет фильтрацию и какое поле проверяет `v-if` / `hasAuth(code)`.

**Ручной forge** (небольшой сайт): сформировать максимально разрешающий payload → `stubs`.

**Полное восстановление permissions tree** (крупный сайт, боковая панель или подмодули остаются пустыми): см. **раздел I**.

---

## B. Шаблон config.json

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

Пояснение полей:
- `runtimeMode`: `depth` (Puppeteer), `coverage` (browser MCP), `both`
- Префиксы `cookies[].value`: `b64json:` → base64(JSON); `json:` → исходный JSON; без префикса → литерал
- `forward: true` перенаправляет реальные запросы и перезаписывает поля кода; `false` полностью переключает работу в offline stub
- `mockTier`: в режиме coverage preload включает указанные уровни, например `L1+L2`, `L1+L2+L3`
- `routes` поступают из `routes.txt`; после forge меню harness автоматически добавляет `<a href>`
- `captureResponses` / `recordWs` действуют только в режиме depth
- `waitUntil`: для крупных SPA используйте `domcontentloaded`, чтобы избежать зависания на `networkidle2`
- `routeTimeout`: тайм-аут `page.goto` для одного маршрута в миллисекундах
- `proxy`: аргумент Puppeteer `--proxy-server`; также можно задать `HTTP_PROXY` / `HTTPS_PROXY`

### B1. Шаблон двух stub (role_permissions + permissions/all)

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": 1,
          "children": [
            { "code": "MONITOR_ALERT", "position": 1, "children": [] }
          ]
        }
      ]
    }
  }
]
```

Названия внешних полей (`response_code` / `code` / `data`) должны соответствовать барьеру перехвата из A2; `permissions` должны охватывать все leaf code в дереве.

---

## C. Режим coverage: настройка preload

Отредактируйте объект `CONFIG` в начале `scripts/preload.js` или замените его перед инъекцией через CDP:

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* то же, что stubs в config.json */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

Проверка: `window.__API_RECON_PRELOAD__ === true`, а pathname стабилен.

Экспорт записанных результатов:

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

---

## D. Возможности Hook в preload / runtime

Встроенные в preload (coverage) и runtime_harvest (depth) браузерные Hook и их покрытие:

| Возможность Hook | Ценность для обнаружения API | Покрытие |
|---|---|---|
| Hook fetch / XHR.open | Запись URL/method запроса | ✅ `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | Обнаружение Authorization и других заголовков | ✅ `observe.xhrHeaders` |
| Hook чтения localStorage/cookie | Подтверждение названий session-ключей | ⚠️ Необязательно `observe.storageReads/cookieReads` |
| Получение routes во Vue | Дополнение frontendRoutes | ✅ `__API_RECON_ROUTES__` (уже загруженные routes) |
| Нейтрализация guards Vue / блокировка перехода на login | Активация модулей для запуска API | ✅ `neutralizeVueRouter` + нейтрализация нативного перехода |
| Получение routes в React | Дополнение routes | ⚠️ Статический анализ + клики; отдельного Hook нет |
| Блокировка переходов страницы (login path) | Сохранение страницы для анализа | ⚠️ Блокируется только login path, чтобы не мешать бизнес-навигации |
| Hook библиотек шифрования (CryptoJS/SM и т. п.) | Зашифрованные params → открытый API body | ❌ Необходимо вручную перехватить аргументы функции шифрования; вывод записать в config |
| Обход anti-debug | Без него runtime не сможет записывать API | ❌ Необходима ручная обработка; статический анализ по-прежнему доступен |

---

## E. Регулярные выражения для извлечения endpoint (когда статически найдено мало)

Ослабьте `extract_endpoints` в `harvest_static.py` или извлеките endpoint вручную:

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

---

## F. Устранение неполадок

| Явление | Причина → решение |
|---|---|
| Статически найдено мало API | Несовпадение диалекта endpoint → ослабить регулярные выражения (раздел D) |
| Число chunk ≪ manifest | Только CSS или chunk не задеплоен; 404 уже повторялись |
| Runtime по-прежнему показывает login page | Неверно определён барьер рендеринга → повторно проверить A1: название ключа, контейнер, кодирование, domain |
| Shell загрузилась, но модули пусты | Барьер содержимого → forge меню (A3); path в `routes` могут быть неверными |
| Для каждого route есть только bootstrap/locale | Неполный набор permission code → восстановление permissions tree из раздела I; проверить оба stub: `role_permissions` + `permissions/all` |
| В боковой панели есть элемент, но подстраница пуста | В tree отсутствуют intermediate nodes либо code не совпадает с `userRouteAuth` |
| Каждый API перенаправляет на login | Барьер перехвата → проверить `neutralize`; для вложенных fields требуется расширить walk-логику |
| Число WS frames равно 0 | Subscribe происходит только после взаимодействия пользователя; увеличить `perRouteMs` |
| Тело response пустое | Реальный response присутствует только при `forward: true` |
| Chromium отсутствует | Установить chromium или задать `config.chromium` / `CHROMIUM` |
| Много mock, но происходит возврат на login | Hook установлен слишком поздно или отсутствует setter для `location.href` → document-start + preload |
| Все списки пустые | Пустой массив L3 — нормальное поведение; продолжать кликать по Tab/settings/details |
| Redux action ошибочно принят за route | Фильтровать внутренние path, содержащие get/set/change/clear/toggle/upload |
| Vue по-прежнему перенаправляет на login | Preload не выполняется на document-start → изменить момент инъекции; либо при `neutralizeVueRouter: false` вручную очистить guards |
| В response есть URL, но его нет в log | Включить `extractUrlsFromResponse`; либо извлечь вручную из `__API_RECON_DETAIL__` |
| Неизвестно название заголовка Authorization | Включить `observe.xhrHeaders` или посмотреть request headers в DevTools |
| Runtime работает крайне медленно / зависает | Задать `waitUntil: domcontentloaded`; уменьшить `routeTimeout`; не использовать `networkidle2` |
| Не удаётся подключиться через proxy | Проверить `proxy` и переменные окружения; Puppeteer и curl должны использовать одинаковый proxy port |

---

## G. Цели с усиленной защитой

Если сервер постепенно проверяет сессию — использует подписанную cookie, которую нельзя forge, или рендерит меню на сервере так, что его нельзя stub, — runtime зависает на shell. Ожидаемое поведение:

- **Статического анализа достаточно для перечисления endpoint** — module path присутствуют в коде
- Если авторизация это позволяет, запускайте тот же harness с **реальной сессией**: `forward: true`, без neutralize, с захватом реальных methods/params/responses

---

## H. Чек-лист одной задачи

1. Подтвердить границы авторизации
2. **Прочитать** `scripts/harvest_static.py` → адаптировать под цель → выполнить → проверить `api_static.txt`, `routes.txt`
3. **Phase 1b**: расширение окна от path-anchor + слой привязки → `param_candidates.json` (раздел J)
4. Выполнить реверс-инжиниринг A1/A2/A3 → записать сайт-специфичный `config.json`
5. **Прочитать и адаптировать** `runtime_harvest.js` / `preload.js`, затем выполнить
6. `runtimeMode=depth`: `npm install` → выполнить адаптированный harvest-скрипт
7. `runtimeMode=coverage/both`: инъекция адаптированного preload на document-start → динамическое перечисление через browser MCP + **матрица запуска параметров**
8. Модули не отрисовываются → **восстановление permissions tree из раздела I** → изменить stubs → повторить запуск
9. Multi-sample diff параметров + обратный анализ ошибок → `params_merged.json`
10. Объединить → `site_map.json` + `api_merged.txt`; честно указать покрытие, пробелы и изменения скриптов

---

## I. Восстановление permissions tree (Phase 4, углубление)

Используйте этот раздел, если простой forge `menus: [{ path, show: true }]` не работает и подмодули по-прежнему не mount.

### I1. Поиск auth-модуля

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

Зафиксируйте: **path API**, **названия полей ответа**, **имя chunk-файла-потребителя**.

### I2. Извлечение routeMap

```bash
python3 scripts/extract_route_map.py recon/js recon/
# на выходе recon/route_map.json
```

Если получено `[!] no routeMap pattern found`, ослабьте регулярные выражения в `extract_route_map.py` или выполните grep вручную:

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

### I3. Построение permissions tree и stub

```bash
python3 scripts/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Логика скрипта:
1. Разбирает `userRouteAuth={MONITOR:{url:...},...}`, включая webpack alias `He=o.DASHBOARD`
2. Использует `route_map.json` для разрешения alias → реальный path
3. По префиксу code определяет parent, например `MONITOR_ALERT` → `MONITOR`
4. Формирует `permissions_tree.json`, `permissions_all_stub.json`, `role_permissions_stub.json`
5. При `--config` автоматически записывает `stubs` и расширяет `routes` в `config.json`

**Настройки для цели** (в начале скрипта):
- `DEFAULT_ROOTS`: список code на верхнем уровне модулей
- `DEFAULT_PREFIX_PARENT`: mapping `PREFIX_` → parent
- `DEFAULT_EXTRA_PARENT`: orphan nodes, не связанные префиксом

### I4. Проверка согласованности stub

```bash
# число permissions должно быть ≈ числу записей userRouteAuth
wc -l recon/perm_codes_all.txt
# routes должны покрывать все link из route_map
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

### I5. Повторный запуск runtime и сравнение

```bash
node recon/runtime_harvest.js recon/config.json
# сравни число записей runtime_api.json до и после forge; проверь, появились ли модульные API (/attack, /asset и т.п.)
```

| До forge | После forge — успешный результат |
|---|---|
| Для каждого route одинаковые 3–5 bootstrap-запросов | Разные routes инициируют разные module API |
| Только `/api/locale/language` | Появляются module endpoint вида `/api/web/...` |
| В `routes.txt` несколько route | В `routes` появляются 80–110+ route из `route_map` |

### I6. Если всё ещё не удалось

- **Режим coverage**: нажимайте элементы боковой панели и Tab; permissions gating может инициировать запросы только после взаимодействия
- **Поля stub**: сравните nesting реального API, полученного через curl с реальной сессией, со stub
- **Дополнительные guards**: выполните grep для `hasPermission|checkRole|func.` и т. п., чтобы расширить `role_permissions.permissions`
- **Статический fallback**: module API path остаются в `api_static.txt`, runtime лишь дополняет METHOD/body; params сохраняются в `param_candidates.json` и записанных samples

---

## J. Реверс-инжиниринг параметров (Phase 1b / 5b / 5c)

**Методология, а не универсальный скрипт.** Path ищется регулярными выражениями; params определяются через расширение окна от anchor, UI binding chain, multi-sample diff и обратный анализ ошибок.

### J1. Расширение окна от anchor — поиск объекта упаковки по path

```bash
# берём за якорь path, известный из Phase 1
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

### J2. Упаковочный слой и форма передачи

```bash
# axios / общий request
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head

# GraphQL
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head

# FormData / multipart
grep -rhoaE 'FormData|\.append\(' js | head

# параметры пути
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

### J3. Валидационный барьер — обязательные параметры / формат / enum

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

### J4. Слой привязки — form → API

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

Подсказка для runtime: DevTools → Network → запрос → **Инициатор** (call stack). От `fetch`/`send` вверх прослеживайте функцию упаковки.

### J5. Зашифрованные параметры

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**Не угадывайте поля по ciphertext** — перехватывайте входные аргументы функции шифрования и записывайте plaintext payload до шифрования; вывод записывайте в `config.json` / `param_candidates.json`.

### J6. Матрица запуска параметров (обязательно на Phase 3)

Для каждого модуля выполните каждую операцию один раз и сравните request body/query:

| Операция | На что обратить внимание |
|---|---|
| Первая страница списка | Значения pagination по умолчанию |
| Поиск | keyword, filters |
| Расширенный фильтр | Необязательные fields |
| Создание/редактирование | Полный entity |
| Массовая операция/экспорт | `ids[]`, `exportType` |
| Сортировка/переход между страницами | `sortField`, `order` |

Результат `param_samples.json`: `[{ "path", "method", "action": "search", "body", "query", "headers" }]`

### J7. Правила определения уверенности

| Уверенность | Условие |
|---|---|
| **Высокая** | Статический callsite + runtime ≥2 согласованных samples |
| **Средняя** | Только статический анализ или только 1 runtime sample |
| **Низкая** | Параметр восстановлен по response/ошибке без повторной проверки |
| **Ожидает запуска** | Поле известно статически, но UI/permissions не позволили его активировать |

### J8. Быстрая настройка по сценариям

| Сценарий | Порядок |
|---|---|
| REST list page | J1 — объект упаковки → J6 — четыре diff → J3 — rules |
| Create/edit form | J3 — Form name → J4 — submit chain → runtime submit + намеренно оставить пустое поле для получения 400 |
| GraphQL | J2 — объявление variables → runtime — запись variables для каждой operation |
| Зашифрованный body | J5 — перехват входных args → fields до шифрования являются реальными params |

### J9. Сопоставление с этапами api-recon

| api-recon | Реверс-инжиниринг параметров |
|---|---|
| Phase 1 — статический | J1 — расширение окна от anchor |
| Phase 2 — A2, барьер перехвата | Глобально внедряемые fields, например tenantId, sign |
| Phase 3 — runtime | J6 — матрица запуска + `param_samples.json` |
| Phase 4 — permissions tree | Формы различаются от модуля к модулю → для получения всех fields нужны достаточные permissions |
| Phase 5 — объединение | `params_merged.json` + confidence; не объявлять обязательным параметр по одному sample |

### J10. Устранение неполадок

| Явление | Решение |
|---|---|
| Поле есть в статическом анализе, но runtime никогда его не показывает | Пометить «ожидает запуска»; дополнить permissions tree / открыть расширенный фильтр / активировать каждый option в связанном select |
| Один path имеет разные формы body | Это нормально — сохранять отдельные записи по `action` и не объединять schema принудительно |
| Stub response поддельный, но необходимо увидеть params | Смотреть body/headers исходящего request, а не восстанавливать params из stub response |
| 400 сообщает о вложенном field | Учитывать внешнюю обёртку `data`/`bizData`/`variables` |
| В GraphQL видно только имя operation | Развернуть JSON из `variables`; статически найти `$var: Type` |