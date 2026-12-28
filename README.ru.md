[English](README.md) | **Русский**

# nova-tls

TLS-клиент/сервер для [Nova](https://nv-lang.org) — рукопожатие клиента и
сервера, режимы верификации сертификата (системные корни / кастомный CA /
SPKI-пиннинг — проверка цепочки и hostname обязательна всегда; insecure-режима
не существует), взаимный TLS (mTLS), явная прокси-маршрутизация (`none` /
`http` CONNECT-туннель / `https` — явный отказ вместо тихого plaintext-спуска;
ambient-прокси и ambient-credentials не читаются НИКОГДА), startup-привязка
доверия (`TrustBundle`: набор корней снимается в fingerprint один раз,
identity `sha256:<hex>`; смена набора корней = НОВАЯ identity —
`ClientConfig @trust_bundle` заставляет handshake отказаться при расхождении
вместо тихого пере-доверия) и соответствие
`io.Read`/`io.Write` поверх `std.net.TcpStream`.

**Стоимость привязанного connect (системные корни).** Конфиг, привязанный
через `@trust_bundle`, при КАЖДОМ connect сверяет текущий набор корней машины
с digest'ом, зафиксированным на startup, — эта сверка и есть привязка.
Хранилище читается один раз на соединение: корни загружаются и парсятся
единожды, digest берётся по уже разобранной цепочке, и та же цепочка затем
верифицирует peer. Между соединениями ничего не кэшируется, поэтому хранилище,
изменённое после startup, по-прежнему отвергается.

Соединение по явному маршруту — `dial_tls(host, port, config)`: маршрут
читается из `config.proxy` (по умолчанию `ProxyMode.None`). `TlsStream.connect`
принимает уже подключённый `TcpStream` и сам ничего не маршрутизирует.
Закрытие: `close()` — graceful (close_notify → закрытие TCP); scope-cleanup —
всегда `@abort()` — беспарковый разбор БЕЗ TLS-alert (в I/O cleanup не
паркуется никогда); когда peer должен увидеть чистый TLS-EOF — зовите
`close()` явно. Чтение: close_notify peer'а выглядит как чистый TLS-EOF
(пустое чтение без ошибки).

Бэкенд: [mbedTLS](https://www.trustedfirmware.org/projects/mbed-tls/) через
тонкую C-прослойку (`native/tls_c_shim.c`) — чистый C, для сборки этого
пакета Rust/cargo не нужен. mbedTLS v3.6.8 завендорен в `native/mbedtls/`
(план 193 Ф.2 gate-3, 2026-07-12 — см. `native/mbedtls/VENDORED.md`) и
собирает себя сам при первом `nova test`/`nova build` через общий механизм
сборки-с-кэшированием `[ffi] vendor_src_dirs` — ручная установка через
vcpkg/system не нужна. Для готовых библиотек обязательны те же настройки
и реализация мьютексов, поскольку от них зависит размер структур mbedTLS.

Извлечено из монорепозитория Nova, из `std/tls` (базовый дизайн — план 116 +
план 195, замена бэкенда на mbedTLS), в отдельный репозиторий по
[плану 193](https://github.com/nv-lang/nova/blob/main/docs/plans/193-nova-tls-repo.md)
— эталонный образец паттерна нативных модулей Nova
([план 195](https://github.com/nv-lang/nova/blob/main/docs/plans/195-native-modules-c-not-rust.md):
фасад `.nv` + C-прослойка + предсобранная `.lib`, подключено через `[ffi]`,
без Rust). Публичный API не изменился по сравнению с `std.tls` — сдвинулся
только путь модуля (`std.tls.*` -> `tls.*`; см. заметку «Путь модуля» ниже).

## Обновление до 0.5.0

Перед обновлением зависимости `tls` до `0.5.0` обновите компилятор,
стандартную библиотеку и рантайм вместе до `oracle-v0.1.20`.
Минорный выпуск переходит на несовместимый синтаксис атрибутов D524.
В своих атрибутах замените именованные аргументы вида
`#stable(since = "0.1")` на `#stable(since: "0.1")`. При вызове метода через
сырой указатель явно разыменуйте получатель, например
`shared.broken*.load()`.

## Использование

```nova
import tls.{TlsStream, ClientConfig, VerificationMode}
import std.net.{Net, TcpStream, SocketAddr, real_net}

fn fetch(host str, port u16) Net -> Result[(), TlsError] {
    ro tcp = TcpStream.connect(SocketAddr.new(host, port))!!
    ro cfg = ClientConfig.new(host)
    consume stream = TlsStream.connect(tcp, cfg)!!
    stream.write_all("GET / HTTP/1.1\r\nHost: ${host}\r\n\r\n".bytes())!!
    ro resp = stream.read_to_vec(4096)!!
    stream.close()
    Ok(())
}
```

## Срок рукопожатия и двусторонний обмен

Передайте подключённый сокет из `listener.accept()` в `TlsStream.accept(tcp, config)`.
Для абсолютного срока `Monotonic` используйте `TlsStream.accept_until(tcp, config, deadline)`.
До завершения области рукопожатия функция владеет и сокетом, и сессией TLS.
Истечение срока вызывает `Fail[TimeoutError]`. Остальные ошибки возвращаются
как `Err(TlsError)`, включая исходную ошибку транспорта в `TlsError.Net`.

После клиентского или серверного рукопожатия вызовите
`consume (reader, writer) = stream.into_split()`. Передайте каждую половину
в свою фибру через `spawn consume reader` и `spawn consume writer`. Читатель
поддерживает `read` и `read_bytes`, писатель — `write`, `write_all` и `flush`.
Пока читатель ждёт данные, писатель может отправлять их.

- Закрытие читателя освобождает его долю владения. Писатель может продолжать отправку.
- `writer.finish()` отправляет `close_notify`, сообщает об ошибках TLS и записи
  и освобождает писателя. `writer.close()` делает то же самое с игнорированием
  ошибки. Читатель по-прежнему может получить ответ. Задайте срок, если отправка
  может задержаться.
- При `writer.abort()` и автоматической очистке уведомление TLS пропускается.
  Последняя половина освобождает сессию и сокет. Отмена начатого сетевого
  ожидания может прервать общий транспорт. При такой ошибке завершите обе половины.

В [тестах на loopback](src/duplex_test.nv) показаны оба порядка закрытия и отмена.

## Предел простоя записи

`TlsStream.write_all_idle(data, idle Duration) Net Time Fail[TimeoutError] -> Result[(), TlsError]`
записывает один готовый буфер и даёт каждому куску ciphertext бюджет `idle`.
Бюджет начинается прямо перед записью куска в сокет; только завершившаяся
запись в сокет запускает бюджет следующего куска. Шифрование и ожидание
следующего буфера вызывающего в предел не входят, поэтому передавайте буфер на
каждый вызов, а не держите стрим через паузы producer. Обычные `write`,
`write_all` и `flush` не меняются.

- Предел подтверждает прогресс локальной записи в сокет, а не доставку peer.
- Истечение срока вызывает `Fail[TimeoutError]`. Внешняя отмена идёт своим
  путём, как для любого вызова `Net`, и никогда не выдаётся за срок.
- Кусок, не сообщивший о завершении, повторно не записывается. С этого момента
  стрим сломан: `write`, `write_all`, `flush`, `read` и `read_bytes` возвращают
  `TlsError.Internal`, `close()` не отправляет `close_notify` и ничего не сливает,
  `abort()` освобождает его. `into_split` сбрасывает накопленный ciphertext, и
  обе половины отказывают так же.
- Peer видит конец сокета без `close_notify`, то есть обрыв соединения.

В [тестах на loopback](src/write_idle_test.nv) показаны медленная, но
прогрессирующая запись, молчащий peer, внешняя отмена и разделение после отказа.

### Запись после разделения соединения в 0.3.5

После `into_split()` вызывайте `writer.write_all_idle(data, idle)` на
`TlsWriteHalf`. Сигнатура и отсчёт времени для каждого фрагмента те же,
что у `TlsStream.write_all_idle`. Ожидание блокировки вывода и шифрование
в этот срок не входят. Пока сокет ждёт записи, другая половина может
расшифровывать входящие данные. Если ей нужно отправить служебную запись TLS,
она ждёт освобождения вывода.

При истечении срока, отмене или ошибке записи завершите обе половины
через `writer.abort()` и `reader.close()`, каждую у своего владельца.
Не повторяйте данные. После прерванной передачи `finish()` вернёт ошибку
без отправки `close_notify`. Отмена может закрыть общий сокет.

В 0.3.5 пометка `#unstable` распространяется на `TlsStream.accept_until`,
`TlsStream.into_split`, оба типа половин и их методы, а также на обе
реализации `write_all_idle`. Их API может измениться.

### Изменения и границы в 0.3.3

- Добавлены `TlsStream.accept_until`, `TlsStream.into_split`, `TlsReadHalf` и
  `TlsWriteHalf` (раздел выше). Ничего из опубликованного в 0.3.2 не сменило
  сигнатуру или поведение; `TlsStream.accept` сохраняет контракт
  `#stable(since = "0.1")`.
- После отменённого чтения сокета разделённый писатель возвращает собственную
  ошибку транспорта. Какой это вариант — решает рантайм Nova, а не пакет:
  Oracle 0.1.16 даёт `NetError.Cancelled`, Oracle 0.1.17 даёт `NetError.Closed`.
  `duplex_test.nv` привязывает ожидание к контролю на сыром `TcpStream`
  в том же процессе.
- Нужен компилятор Nova со `std.time.duration.Monotonic` и
  `supervised(deadline:)`; проверено на Oracle 0.1.17 (Windows x86_64):
  62 локальных теста и негативный fixture. Live-тест
  `stream_leak_live_test_slow.nv` (M-187) входит только в slow-полосу и в этом
  выпуске не запускался.

## Каким корням доверяет `SystemRoots` (0.2.0)

`VerificationMode.SystemRoots`, режим по умолчанию, берёт корневые сертификаты
машины из первого источника, где нашёлся хотя бы один корень. Этот источник
используется целиком: источники не смешиваются, иначе корень, который владелец
убрал из хранилища ОС, вернулся бы через встроенный список.

1. **хранилище ОС**: на Windows системное хранилище `ROOT` (crypt32);
2. **системный бандл**: первый читаемый PEM-файл из
   `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
   `/etc/ssl/ca-bundle.pem`, `/etc/pki/tls/cacert.pem`,
   `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/ssl/cert.pem`;
3. **встроенный список Mozilla** (`native/tls_mozilla_roots.h`), есть всегда.

`tls.system_roots()` запускает тот же загрузчик и сообщает, что нашёл:
`SystemRootsInfo { source, detail, count }`. В `detail` — имя хранилища или путь к
бандлу. Пишите это в журнал при старте: при отказе рукопожатия с
`CertificateInvalid` сюда смотрят первым делом.

**Что изменилось по сравнению с 0.1.x.** До 0.1.8 включительно `SystemRoots`
означал только встроенный список. Корень, которому владелец машины доверяет
намеренно (корпоративный CA или антивирус, который проверяет TLS и ставит свой
корень в хранилище ОС), поэтому отвергался, хотя ОС и все браузеры на машине его
принимали. Прежнее поведение: передайте встроенный список явно, как `CustomRoots`.

**Известное ограничение на Windows.** В хранилище `ROOT` лежат только корни,
скачанные до сих пор; остальные Windows докачивает лениво, когда их встречает её
собственный проверяльщик. Сайт с цепочкой к корню, который ещё не понадобился ни
одной программе на машине, здесь может не пройти, хотя браузер его пропустит.

На macOS шага хранилища ОС нет (связке ключей нужен Security framework); там
читается `/etc/ssl/cert.pem`.

## Ограничения имён X.509

Nova применяет IP- и DNS-ограничения `nameConstraints` выбранного доверенного
корня и каждого промежуточного УЦ независимо от флага critical. Проверяются
все соответствующие SAN подчинённых сертификатов, включая имена, отличные
от адреса подключения. Для промежуточного УЦ с совпадающими именами субъекта
и издателя собственные имена не проверяются, а его ограничения действуют ниже
по цепочке. Разрешённая IP-сеть сама по себе не ограничивает DNS. Чтобы
запретить все DNS SAN, задайте явное исключение DNS. В этом профиле пустое
исключение DNS и `.` означают запрет всех DNS-имён.

Для IPv4 и IPv6 поддерживаются непрерывные маски. DNS-имена сравниваются
по границам меток ASCII без учёта регистра. Начальная точка выбирает только
поддомены. При ограничениях DNS запрещены подстановочные SAN и переход к CN.
Неподдерживаемые типы ограничений (включая URI, email и directoryName),
некорректные поддеревья и превышение лимита вычислений приводят к отказу
для выбранной цепочки. Ошибка `CertificateInvalid` возникает при проверке
цепочки. Успешная загрузка набора корней сама по себе не гарантирует её приём.

## Структура

```
nova-tls/
├── nova.toml            [package] name = "tls"; [lib] src = "src"; [ffi] native shim
├── native/
│   ├── tls_c_shim.c      mbedTLS backend (compiled via [ffi] c_shims)
│   ├── tls_shim.h         C-side prototypes (Nova <-> C ABI contract)
│   └── tls_mozilla_roots.h  compiled-in Mozilla root CA bundle
└── src/
    ├── ffi.nv             extern "C" fn declarations against native/tls_c_shim.c
    ├── error.nv            TlsError (typed error surface)
    ├── config.nv           ClientConfig / ServerConfig / VerificationMode / ClientCertMode
    ├── roots.nv            system_roots(): where SystemRoots takes its trust anchors
    ├── client.nv           TlsStream.connect (client handshake)
    ├── server.nv           TlsStream.accept / accept_until (server handshake)
    ├── duplex.nv           TlsReadHalf / TlsWriteHalf
    ├── stream.nv           TlsStream (sans-I/O pump + io.Read/io.Write conformance)
    ├── *_test.nv           peer tests (same-module, positive)
    ├── neg/                EXPECT_COMPILE_ERROR fixtures (standalone CUs)
    └── testdata/           self-signed fixture certs (server + mTLS client CA/leaf)
```

## Путь модуля

D78 rev-4 (root peers, `spec/decisions/07-modules.md` «Root peers —
`.nv`-файлы прямо в source root») позволяет `.nv`-файлам, лежащим прямо в
исходном корне пакета (`src/`, согласно `[lib] src` выше), объявлять
однокомпонентную форму `module <package_name>` — группу пиров, аналогичную
`lib.rs` в Cargo. Вся поверхность этого пакета лежит прямо в `src/`
(`src/{client,server,stream,...}.nv`, все объявляют `module tls`), поэтому
итоговый модуль — это голое имя пакета, `tls` — без «статтера». Импортировать
как `import tls.{TlsStream, ...}`, как из `[dependencies]`-потребителя
другого пакета, так и из независимого файла того же пакета (например,
`src/neg/*.nv` использует `import tls.{ClientConfig}` для доступа к этим
пирам).

До амендмента rev-4 этот пакет жил по пути `src/tls/*.nv` по старому правилу
rev-3 `parent_dir.target`, которое заставляло доменную папку повторять имя
пакета (`module tls.tls`, импорт `tls.tls.{...}`) — перенесён на root peers
2026-07-13 (план 202 Ф.3).

## Автономная сборка

Нужен тулчейн Nova (CLI `nova` + clang). Rust/cargo не нужен, ручная
установка mbedTLS не нужна — mbedTLS собирает себя сам из завендоренных
исходников в `native/mbedtls/` при первом запуске (план 193 Ф.2 gate-3). Сборка с поддержкой потоков
использует `native/lib/mbedtls-3.6.8-threaded-nc1/`. Не копируйте туда старые библиотеки.

```sh
# Boehm GC (mandatory Nova runtime dep) needs its own lib/include dirs —
# point NOVA_GC_LIB_DIR (+ optional NOVA_GC_INCLUDE_DIR) at a prebuilt
# bdwgc if it isn't reachable via the default vcpkg/system lookup
# (see compiler-codegen/src/test_runner.rs detect_boehm).
#
# `nova` does not (yet) bundle/locate the standard library relative to the
# nova.exe install — a standalone package must point it at a Nova checkout's
# std/ via NOVA_STD_PATH (compiler-codegen/src/manifest.rs resolve_std_path):
export NOVA_STD_PATH=/path/to/nova/std

# Ditto for the compiler's own C runtime (compiler-codegen/nova_rt/ + the
# libuv submodule it needs) — NOVA_CG_INCLUDE / NOVA_RT_DIR, symmetric with
# NOVA_STD_PATH above (resolve_paths in nova-cli/src/main.rs; this is what
# closed the Plan 193 Ф.1 blocker previously documented here — no more need
# to vendor the compiler's runtime into this repo):
export NOVA_CG_INCLUDE=/path/to/nova/compiler-codegen
export NOVA_RT_DIR=/path/to/nova/compiler-codegen/nova_rt

# Use `nova test`, not `nova build <single-file>`, for anything beyond a
# syntax/import smoke check — this package has no `main`, and isolated
# single-file builds of a library CU can hit generic-inference ambiguities
# that a full test CU resolves via its own call sites (verified upstream:
# the same `ffi.nv` hits it identically inside the Nova monorepo).
nova test src
```

## Лицензия

Двойная лицензия — [MIT](LICENSE-MIT) или [Apache-2.0](LICENSE-APACHE), на
ваш выбор — те же условия, что у компилятора Nova и стандартной библиотеки.
