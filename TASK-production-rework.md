# Постановка: nova-tls до production (0.33 «сервис», карта blob 6bfd203b)

Роль: TLS-слой привязки (transport: https). Форма работы: локальные правки в этой копии
(ветка service-tls-production @ 01d323b), без коммитов/push/install — разрешение выдано.
Приёмка — через гейты пакета по точному SHA.

## Доработать (обязательно)

1. Проверка цепочки и hostname обязательна; insecure-режима НЕ существует (нет даже конфига).
2. tls.trust: system_roots (trust_ref=null) / custom_roots (nonempty trust_ref + digest материала);
   client_identity_ref=null либо разрешённая ссылка на mTLS-identity.
3. Версия/fingerprint корневого хранилища фиксируется в bundle при startup; смена набора корней =
   новая binding identity.
4. Graceful close и раздельные SNI/pin (заявлено в ветке) — перемерить и закрепить тестами.
5. proxy.mode none/http/https: none требует endpoint=secret_ref=null; ambient proxy/auth отсутствуют.

## Уже заявлено — ПЕРЕМЕРЯТЬ

cancellation, cert_modes, mtls, handshake, stream_leak (slow) — прогнать на Oracle 0.1.6,
числа в отчёт; shim_link — проверить сборку shim на чистой машине с Clang.

## AC (гейт пакета)

- Негативы: expired/self-signed/wrong-hostname цепочки — отказ с точной причиной; смена корней
  между startup — новая binding identity (проверяется пакетом).
- Утечки: long-lived соединение не растит дескрипторы (stream_leak на 0.1.6, не 0.1.4).
