/* SPDX-License-Identifier: Apache-2.0 */
#ifndef NOVA_TLS_THREADING_ALT_H
#define NOVA_TLS_THREADING_ALT_H
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef SRWLOCK mbedtls_threading_mutex_t;
#endif
