/* Force-include ONLY when instrumenting the vendored native TLS tests.
 * Production libraries and package manifest remain untouched. The default
 * mbedtls_calloc/free aliases resolve to these hooks across all vendor TUs. */
#ifndef TLS_TEST_ALLOCATION_HOOKS_H
#define TLS_TEST_ALLOCATION_HOOKS_H
#include <stdlib.h>
void *tracked_malloc(size_t size);
void *tracked_calloc(size_t count, size_t size);
void *tracked_realloc(void *ptr, size_t size);
void tracked_free(void *ptr);
#define malloc tracked_malloc
#define calloc tracked_calloc
#define realloc tracked_realloc
#define free tracked_free
#endif
