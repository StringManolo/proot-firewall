#ifndef STUB_TALLOC_H
#define STUB_TALLOC_H
#include <stddef.h>
typedef void TALLOC_CTX;
void *talloc_parent(const void *p);
void *talloc_zero_size(const void *ctx, size_t s);
#define talloc_get_type_abort(p, type) ((type *)(p))
#define talloc_zero(ctx, type) ((type *)talloc_zero_size(ctx, sizeof(type)))
#define talloc_set_name_const(p, n) ((void)0)
#define TALLOC_FREE(p) do { (p) = NULL; } while (0)
void *talloc_strdup(const void *ctx, const char *p);
int talloc_free(void *p);
#endif
