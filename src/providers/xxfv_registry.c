/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The provider registry: every line of providers.inc, then the generic pages. */
#include "../xxfv_internal.h"

#include <string.h>

#define XXFV_PROVIDER(name) extern const xxfv_provider xxfv_provider_##name;
#include "providers.inc"
#undef XXFV_PROVIDER

static const xxfv_provider *const k_providers[] = {
#define XXFV_PROVIDER(name) &xxfv_provider_##name,
#include "providers.inc"
#undef XXFV_PROVIDER
    &xxfv_provider_generic_pages};

size_t xxfv_provider_count(void)
{
    return sizeof(k_providers) / sizeof(k_providers[0]);
}

const xxfv_provider *xxfv_provider_at(size_t index)
{
    return index < xxfv_provider_count() ? k_providers[index] : NULL;
}

const xxfv_provider *xxfv_provider_find(const char *name)
{
    size_t i;
    if (!name) return NULL;
    for (i = 0; i < xxfv_provider_count(); ++i)
        if (!strcmp(k_providers[i]->name, name)) return k_providers[i];
    return NULL;
}

const xxfv_provider *xxfv_provider_generic(void)
{
    return &xxfv_provider_generic_pages;
}

size_t xxfv_provider_index(const xxfv_provider *provider)
{
    size_t i;
    for (i = 0; i < xxfv_provider_count(); ++i)
        if (k_providers[i] == provider) return i;
    return SIZE_MAX;
}
