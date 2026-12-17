/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Private document state shared by the library's own sources. Providers use
 * only the public header. */
#ifndef XXFORMATVIEWER_INTERNAL_H
#define XXFORMATVIEWER_INTERNAL_H

#include "xxformatviewer/xxformatviewer.h"

#define XXFV_MAX_PROVIDERS 32

struct xxfv_document {
    char *path;
    xx_io_device *file;   /* the opened file */
    xx_io_device *device; /* read cache over file (or file itself) */
    int64_t size;
    xx_file_type_t file_type;
    char type_name[64];
    Abstractformat *reader;
    void (*free_reader)(Abstractformat *reader);
    const xxfv_provider *format; /* winner of detection, NULL none */
    xxfv_open_options options;
    char primary[32];
    int is_primary;
    char primary_note[256];
    void *states[XXFV_MAX_PROVIDERS];
    int opened[XXFV_MAX_PROVIDERS];
    xx_arch_t arch;
    uint64_t entry;
    const xx_memory_map *map;
    int map_tried;

    xxfv_node *nodes;
    size_t node_count, node_capacity;

    xxfv_struct *structs;
    size_t struct_count;
    int structs_loaded;
    char struct_error[256];

    xxfv_records records;
    int records_loaded[4];
    uint64_t record_totals[4];

    xxfv_string *strings;
    size_t string_count;
    uint64_t string_total;
    int strings_loaded;

    xxfv_hash hashes[6];
    size_t hash_count;
    int hashes_loaded;
};

char *xxfv_strdup(const char *text);
/* Registry index of a provider, SIZE_MAX when it is not registered. */
size_t xxfv_provider_index(const xxfv_provider *provider);
/* The generic provider object (defined in xxfv_generic.c). */
extern const xxfv_provider xxfv_provider_generic_pages;
void xxfv_records_free(xxfv_document *document);
void xxfv_structs_free(xxfv_document *document);
void xxfv_strings_free(xxfv_document *document);

#endif
