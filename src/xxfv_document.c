/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Documents: open a file through xxfclib, pick the format provider, build
 * the node tree and serve node contents. */
#include "xxfv_internal.h"

#include <xxdatastructs/xxdatastructs.h>
#include <xxfclib/io/xx_io.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#define XXFV_MAX_NODES 4000000u

static int g_initialized;

void xxfv_initialize(void)
{
    if (g_initialized) return;
    g_initialized = 1;
    (void)xx_datastructs_register();
}

void xxfv_shutdown(void)
{
    if (!g_initialized) return;
    g_initialized = 0;
    xx_datastructs_shutdown();
}

static void set_error(char *error, size_t size, const char *format, const char *argument)
{
    if (!error || !size) return;
    snprintf(error, size, format, argument ? argument : "");
}

/* ------------------------------------------------------------------ nodes */

static size_t node_new(xxfv_document *document)
{
    if (document->node_count >= XXFV_MAX_NODES) return XXFV_NO_NODE;
    if (document->node_count == document->node_capacity) {
        size_t capacity = document->node_capacity ? document->node_capacity * 2 : 64;
        xxfv_node *grown = (xxfv_node *)realloc(document->nodes, capacity * sizeof(*grown));
        if (!grown) return XXFV_NO_NODE;
        document->nodes = grown;
        document->node_capacity = capacity;
    }
    memset(&document->nodes[document->node_count], 0, sizeof(xxfv_node));
    document->nodes[document->node_count].id = document->node_count;
    document->nodes[document->node_count].parent = XXFV_NO_NODE;
    document->nodes[document->node_count].first_child = XXFV_NO_NODE;
    document->nodes[document->node_count].last_child = XXFV_NO_NODE;
    document->nodes[document->node_count].next_sibling = XXFV_NO_NODE;
    document->nodes[document->node_count].range = xxfv_range_none();
    return document->node_count++;
}

static int title_taken(const xxfv_document *document, size_t parent, const char *title)
{
    size_t child;
    for (child = document->nodes[parent].first_child; child != XXFV_NO_NODE; child = document->nodes[child].next_sibling)
        if (!strcmp(document->nodes[child].title, title)) return 1;
    return 0;
}

size_t xxfv_node_add(xxfv_document *document, size_t parent, const char *title, xxfv_view view, const xxfv_provider *provider, uint32_t tag, uint64_t index,
                     xxfv_range range)
{
    size_t id, length;
    char *copy, *p;
    if (!document || parent >= document->node_count) return XXFV_NO_NODE;
    length = strlen(title ? title : "");
    copy = (char *)malloc(length + 16);
    if (!copy) return XXFV_NO_NODE;
    memcpy(copy, title ? title : "", length + 1);
    if (!length) {
        memcpy(copy, "(unnamed)", 10);
        length = 9;
    }
    for (p = copy; *p; ++p)
        if (*p == '/' || *p == '\n' || *p == '\r' || *p == '\t') *p = *p == '/' ? '|' : ' ';
    /* titles are paths: keep them unique among small sibling lists; large
     * lists (structures, resources) carry an index in their titles */
    if (document->nodes[parent].child_count <= 256 && title_taken(document, parent, copy)) {
        unsigned n;
        for (n = 2; n < 100000u; ++n) {
            snprintf(copy + length, 16, " #%u", n);
            if (!title_taken(document, parent, copy)) break;
        }
    }
    id = node_new(document);
    if (id == XXFV_NO_NODE) {
        free(copy);
        return XXFV_NO_NODE;
    }
    {
        xxfv_node *node = &document->nodes[id];
        xxfv_node *up = &document->nodes[parent];
        node->parent = parent;
        node->title = copy;
        node->view = view;
        node->provider = provider;
        node->tag = tag;
        node->index = index;
        node->range = range;
        if (up->last_child == XXFV_NO_NODE) up->first_child = id;
        else document->nodes[up->last_child].next_sibling = id;
        up->last_child = id;
        ++up->child_count;
    }
    return id;
}

void xxfv_node_set_flags(xxfv_document *document, size_t id, unsigned flags)
{
    if (document && id < document->node_count) document->nodes[id].flags |= flags;
}

size_t xxfv_node_count(const xxfv_document *document)
{
    return document ? document->node_count : 0;
}

const xxfv_node *xxfv_node_get(const xxfv_document *document, size_t id)
{
    return document && id < document->node_count ? &document->nodes[id] : NULL;
}

xxfv_status xxfv_node_expand(xxfv_document *document, size_t id)
{
    xxfv_node *node;
    const xxfv_provider *provider;
    size_t index;
    xxfv_status status;
    if (!document || id >= document->node_count) return XXFV_INVALID;
    node = &document->nodes[id];
    if (!(node->flags & XXFV_NODE_LAZY) || (node->flags & XXFV_NODE_EXPANDED)) return XXFV_OK;
    node->flags |= XXFV_NODE_EXPANDED;
    provider = node->provider;
    if (!provider || !provider->expand) return XXFV_OK;
    index = xxfv_provider_index(provider);
    status = provider->expand(document, index < XXFV_MAX_PROVIDERS ? document->states[index] : NULL, id);
    if (status != XXFV_OK) document->nodes[id].flags |= XXFV_NODE_ERROR;
    return status;
}

size_t xxfv_node_children(xxfv_document *document, size_t id)
{
    if (!document || id >= document->node_count) return 0;
    (void)xxfv_node_expand(document, id);
    return document->nodes[id].child_count;
}

size_t xxfv_node_child(xxfv_document *document, size_t id, size_t index)
{
    size_t child, i = 0;
    if (!document || id >= document->node_count) return XXFV_NO_NODE;
    (void)xxfv_node_expand(document, id);
    for (child = document->nodes[id].first_child; child != XXFV_NO_NODE; child = document->nodes[child].next_sibling, ++i)
        if (i == index) return child;
    return XXFV_NO_NODE;
}

int xxfv_node_has_children(const xxfv_document *document, size_t id)
{
    const xxfv_node *node = xxfv_node_get(document, id);
    if (!node) return 0;
    if ((node->flags & XXFV_NODE_LAZY) && !(node->flags & XXFV_NODE_EXPANDED)) return 1;
    return node->child_count != 0;
}

char *xxfv_node_path(const xxfv_document *document, size_t id)
{
    size_t chain[256], depth = 0, n;
    xxfv_text text;
    if (!document || id >= document->node_count) return NULL;
    while (id != XXFV_ROOT && id != XXFV_NO_NODE && depth < 256) {
        chain[depth++] = id;
        id = document->nodes[id].parent;
    }
    xxfv_text_init(&text);
    for (n = depth; n > 0; --n) {
        if (n != depth) xxfv_text_puts(&text, "/");
        xxfv_text_puts(&text, document->nodes[chain[n - 1]].title);
    }
    if (text.failed) {
        xxfv_text_free(&text);
        return NULL;
    }
    return xxfv_text_take(&text);
}

static int title_equal(const char *title, const char *segment, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        if (!title[i] || tolower((unsigned char)title[i]) != tolower((unsigned char)segment[i])) return 0;
    }
    return title[length] == 0;
}

size_t xxfv_node_find(xxfv_document *document, const char *path)
{
    size_t current = XXFV_ROOT;
    const char *p = path;
    if (!document || !path) return XXFV_NO_NODE;
    if (path[0] == '#') {
        uint64_t id;
        if (!xxfv_parse_u64(path + 1, &id) || id >= document->node_count) return XXFV_NO_NODE;
        return (size_t)id;
    }
    while (*p == '/') ++p;
    if (!*p) return XXFV_NO_NODE;
    while (*p) {
        const char *end = strchr(p, '/');
        size_t length = end ? (size_t)(end - p) : strlen(p), child, found = XXFV_NO_NODE;
        (void)xxfv_node_expand(document, current);
        for (child = document->nodes[current].first_child; child != XXFV_NO_NODE; child = document->nodes[child].next_sibling) {
            if (title_equal(document->nodes[child].title, p, length)) {
                found = child;
                break;
            }
        }
        if (found == XXFV_NO_NODE) return XXFV_NO_NODE;
        current = found;
        p += length;
        while (*p == '/') ++p;
    }
    return current;
}

/* A folder lists its children with their ranges. */
static xxfv_status fill_group(xxfv_document *document, size_t id, xxfv_content *content)
{
    static const char *const titles[] = {"Page", "View", "Offset", "Size", "Address"};
    size_t child;
    (void)xxfv_node_expand(document, id);
    if (!xxfv_content_columns(content, XXFV_VIEW_GROUP, 5, titles)) return XXFV_NO_MEMORY;
    for (child = document->nodes[id].first_child; child != XXFV_NO_NODE; child = document->nodes[child].next_sibling) {
        const xxfv_node *node = &document->nodes[child];
        char offset[32] = "", size[32] = "", address[32] = "";
        const char *cells[5];
        if (node->range.offset >= 0) snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)node->range.offset);
        if (node->range.offset >= 0 && node->range.size > 0) snprintf(size, sizeof(size), "0x%llX", (unsigned long long)node->range.size);
        if (node->range.address != XXFV_NO_ADDRESS) snprintf(address, sizeof(address), "0x%llX", (unsigned long long)node->range.address);
        cells[0] = node->title;
        cells[1] = xxfv_view_name(node->view);
        cells[2] = offset;
        cells[3] = size;
        cells[4] = address;
        if (xxfv_content_row(content, cells, node->range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

xxfv_status xxfv_node_fill(xxfv_document *document, size_t id, xxfv_content *content)
{
    const xxfv_node *node;
    const xxfv_provider *provider;
    xxfv_status status = XXFV_UNSUPPORTED;
    size_t index;
    if (!document || !content || id >= document->node_count) return XXFV_INVALID;
    xxfv_content_init(content);
    node = &document->nodes[id];
    provider = node->provider;
    index = provider ? xxfv_provider_index(provider) : SIZE_MAX;
    if (provider && provider->fill) status = provider->fill(document, index < XXFV_MAX_PROVIDERS ? document->states[index] : NULL, id, content);
    if (status == XXFV_UNSUPPORTED && document->nodes[id].view == XXFV_VIEW_GROUP) {
        xxfv_content_free(content);
        status = fill_group(document, id, content);
    }
    if (status == XXFV_OK && content->failed) status = XXFV_NO_MEMORY;
    if (status == XXFV_OK && content->view != XXFV_VIEW_HEX && content->view != XXFV_VIEW_DISASM && content->view != XXFV_VIEW_TEXT && !content->columns) {
        /* a table view must have columns, even when empty */
        static const char *const none[] = {"Value"};
        content->view = document->nodes[id].view;
        if (!xxfv_content_columns(content, content->view, 1, none)) status = XXFV_NO_MEMORY;
    }
    if (status != XXFV_OK) document->nodes[id].flags |= XXFV_NODE_ERROR;
    return status;
}

xxfv_status xxfv_node_extract(xxfv_document *document, size_t id, const char *path, char *error, size_t error_size)
{
    const xxfv_node *node = xxfv_node_get(document, id);
    if (!node || !path) return XXFV_INVALID;
    if (!xxfv_range_has_bytes(&node->range)) {
        set_error(error, error_size, "%s has no bytes in the file to extract", node->title);
        return XXFV_UNSUPPORTED;
    }
    return xxfv_write_range(document, node->range.offset, node->range.size, path, error, error_size);
}

/* ----------------------------------------------------------- document io */

int xxfv_read(xxfv_document *document, int64_t offset, void *buffer, size_t size)
{
    if (!document || offset < 0 || !size) return 0;
    if ((uint64_t)offset > (uint64_t)document->size || size > (uint64_t)(document->size - offset)) return 0;
    return xx_io_read_at(document->device, offset, buffer, size) ? 1 : 0;
}

xxfv_status xxfv_write_range(xxfv_document *document, int64_t offset, int64_t size, const char *path, char *error, size_t error_size)
{
    FILE *out;
    unsigned char buffer[65536];
    int64_t done = 0;
    if (!document || offset < 0 || size < 0 || offset > document->size || size > document->size - offset) {
        set_error(error, error_size, "%s", "the range is outside the file");
        return XXFV_INVALID;
    }
#ifdef _WIN32
    {
        /* UTF-8 path */
        wchar_t wide[4096];
        if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, 4096)) {
            set_error(error, error_size, "cannot use the path %s", path);
            return XXFV_INVALID;
        }
        out = _wfopen(wide, L"wb");
    }
#else
    out = fopen(path, "wb");
#endif
    if (!out) {
        set_error(error, error_size, "cannot create %s", path);
        return XXFV_INPUT_ERROR;
    }
    while (done < size) {
        size_t count = (size_t)(size - done < (int64_t)sizeof(buffer) ? size - done : (int64_t)sizeof(buffer));
        if (!xxfv_read(document, offset + done, buffer, count) || fwrite(buffer, 1, count, out) != count) {
            fclose(out);
            set_error(error, error_size, "cannot write %s", path);
            return XXFV_INPUT_ERROR;
        }
        done += (int64_t)count;
    }
    if (fclose(out) != 0) {
        set_error(error, error_size, "cannot write %s", path);
        return XXFV_INPUT_ERROR;
    }
    return XXFV_OK;
}

/* ------------------------------------------------------------- open/close */

static void close_reader(xxfv_document *document)
{
    if (!document->reader) return;
    if (document->free_reader) document->free_reader(document->reader);
    else xx_format_free_reader(document->reader);
    document->reader = NULL;
}

static void generic_reader(xxfv_document *document)
{
    Abstractextractor *extractor;
    if (document->file_type == XX_FILE_TYPE_UNKNOWN || document->file_type == XX_FILE_TYPE_BINARY) return;
    extractor = xx_abstract_extractor_get(document->file_type);
    if (!extractor || !extractor->create_reader || !extractor->free_reader) return;
    document->reader = xx_format_create_reader(document->file_type, document->device, 0);
    document->free_reader = NULL;
}

xxfv_status xxfv_document_open(const char *path, const xxfv_open_options *options, xxfv_document **out, char *error, size_t error_size)
{
    xxfv_document *document;
    size_t i, count = xxfv_provider_count();
    int best = 0;
    if (error && error_size) error[0] = 0;
    if (!path || !out) return XXFV_INVALID;
    *out = NULL;
    xxfv_initialize();
    document = (xxfv_document *)calloc(1, sizeof(*document));
    if (!document) return XXFV_NO_MEMORY;
    document->entry = XXFV_NO_ADDRESS;
    if (options) document->options = *options;
    if (!document->options.string_minimum) document->options.string_minimum = 5;
    if (!document->options.string_limit) document->options.string_limit = 50000;
    document->path = xxfv_strdup(path);
    if (!document->path) {
        free(document);
        return XXFV_NO_MEMORY;
    }
    document->file = xx_io_file_open(path, "rb");
    if (!document->file) {
        set_error(error, error_size, "cannot open %s", path);
        xxfv_document_close(document);
        return XXFV_INPUT_ERROR;
    }
    document->device = xx_io_buffer_open(document->file, 0U, 0U, false);
    if (!document->device) document->device = document->file;
    document->size = xx_io_total_size(document->device);
    if (document->size < 0) {
        set_error(error, error_size, "cannot read %s", path);
        xxfv_document_close(document);
        return XXFV_INPUT_ERROR;
    }
    document->file_type = document->size ? xx_format_get_file_type_device(document->device) : XX_FILE_TYPE_BINARY;
    if (document->file_type == XX_FILE_TYPE_UNKNOWN) document->file_type = XX_FILE_TYPE_BINARY;
    snprintf(document->type_name, sizeof(document->type_name), "%s", xx_format_file_type_to_string(document->file_type));

    /* the format provider: the best detect score */
    for (i = 0; i < count; ++i) {
        const xxfv_provider *provider = xxfv_provider_at(i);
        int score;
        if (provider == xxfv_provider_generic() || !provider->detect || provider->abi != XXFV_PROVIDER_ABI) continue;
        score = provider->detect(document);
        if (score > best) {
            best = score;
            document->format = provider;
        }
    }
    if (document->options.primary) {
        snprintf(document->primary, sizeof(document->primary), "%s", document->options.primary);
        document->is_primary = document->format && !strcmp(document->format->name, document->primary);
        if (!document->is_primary) {
            const xxfv_provider *wanted = xxfv_provider_find(document->primary);
            snprintf(document->primary_note, sizeof(document->primary_note), "not a %s file (detected as %s); %s", wanted ? wanted->title : document->primary,
                     document->type_name, document->format ? "showing its own pages and the generic pages" : "showing the generic pages");
        }
    } else document->is_primary = 1;

    if (document->format && document->format->create_reader) {
        document->reader = document->format->create_reader(document);
        document->free_reader = document->format->free_reader;
    }
    if (!document->reader) generic_reader(document);
    if (document->reader && !xx_format_handle_base_info(document->reader, NULL)) close_reader(document);
    document->arch = document->reader ? xx_format_get_arch(document->reader) : XX_ARCH_UNKNOWN;
    {
        const xx_memory_map *map = xxfv_document_memory_map(document);
        if (map && map->entry_point_address != XX_INVALID_ADDRESS && map->entry_point_address) document->entry = map->entry_point_address;
        if (map && document->arch == XX_ARCH_UNKNOWN) document->arch = map->arch;
    }

    /* the root, then the provider states and pages */
    if (node_new(document) != XXFV_ROOT || !(document->nodes[0].title = xxfv_strdup(""))) {
        xxfv_document_close(document);
        return XXFV_NO_MEMORY;
    }
    for (i = 0; i < count && i < XXFV_MAX_PROVIDERS; ++i) {
        const xxfv_provider *provider = xxfv_provider_at(i);
        if (provider != document->format && provider != xxfv_provider_generic()) continue;
        if (provider->open && provider->open(document, &document->states[i]) != XXFV_OK) {
            /* the provider could not read the file: generic pages only */
            if (provider == document->format) {
                snprintf(document->primary_note, sizeof(document->primary_note), "the %s pages cannot be read; showing the generic pages", provider->title);
                document->is_primary = 0;
                document->format = NULL;
            }
            continue;
        }
        document->opened[i] = 1;
    }
    /* Overview first (generic), the format pages, then the generic pages */
    {
        const xxfv_provider *generic = xxfv_provider_generic();
        size_t g = xxfv_provider_index(generic), f = document->format ? xxfv_provider_index(document->format) : SIZE_MAX;
        xxfv_status status = XXFV_OK;
        if (xxfv_node_add(document, XXFV_ROOT, "Overview", XXFV_VIEW_FIELDS, generic, 0, 0, xxfv_range_make(0, document->size, XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
            status = XXFV_NO_MEMORY;
        if (status == XXFV_OK && f < XXFV_MAX_PROVIDERS && document->opened[f] && document->format->build_tree)
            status = document->format->build_tree(document, document->states[f], XXFV_ROOT);
        if (status == XXFV_OK && g < XXFV_MAX_PROVIDERS && generic->build_tree) status = generic->build_tree(document, document->states[g], XXFV_ROOT);
        if (status != XXFV_OK) {
            set_error(error, error_size, "cannot build the page tree of %s", path);
            xxfv_document_close(document);
            return status;
        }
    }
    *out = document;
    return XXFV_OK;
}

void xxfv_document_close(xxfv_document *document)
{
    size_t i, count;
    if (!document) return;
    count = xxfv_provider_count();
    for (i = 0; i < count && i < XXFV_MAX_PROVIDERS; ++i) {
        const xxfv_provider *provider = xxfv_provider_at(i);
        if (document->opened[i] && provider->close) provider->close(document->states[i]);
        document->states[i] = NULL;
    }
    xxfv_records_free(document);
    xxfv_structs_free(document);
    xxfv_strings_free(document);
    close_reader(document);
    if (document->device && document->device != document->file) (void)xx_io_close(document->device);
    if (document->file) (void)xx_io_close(document->file);
    for (i = 0; i < document->node_count; ++i) free(document->nodes[i].title);
    free(document->nodes);
    free(document->path);
    free(document);
}

const char *xxfv_document_path(const xxfv_document *document)
{
    return document ? document->path : "";
}

xx_io_device *xxfv_document_device(const xxfv_document *document)
{
    return document ? document->device : NULL;
}

int64_t xxfv_document_size(const xxfv_document *document)
{
    return document ? document->size : 0;
}

xx_file_type_t xxfv_document_file_type(const xxfv_document *document)
{
    return document ? document->file_type : XX_FILE_TYPE_UNKNOWN;
}

const char *xxfv_document_type_name(const xxfv_document *document)
{
    return document ? document->type_name : "";
}

Abstractformat *xxfv_document_reader(const xxfv_document *document)
{
    return document ? document->reader : NULL;
}

const xxfv_provider *xxfv_document_format_provider(const xxfv_document *document)
{
    return document ? document->format : NULL;
}

int xxfv_document_is_primary(const xxfv_document *document)
{
    return document ? document->is_primary : 0;
}

const char *xxfv_document_primary_note(const xxfv_document *document)
{
    return document ? document->primary_note : "";
}

void *xxfv_document_provider_state(const xxfv_document *document, const xxfv_provider *provider)
{
    size_t index = xxfv_provider_index(provider);
    return document && index < XXFV_MAX_PROVIDERS ? document->states[index] : NULL;
}

xx_arch_t xxfv_document_arch(const xxfv_document *document)
{
    return document ? document->arch : XX_ARCH_UNKNOWN;
}

void xxfv_document_set_arch(xxfv_document *document, xx_arch_t arch)
{
    if (document) document->arch = arch;
}

uint64_t xxfv_document_entry(const xxfv_document *document)
{
    return document ? document->entry : XXFV_NO_ADDRESS;
}

void xxfv_document_set_entry(xxfv_document *document, uint64_t address)
{
    if (document) document->entry = address;
}

const xx_memory_map *xxfv_document_memory_map(xxfv_document *document)
{
    if (!document) return NULL;
    /* Readers own this cache and inspections may invalidate it or select
     * another map mode. Revalidate positive results through the reader;
     * retain negative caching for readers that cannot construct a map. */
    if (!document->map_tried || (document->map && document->reader)) {
        document->map_tried = 1;
        if (document->reader) document->map = xx_format_get_memory_map(document->reader, XX_MEMORY_MAP_MODE_UNKNOWN, NULL);
    }
    return document->map;
}

int64_t xxfv_document_address_to_offset(xxfv_document *document, uint64_t address)
{
    const xx_memory_map *map = xxfv_document_memory_map(document);
    if (!map || address == XXFV_NO_ADDRESS) return XXFV_NO_OFFSET;
    return xx_memory_map_address_to_offset(map, address);
}

uint64_t xxfv_document_offset_to_address(xxfv_document *document, int64_t offset)
{
    const xx_memory_map *map = xxfv_document_memory_map(document);
    uint64_t address;
    if (!map || offset < 0) return XXFV_NO_ADDRESS;
    address = xx_memory_map_offset_to_address(map, offset);
    return address == XX_INVALID_ADDRESS ? XXFV_NO_ADDRESS : address;
}
