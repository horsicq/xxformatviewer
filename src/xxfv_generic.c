/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The generic provider: pages every file gets, whatever its format.
 * Overview (first), then after the format pages: Memory map, Imports,
 * Exports, Resources (by type), Symbols, Strings, Entropy, Hashes, Hex,
 * Disassembly (entry point) and Structures (DataStructs, by name). */
#include "xxfv_internal.h"

#include <xxfclib/formats/xx_memory_map.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    G_OVERVIEW = 0,
    G_MEMORY_MAP,
    G_IMPORTS,
    G_EXPORTS,
    G_RESOURCES,
    G_RESOURCE_TYPE,
    G_RESOURCE,
    G_SYMBOLS,
    G_STRINGS,
    G_ENTROPY,
    G_HASHES,
    G_HEX,
    G_DISASM,
    G_STRUCTURES,
    G_STRUCT_NAME,
    G_STRUCT
};

#define ENTROPY_BLOCKS 64

static const xxfv_provider *self(void)
{
    return &xxfv_provider_generic_pages;
}

static void hex_or_empty(char *out, size_t size, int64_t value)
{
    if (value < 0) out[0] = 0;
    else snprintf(out, size, "0x%llX", (unsigned long long)value);
}

static void address_or_empty(char *out, size_t size, uint64_t value)
{
    if (value == XXFV_NO_ADDRESS) out[0] = 0;
    else snprintf(out, size, "0x%llX", (unsigned long long)value);
}

static const char *part_name(xx_file_part_t part)
{
    if (part & XX_FILE_PART_HEADER) return "header";
    if (part & XX_FILE_PART_SECTION) return "section";
    if (part & XX_FILE_PART_SEGMENT) return "segment";
    if (part & XX_FILE_PART_OVERLAY) return "overlay";
    if (part & XX_FILE_PART_RESOURCE) return "resource";
    if (part & XX_FILE_PART_DEBUG) return "debug";
    if (part & XX_FILE_PART_SIGNATURE) return "signature";
    if (part & XX_FILE_PART_OBJECT) return "object";
    if (part & XX_FILE_PART_STREAM) return "stream";
    if (part & XX_FILE_PART_REGION) return "region";
    if (part & XX_FILE_PART_FOOTER) return "footer";
    if (part & XX_FILE_PART_TABLE) return "table";
    if (part & XX_FILE_PART_DATA) return "data";
    return "";
}

/* ------------------------------------------------------------------ tree */

static int64_t entry_extent(xxfv_document *document, int64_t offset)
{
    const xx_memory_map *map = xxfv_document_memory_map(document);
    const xx_memory_record *record = map ? xx_memory_map_record_by_offset(map, offset) : NULL;
    int64_t size = 0x1000;
    if (record && record->offset >= 0 && record->size > 0 && offset >= record->offset && offset - record->offset < record->size)
        size = record->offset + record->size - offset;
    if (size > document->size - offset) size = document->size - offset;
    return size;
}

static xxfv_status generic_build(xxfv_document *document, void *state, size_t parent)
{
    const xxfv_provider *p = self();
    const xx_memory_map *map = xxfv_document_memory_map(document);
    uint64_t entry = xxfv_document_entry(document);
    int64_t entry_offset = xxfv_document_address_to_offset(document, entry);
    (void)state;
#define ADD(title, view, tag, range)                                                                       \
    if (xxfv_node_add(document, parent, title, view, p, tag, 0, range) == XXFV_NO_NODE) return XXFV_NO_MEMORY
    if (map && map->record_count) {
        ADD("Memory map", XXFV_VIEW_MEMORY_MAP, G_MEMORY_MAP, xxfv_range_none());
    }
    if (xxfv_document_record_total(document, XXFV_VIEW_IMPORTS)) {
        ADD("Imports", XXFV_VIEW_IMPORTS, G_IMPORTS, xxfv_range_none());
    }
    if (xxfv_document_record_total(document, XXFV_VIEW_EXPORTS)) {
        ADD("Exports", XXFV_VIEW_EXPORTS, G_EXPORTS, xxfv_range_none());
    }
    if (xxfv_document_record_total(document, XXFV_VIEW_RESOURCES)) {
        size_t node = xxfv_node_add(document, parent, "Resources", XXFV_VIEW_RESOURCES, p, G_RESOURCES, 0, xxfv_range_none());
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_LAZY);
    }
    if (xxfv_document_record_total(document, XXFV_VIEW_SYMBOLS)) {
        ADD("Symbols", XXFV_VIEW_SYMBOLS, G_SYMBOLS, xxfv_range_none());
    }
    ADD("Strings", XXFV_VIEW_STRINGS, G_STRINGS, xxfv_range_none());
    ADD("Entropy", XXFV_VIEW_ENTROPY, G_ENTROPY, xxfv_range_make(0, xxfv_document_size(document), XXFV_NO_ADDRESS));
    ADD("Hashes", XXFV_VIEW_HASHES, G_HASHES, xxfv_range_make(0, xxfv_document_size(document), XXFV_NO_ADDRESS));
    ADD("Hex", XXFV_VIEW_HEX, G_HEX, xxfv_range_make(0, xxfv_document_size(document), XXFV_NO_ADDRESS));
    if (entry != XXFV_NO_ADDRESS && entry_offset >= 0 && entry_offset < xxfv_document_size(document)) {
        ADD("Disassembly", XXFV_VIEW_DISASM, G_DISASM, xxfv_range_make(entry_offset, entry_extent(document, entry_offset), entry));
    }
    if (xxfv_document_reader(document)) {
        size_t node = xxfv_node_add(document, parent, "Structures", XXFV_VIEW_GROUP, p, G_STRUCTURES, 0, xxfv_range_none());
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_LAZY);
    }
#undef ADD
    return XXFV_OK;
}

/* The child of parent titled `title`, XXFV_NO_NODE when none. */
static size_t child_named(const xxfv_document *document, size_t parent, const char *title)
{
    size_t child;
    for (child = xxfv_node_get(document, parent)->first_child; child != XXFV_NO_NODE; child = xxfv_node_get(document, child)->next_sibling)
        if (!strcmp(xxfv_node_get(document, child)->title, title)) return child;
    return XXFV_NO_NODE;
}

static const char *resource_part(const char *name, uint32_t id, char *buffer, size_t size)
{
    if (name && *name) return name;
    if (id == UINT32_MAX) return "?";
    snprintf(buffer, size, "%u", (unsigned)id);
    return buffer;
}

static const char *resource_type_title(const xx_resource_record *r, char *buffer, size_t size)
{
    return resource_part(r->type_name, r->type_id, buffer, size);
}

static xxfv_status expand_resources(xxfv_document *document, size_t node)
{
    const xxfv_records *records = xxfv_document_records(document, XXFV_VIEW_RESOURCES);
    size_t i;
    /* one child per type, in the order of first appearance */
    for (i = 0; records && i < records->resource_count; ++i) {
        char buffer[32];
        const char *type = resource_type_title(&records->resources[i], buffer, sizeof(buffer));
        if (child_named(document, node, type) != XXFV_NO_NODE) continue;
        if (xxfv_node_add(document, node, type, XXFV_VIEW_TABLE, self(), G_RESOURCE_TYPE, i, xxfv_range_none()) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
    /* leaves under their type */
    for (i = 0; records && i < records->resource_count; ++i) {
        const xx_resource_record *r = &records->resources[i];
        char type_buffer[32], name_buffer[32], language_buffer[32], title[600];
        const char *type = resource_type_title(r, type_buffer, sizeof(type_buffer));
        size_t child = child_named(document, node, type);
        if (child == XXFV_NO_NODE) continue;
        snprintf(title, sizeof(title), "%s [%s] #%zu", resource_part(r->name, r->name_id, name_buffer, sizeof(name_buffer)),
                 resource_part(r->language_name, r->language_id, language_buffer, sizeof(language_buffer)), i);
        if (xxfv_node_add(document, child, title, XXFV_VIEW_HEX, self(), G_RESOURCE, i, xxfv_range_make(r->offset, r->size, xxfv_document_offset_to_address(document, r->offset))) ==
            XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status expand_structures(xxfv_document *document, size_t node)
{
    size_t i, count = xxfv_struct_count(document);
    for (i = 0; i < count; ++i) {
        const xxfv_struct *s = xxfv_struct_at(document, i);
        if (s->occurrence || child_named(document, node, s->name) != XXFV_NO_NODE) continue; /* the first occurrence names the group */
        {
            size_t child = xxfv_node_add(document, node, s->name, XXFV_VIEW_TABLE, self(), G_STRUCT_NAME, i, xxfv_range_none());
            if (child == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            xxfv_node_set_flags(document, child, XXFV_NODE_LAZY);
        }
    }
    if (!count && xxfv_struct_error(document)[0]) xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
    return XXFV_OK;
}

static xxfv_status expand_struct_name(xxfv_document *document, size_t node)
{
    const xxfv_struct *first = xxfv_struct_at(document, (size_t)xxfv_node_get(document, node)->index);
    size_t i, count = xxfv_struct_count(document);
    char name[256];
    if (!first) return XXFV_NOT_FOUND;
    snprintf(name, sizeof(name), "%s", first->name);
    for (i = 0; i < count; ++i) {
        const xxfv_struct *s = xxfv_struct_at(document, i);
        char title[320];
        if (strcmp(s->name, name)) continue;
        snprintf(title, sizeof(title), "#%zu @0x%llX", s->occurrence, (unsigned long long)(s->data.offset >= 0 ? s->data.offset : 0));
        if (xxfv_node_add(document, node, title, XXFV_VIEW_STRUCT, self(), G_STRUCT, i,
                          xxfv_range_make(s->data.offset, s->data.total_size, s->data.address >= 0 ? (uint64_t)s->data.address : XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status generic_expand(xxfv_document *document, void *state, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    (void)state;
    if (n->tag == G_RESOURCES) return expand_resources(document, node);
    if (n->tag == G_STRUCTURES) return expand_structures(document, node);
    if (n->tag == G_STRUCT_NAME) return expand_struct_name(document, node);
    return XXFV_OK;
}

/* ------------------------------------------------------------------ fill */

static xxfv_status fill_overview(xxfv_document *document, xxfv_content *content)
{
    const xx_memory_map *map = xxfv_document_memory_map(document);
    const xxfv_provider *format = xxfv_document_format_provider(document);
    xxfv_range none = xxfv_range_none();
    uint64_t entry = xxfv_document_entry(document);
    xxfv_content_field(content, "File", NULL, none, "%s", xxfv_document_path(document));
    xxfv_content_field(content, "Size", NULL, xxfv_range_make(0, xxfv_document_size(document), XXFV_NO_ADDRESS), "%lld (0x%llX)",
                       (long long)xxfv_document_size(document), (unsigned long long)xxfv_document_size(document));
    xxfv_content_field(content, "Type", "xxfclib detection", none, "%s", xxfv_document_type_name(document));
    xxfv_content_field(content, "Pages", NULL, none, "%s", format ? format->title : "generic");
    if (xxfv_document_primary_note(document)[0]) xxfv_content_field(content, "Note", NULL, none, "%s", xxfv_document_primary_note(document));
    xxfv_content_field(content, "Architecture", NULL, none, "%s", xx_arch_to_string(xxfv_document_arch(document)));
    if (map) {
        xxfv_content_field(content, "Endianness", NULL, none, "%s", map->endian == XX_ENDIAN_BIG ? "big" : map->endian == XX_ENDIAN_LITTLE ? "little" : "unknown");
        if (map->module_address != XX_INVALID_ADDRESS) xxfv_content_field(content, "Image base", NULL, none, "0x%llX", (unsigned long long)map->module_address);
        if (map->image_size > 0) xxfv_content_field(content, "Image size", NULL, none, "0x%llX", (unsigned long long)map->image_size);
    }
    if (entry != XXFV_NO_ADDRESS) {
        int64_t offset = xxfv_document_address_to_offset(document, entry);
        xxfv_content_field(content, "Entry point", offset >= 0 ? "file offset in Offset" : "not in the file", xxfv_range_make(offset, 0, entry), "0x%llX",
                           (unsigned long long)entry);
    }
    if (format && format->overview) format->overview(document, xxfv_document_provider_state(document, format), content);
    return XXFV_OK;
}

static xxfv_status fill_memory_map(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Name", "Type", "Offset", "Size", "Address", "Flags"};
    const xx_memory_map *map = xxfv_document_memory_map(document);
    size_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_MEMORY_MAP, 6, titles)) return XXFV_NO_MEMORY;
    if (!map) return XXFV_OK;
    for (i = 0; i < map->record_count; ++i) {
        const xx_memory_record *r = &map->records[i];
        char offset[32], size[32], address[32], flags[32];
        const char *cells[6];
        hex_or_empty(offset, sizeof(offset), r->offset);
        hex_or_empty(size, sizeof(size), r->size);
        address_or_empty(address, sizeof(address), r->address == XX_INVALID_ADDRESS ? XXFV_NO_ADDRESS : r->address);
        snprintf(flags, sizeof(flags), "%s%s", r->is_virtual ? "virtual" : "", r->is_invisible ? (r->is_virtual ? ",invisible" : "invisible") : "");
        cells[0] = r->name;
        cells[1] = part_name(r->file_part);
        cells[2] = offset;
        cells[3] = size;
        cells[4] = address;
        cells[5] = flags;
        if (xxfv_content_row(content, cells, xxfv_range_make(r->is_virtual ? -1 : r->offset, r->size, r->address == XX_INVALID_ADDRESS ? XXFV_NO_ADDRESS : r->address)) ==
            SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static void total_note(xxfv_content *content, size_t shown, uint64_t total)
{
    if (!shown && total) xxfv_content_set_note(content, "%llu records; the reader reports the count only (no record list)", (unsigned long long)total);
    else if ((uint64_t)shown < total) xxfv_content_set_note(content, "first %zu of %llu records", shown, (unsigned long long)total);
}

static xxfv_status fill_imports(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Library", "Name", "Demangled", "Ordinal", "Hint", "Delay", "IAT address", "IAT offset"};
    const xxfv_records *r = xxfv_document_records(document, XXFV_VIEW_IMPORTS);
    size_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_IMPORTS, 8, titles)) return XXFV_NO_MEMORY;
    for (i = 0; r && i < r->import_count; ++i) {
        const xx_import_record *x = &r->imports[i];
        char ordinal[32] = "", hint[32] = "", address[32], offset[32];
        char *demangled = xxfv_demangle(x->name);
        const char *cells[8];
        size_t row;
        if (x->by_ordinal) snprintf(ordinal, sizeof(ordinal), "%llu", (unsigned long long)x->ordinal);
        else snprintf(hint, sizeof(hint), "%u", (unsigned)x->hint);
        address_or_empty(address, sizeof(address), x->address);
        hex_or_empty(offset, sizeof(offset), x->offset);
        cells[0] = x->library_name;
        cells[1] = x->name;
        cells[2] = demangled ? demangled : "";
        cells[3] = ordinal;
        cells[4] = hint;
        cells[5] = x->is_delay ? "yes" : "";
        cells[6] = address;
        cells[7] = offset;
        row = xxfv_content_row(content, cells, xxfv_range_make(x->offset, x->offset >= 0 ? 8 : 0, x->address));
        free(demangled);
        if (row == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    total_note(content, r ? r->import_count : 0, xxfv_document_record_total(document, XXFV_VIEW_IMPORTS));
    return XXFV_OK;
}

static xxfv_status fill_exports(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Ordinal", "Name", "Demangled", "Address", "Offset", "Forwarder"};
    const xxfv_records *r = xxfv_document_records(document, XXFV_VIEW_EXPORTS);
    size_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_EXPORTS, 6, titles)) return XXFV_NO_MEMORY;
    for (i = 0; r && i < r->export_count; ++i) {
        const xx_export_record *x = &r->exports[i];
        char ordinal[32] = "", address[32], offset[32];
        char *demangled = xxfv_demangle(x->name);
        const char *cells[6];
        size_t row;
        if (x->ordinal != UINT64_MAX) snprintf(ordinal, sizeof(ordinal), "%llu", (unsigned long long)x->ordinal);
        address_or_empty(address, sizeof(address), x->address);
        hex_or_empty(offset, sizeof(offset), x->offset);
        cells[0] = ordinal;
        cells[1] = x->name;
        cells[2] = demangled ? demangled : "";
        cells[3] = address;
        cells[4] = offset;
        cells[5] = x->forwarder;
        row = xxfv_content_row(content, cells, xxfv_range_make(x->offset, 0, x->address));
        free(demangled);
        if (row == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    total_note(content, r ? r->export_count : 0, xxfv_document_record_total(document, XXFV_VIEW_EXPORTS));
    return XXFV_OK;
}

static xxfv_status resource_rows(xxfv_document *document, xxfv_content *content, const char *type_filter)
{
    static const char *const titles[] = {"Type", "Name", "Language", "Offset", "Size", "Code page"};
    const xxfv_records *r = xxfv_document_records(document, XXFV_VIEW_RESOURCES);
    size_t i;
    if (!xxfv_content_columns(content, type_filter ? XXFV_VIEW_TABLE : XXFV_VIEW_RESOURCES, 6, titles)) return XXFV_NO_MEMORY;
    for (i = 0; r && i < r->resource_count; ++i) {
        const xx_resource_record *x = &r->resources[i];
        char type[32], name[32], language[32], offset[32], size[32], code_page[16];
        const char *cells[6];
        cells[0] = resource_type_title(x, type, sizeof(type));
        if (type_filter && strcmp(cells[0], type_filter)) continue;
        cells[1] = resource_part(x->name, x->name_id, name, sizeof(name));
        cells[2] = resource_part(x->language_name, x->language_id, language, sizeof(language));
        hex_or_empty(offset, sizeof(offset), x->offset);
        hex_or_empty(size, sizeof(size), x->size);
        snprintf(code_page, sizeof(code_page), "%u", (unsigned)x->code_page);
        cells[3] = offset;
        cells[4] = size;
        cells[5] = code_page;
        if (xxfv_content_row(content, cells, xxfv_range_make(x->offset, x->size, xxfv_document_offset_to_address(document, x->offset))) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (!type_filter) total_note(content, r ? r->resource_count : 0, xxfv_document_record_total(document, XXFV_VIEW_RESOURCES));
    return XXFV_OK;
}

static const char *symbol_kind(xx_symbol_kind_t kind)
{
    switch (kind) {
        case XX_SYMBOL_KIND_FUNCTION: return "function";
        case XX_SYMBOL_KIND_DATA: return "data";
        case XX_SYMBOL_KIND_SECTION: return "section";
        case XX_SYMBOL_KIND_FILE: return "file";
        case XX_SYMBOL_KIND_LABEL: return "label";
        default: return "";
    }
}

static xxfv_status fill_symbols(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Name", "Demangled", "Address", "Size", "Kind", "Binding", "Section", "Offset"};
    const xxfv_records *r = xxfv_document_records(document, XXFV_VIEW_SYMBOLS);
    size_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_SYMBOLS, 8, titles)) return XXFV_NO_MEMORY;
    for (i = 0; r && i < r->symbol_count; ++i) {
        const xx_symbol_record *x = &r->symbols[i];
        char address[32], size[32], section[16], offset[32];
        char *demangled = xxfv_demangle(x->name);
        const char *cells[8];
        size_t row;
        address_or_empty(address, sizeof(address), x->address);
        snprintf(size, sizeof(size), "%llu", (unsigned long long)x->size);
        snprintf(section, sizeof(section), "%d", (int)x->section_number);
        hex_or_empty(offset, sizeof(offset), x->offset);
        cells[0] = x->name;
        cells[1] = demangled ? demangled : "";
        cells[2] = address;
        cells[3] = size;
        cells[4] = symbol_kind(x->kind);
        cells[5] = x->binding == XX_SYMBOL_BINDING_LOCAL ? "local" : x->binding == XX_SYMBOL_BINDING_GLOBAL ? "global" : x->binding == XX_SYMBOL_BINDING_WEAK ? "weak" : "";
        cells[6] = section;
        cells[7] = offset;
        row = xxfv_content_row(content, cells, xxfv_range_make(x->offset, (int64_t)x->size, x->address));
        free(demangled);
        if (row == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    total_note(content, r ? r->symbol_count : 0, xxfv_document_record_total(document, XXFV_VIEW_SYMBOLS));
    return XXFV_OK;
}

static xxfv_status fill_strings(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Offset", "Address", "Size", "Type", "Text"};
    const xxfv_string *strings = NULL;
    size_t count = 0, i;
    uint64_t total = 0;
    xxfv_status status = xxfv_document_strings(document, &strings, &count, &total);
    if (status != XXFV_OK) return status;
    if (!xxfv_content_columns(content, XXFV_VIEW_STRINGS, 5, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count; ++i) {
        char offset[32], address[32], size[32];
        const char *cells[5];
        uint64_t va = xxfv_document_offset_to_address(document, (int64_t)strings[i].offset);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)strings[i].offset);
        address_or_empty(address, sizeof(address), va);
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)strings[i].byte_size);
        cells[0] = offset;
        cells[1] = address;
        cells[2] = size;
        cells[3] = strings[i].encoding;
        cells[4] = strings[i].text;
        if (xxfv_content_row(content, cells, xxfv_range_make((int64_t)strings[i].offset, (int64_t)strings[i].byte_size, va)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (total > count) xxfv_content_set_note(content, "first %zu of %llu strings", count, (unsigned long long)total);
    return XXFV_OK;
}

static const char *entropy_status(double value)
{
    return value >= 7.2 ? "packed" : value >= 6.5 ? "high" : "";
}

static xxfv_status fill_entropy(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Region", "Offset", "Size", "Entropy", "Status"};
    const xx_memory_map *map = xxfv_document_memory_map(document);
    int64_t size = xxfv_document_size(document);
    size_t i;
    char offset[32], length[32], value[32];
    const char *cells[5];
    double total = xxfv_entropy(document, 0, size);
    if (!xxfv_content_columns(content, XXFV_VIEW_ENTROPY, 5, titles)) return XXFV_NO_MEMORY;
    snprintf(offset, sizeof(offset), "0x0");
    snprintf(length, sizeof(length), "0x%llX", (unsigned long long)size);
    snprintf(value, sizeof(value), "%.5f", total);
    cells[0] = "File";
    cells[1] = offset;
    cells[2] = length;
    cells[3] = value;
    cells[4] = entropy_status(total);
    if (xxfv_content_row(content, cells, xxfv_range_make(0, size, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    for (i = 0; map && i < map->record_count; ++i) {
        const xx_memory_record *r = &map->records[i];
        double e;
        if (r->is_virtual || r->offset < 0 || r->size <= 0 || r->offset >= size) continue;
        e = xxfv_entropy(document, r->offset, r->size > size - r->offset ? size - r->offset : r->size);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)r->offset);
        snprintf(length, sizeof(length), "0x%llX", (unsigned long long)r->size);
        snprintf(value, sizeof(value), "%.5f", e);
        cells[0] = r->name;
        cells[3] = value;
        cells[4] = entropy_status(e);
        if (xxfv_content_row(content, cells, xxfv_range_make(r->offset, r->size, r->address == XX_INVALID_ADDRESS ? XXFV_NO_ADDRESS : r->address)) == SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_hashes(xxfv_document *document, xxfv_content *content)
{
    static const char *const titles[] = {"Algorithm", "Value"};
    const xxfv_hash *hashes = NULL;
    size_t count = 0, i;
    xxfv_status status = xxfv_document_hashes(document, &hashes, &count);
    if (status != XXFV_OK) return status;
    if (!xxfv_content_columns(content, XXFV_VIEW_HASHES, 2, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count; ++i) {
        const char *cells[2];
        cells[0] = hashes[i].algorithm;
        cells[1] = hashes[i].value;
        if (xxfv_content_row(content, cells, xxfv_range_make(0, xxfv_document_size(document), XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_struct_name(xxfv_document *document, size_t node, xxfv_content *content)
{
    static const char *const titles[] = {"Occurrence", "Offset", "Address", "Size", "Type"};
    size_t child;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    for (child = xxfv_node_child(document, node, 0); child != XXFV_NO_NODE; child = xxfv_node_get(document, child)->next_sibling) {
        const xxfv_struct *s = xxfv_struct_at(document, (size_t)xxfv_node_get(document, child)->index);
        char occurrence[24], offset[32], address[32], size[32];
        const char *cells[5];
        if (!s) continue;
        snprintf(occurrence, sizeof(occurrence), "%zu", s->occurrence);
        hex_or_empty(offset, sizeof(offset), s->data.offset);
        hex_or_empty(address, sizeof(address), s->data.address);
        hex_or_empty(size, sizeof(size), s->data.total_size);
        cells[0] = occurrence;
        cells[1] = offset;
        cells[2] = address;
        cells[3] = size;
        cells[4] = xx_data_struct_type_to_string(s->data.type);
        if (xxfv_content_row(content, cells, xxfv_node_get(document, child)->range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status generic_fill(xxfv_document *document, void *state, size_t node, xxfv_content *content)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    (void)state;
    switch (n->tag) {
        case G_OVERVIEW: return fill_overview(document, content);
        case G_MEMORY_MAP: return fill_memory_map(document, content);
        case G_IMPORTS: return fill_imports(document, content);
        case G_EXPORTS: return fill_exports(document, content);
        case G_RESOURCES: return resource_rows(document, content, NULL);
        case G_RESOURCE_TYPE: return resource_rows(document, content, n->title);
        case G_SYMBOLS: return fill_symbols(document, content);
        case G_STRINGS: return fill_strings(document, content);
        case G_ENTROPY: return fill_entropy(document, content);
        case G_HASHES: return fill_hashes(document, content);
        case G_RESOURCE:
        case G_HEX:
            content->view = XXFV_VIEW_HEX;
            content->range = n->range;
            if (!xxfv_range_has_bytes(&n->range)) xxfv_content_set_note(content, "no bytes in the file");
            return XXFV_OK;
        case G_DISASM:
            content->view = XXFV_VIEW_DISASM;
            content->range = n->range;
            if (xxfv_disasm_default_mode(document) >= xxfv_disasm_mode_count())
                xxfv_content_set_note(content, "Disassembly is unavailable for this architecture");
            else xxfv_content_set_note(content, "entry point, %s", xxfv_disasm_mode_name(xxfv_disasm_default_mode(document)));
            return XXFV_OK;
        case G_STRUCTURES:
            if (!xxfv_struct_count(document) && xxfv_struct_error(document)[0]) {
                xxfv_status status = XXFV_UNSUPPORTED;
                return status;
            }
            return XXFV_UNSUPPORTED; /* the default folder listing */
        case G_STRUCT_NAME: return fill_struct_name(document, node, content);
        case G_STRUCT: return xxfv_struct_fill(document, (size_t)n->index, content);
        default: return XXFV_UNSUPPORTED;
    }
}

const xxfv_provider xxfv_provider_generic_pages = {
    XXFV_PROVIDER_ABI, "generic", "Generic", NULL, NULL, NULL, NULL, NULL, generic_build, generic_expand, generic_fill, NULL};

/* The entropy curve of the whole file for the GUI entropy widget. */
int xxfv_entropy_blocks(xxfv_document *document, double *values, size_t count);
int xxfv_entropy_blocks(xxfv_document *document, double *values, size_t count)
{
    int64_t size = xxfv_document_size(document), block;
    size_t i;
    if (!count || size <= 0) return 0;
    block = (size + (int64_t)count - 1) / (int64_t)count;
    if (block <= 0) block = 1;
    for (i = 0; i < count; ++i) {
        int64_t offset = (int64_t)i * block;
        values[i] = offset < size ? xxfv_entropy(document, offset, block > size - offset ? size - offset : block) : 0.0;
    }
    return 1;
}
