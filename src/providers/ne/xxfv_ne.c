/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* NE pages. Headers and SPEC tables use the reader's DataStructs ids;
 * segments and entries use its parsed records; module references, entry
 * names, raw relocations (with their patch chains), OS/2 resources and
 * iterated-segment expansion use the reader's typed NE cursors. Only text
 * rendering of names is local. Every range is clipped to the input. */
#include "xxformatviewer/xxformatviewer.h"
#include <xxfclib/formats/executable/ne/xx_ne.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const xxfv_provider xxfv_provider_ne;
#define NE_ROWS 20000u
#define NE_CHILDREN 512u
#define NE_RELOC_CHILDREN 128u
#define NE_CHAIN_SITES 32u
#define NE_EXPANDED_TEXT 65536u
enum { N_STRUCT = 1, N_HEX, N_DISASM, N_SEGMENTS, N_SEGMENT, N_ENTRIES,
       N_MODULES, N_RELOCS, N_RELOC, N_RESOURCES, N_ITERATIONS, N_EXPANDED };

static uint16_t u16(const unsigned char *b)
{
    return (uint16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
}

static xxfv_range span(xxfv_document *d, int64_t at, int64_t size)
{
    int64_t total = xxfv_document_size(d);
    uint64_t address;
    if (at < 0 || at > total || size < 0) return xxfv_range_none();
    if (size > total - at) size = total - at;
    address = xxfv_document_offset_to_address(d, at);
    return xxfv_range_make(at, size, address);
}

static size_t add(xxfv_document *d, size_t parent, const char *name, xxfv_view view,
                  uint32_t tag, uint64_t index, xxfv_range range)
{
    return xxfv_node_add(d, parent, name, view, &xxfv_provider_ne, tag, index, range);
}

static uint64_t key(uint32_t id, uint32_t occurrence)
{
    return ((uint64_t)id << 32) | occurrence;
}

static int header_offset(xxfv_document *d, uint32_t *offset)
{
    unsigned char dos[64], header[64];
    uint32_t at;
    if (!xxfv_read(d, 0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z') return 0;
    at = (uint32_t)u16(dos + 60) | ((uint32_t)u16(dos + 62) << 16);
    if (xxfv_read(d, at, header, sizeof(header)) && header[0] == 'N' && header[1] == 'E') {
        *offset = at;
        return 1;
    }
    if ((at & 65535u) != at) {
        at &= 65535u;
        if (xxfv_read(d, at, header, sizeof(header)) && header[0] == 'N' && header[1] == 'E') {
            *offset = at;
            return 1;
        }
    }
    return 0;
}

static int ne_detect(xxfv_document *d)
{
    uint32_t offset;
    return header_offset(d, &offset) ? 100 : 0;
}

static Abstractformat *ne_reader(xxfv_document *d)
{
    return xx_ne_to_format(xx_ne_create(xxfv_document_device(d), 0));
}

static void ne_free(Abstractformat *r) { xx_ne_free((xx_ne *)r); }

static xxfv_status ne_open(xxfv_document *d, void **state)
{
    xx_ne *ne = (xx_ne *)xxfv_document_reader(d);
    const xx_ne_entry *first = ne ? xx_ne_get_entry(ne, 0) : NULL;
    /* The reader is document-owned and already parsed. No second parse or
     * provider allocation is needed; no state is shared between documents. */
    *state = ne;
    if (first && first->is_initial) {
        /* A logical offset into iterated data does not identify stored bytes. */
        if (first->is_iterated) xxfv_document_set_entry(d, XXFV_NO_ADDRESS);
    } else if (ne && (ne->initial_cs_ip >> 16)) {
        /* No cached entry table (damaged): ask the segment record directly. */
        const xx_ne_segment *initial = xx_ne_get_segment(ne, (uint16_t)((ne->initial_cs_ip >> 16) - 1u));
        if (initial && (initial->flags & 8u)) xxfv_document_set_entry(d, XXFV_NO_ADDRESS);
    }
    return *state ? XXFV_OK : XXFV_UNSUPPORTED;
}

/* Length-prefixed names have no codepage tag. Render non-ASCII bytes using
 * Latin-1 Unicode scalars, preserving every byte without invalid UTF-8;
 * control bytes become '?'. out needs 2 * length + 1 bytes. */
static void latin1(const char *bytes, size_t length, char *out, size_t capacity)
{
    size_t i, used = 0;
    for (i = 0; i < length && used + 3 < capacity; ++i) {
        unsigned char b = (unsigned char)bytes[i];
        if (b < 32 || b == 127) out[used++] = '?';
        else if (b < 128) out[used++] = (char)b;
        else { out[used++] = (char)(0xc0u | (b >> 6)); out[used++] = (char)(0x80u | (b & 63)); }
    }
    out[used] = 0;
}

/* Extent of a relative table, stopping at the nearest following header table
 * or segment. Do not let a corrupted order create a negative span. */
static xxfv_range table_span(xxfv_document *d, const xx_ne *ne, uint16_t relative)
{
    int64_t at, end = xxfv_document_size(d);
    uint16_t starts[7];
    size_t i;
    if (!relative) return xxfv_range_none();
    at = (int64_t)ne->ne_offset + relative;
    starts[0] = ne->entry_table_offset; starts[1] = ne->segment_table_offset;
    starts[2] = ne->resource_table_offset; starts[3] = ne->resident_name_table_offset;
    starts[4] = ne->module_reference_table_offset; starts[5] = ne->imported_name_table_offset;
    starts[6] = 0;
    for (i = 0; i < 6; ++i) {
        int64_t next = (int64_t)ne->ne_offset + starts[i];
        if (starts[i] && next > at && next < end) end = next;
    }
    if (ne->nonresident_name_table_offset > at && ne->nonresident_name_table_offset < end)
        end = ne->nonresident_name_table_offset;
    for (i = 0; i < ne->parsed_segment_count; ++i) {
        const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)i);
        if (seg && seg->file_offset > at && seg->file_offset < end) end = seg->file_offset;
    }
    return span(d, at, end >= at ? end - at : 0);
}

static xxfv_status ne_build(xxfv_document *d, void *state, size_t parent)
{
    xx_ne *ne = (xx_ne *)state;
    size_t node;
    int64_t overlay, size;
#define ADD(name, view, tag, index, range) \
    do { if (add(d, parent, name, view, tag, index, range) == XXFV_NO_NODE) return XXFV_NO_MEMORY; } while (0)
    ADD("DOS_HEADER", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_DOS_HEADER, 0), span(d, 0, 64));
    ADD("NE_HEADER", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_HEADER, 0), span(d, ne->ne_offset, 64));
    if (ne->ne_offset > 64) ADD("DOS stub", XXFV_VIEW_HEX, N_HEX, 0, span(d, 64, ne->ne_offset - 64));
    node = add(d, parent, "Segments", XXFV_VIEW_TABLE, N_SEGMENTS, 0,
               span(d, (int64_t)ne->ne_offset + ne->segment_table_offset, (int64_t)ne->parsed_segment_count * 8));
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    xxfv_node_set_flags(d, node, XXFV_NODE_LAZY);
    ADD("Entry points", XXFV_VIEW_TABLE, N_ENTRIES, 0,
        ne->entry_table_offset ? span(d, (int64_t)ne->ne_offset + ne->entry_table_offset, ne->parsed_entry_table_size) : xxfv_range_none());
    ADD("Entry table", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_ENTRY_TABLE, 0),
        ne->entry_table_offset ? span(d, (int64_t)ne->ne_offset + ne->entry_table_offset, ne->parsed_entry_table_size) : xxfv_range_none());
    ADD("Resource table", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_RESOURCE_TABLE, 0),
        ne->resource_table_offset != ne->resident_name_table_offset ? table_span(d, ne, ne->resource_table_offset) : xxfv_range_none());
    ADD("Resident names", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_RESIDENT_NAME_TABLE, 0), table_span(d, ne, ne->resident_name_table_offset));
    ADD("Non-resident names", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_NONRESIDENT_NAME_TABLE, 0),
        ne->nonresident_name_table_offset ? span(d, ne->nonresident_name_table_offset, ne->parsed_nonresident_name_table_size) : xxfv_range_none());
    ADD("Module references", XXFV_VIEW_TABLE, N_MODULES, 0,
        ne->module_reference_table_offset ? span(d, (int64_t)ne->ne_offset + ne->module_reference_table_offset, (int64_t)ne->module_reference_count * 2) : xxfv_range_none());
    ADD("Imported names", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_IMPORTED_NAME_TABLE, 0), table_span(d, ne, ne->imported_name_table_offset));
    node = add(d, parent, "Resource data", XXFV_VIEW_GROUP, N_RESOURCES, 0, xxfv_range_none());
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    xxfv_node_set_flags(d, node, XXFV_NODE_LAZY);
    overlay = xx_format_get_overlay_offset(&ne->format);
    size = xx_format_get_overlay_size(&ne->format);
    if (overlay >= 0 && size > 0) ADD("Overlay", XXFV_VIEW_HEX, N_HEX, 0, span(d, overlay, size));
#undef ADD
    return XXFV_OK;
}

static xxfv_range relocations(xxfv_document *d, xx_ne *ne, uint64_t index, uint16_t *declared)
{
    int64_t at;
    if (!xx_ne_get_segment_relocation_table(&ne->format, (uint16_t)(index + 1), &at, declared, NULL)) return xxfv_range_none();
    return span(d, at, 2 + (int64_t)*declared * 8);
}

static xxfv_status ne_expand(xxfv_document *d, void *state, size_t id)
{
    xx_ne *ne = (xx_ne *)state;
    const xxfv_node *original = xxfv_node_get(d, id);
    uint32_t tag;
    uint64_t index;
    xxfv_range range;
    size_t i, count, child;
    char name[80];
    if (!original) return XXFV_INVALID;
    /* Node storage can move when children are added. */
    tag = original->tag; index = original->index; range = original->range;
    if (tag == N_SEGMENTS) {
        count = ne->parsed_segment_count;
        if (count > NE_CHILDREN) count = NE_CHILDREN;
        for (i = 0; i < count; ++i) {
            const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)i);
            snprintf(name, sizeof(name), "Segment %zu", i + 1);
            child = add(d, id, name, XXFV_VIEW_FIELDS, N_SEGMENT, i, span(d, seg->file_offset, seg->file_size));
            if (child == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            xxfv_node_set_flags(d, child, XXFV_NODE_LAZY);
        }
    } else if (tag == N_SEGMENT) {
        const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)index);
        uint16_t declared = 0;
        xxfv_range rel;
        if (!seg) return XXFV_INVALID;
        if (add(d, id, "Header", XXFV_VIEW_STRUCT, N_STRUCT, key(XX_NE_DATA_STRUCT_SEGMENT_TABLE, (uint32_t)index),
                span(d, (int64_t)ne->ne_offset + ne->segment_table_offset + (int64_t)index * 8, 8)) == XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
        if (seg->file_size > 0) {
            if (add(d, id, "Hex", XXFV_VIEW_HEX, N_HEX, index, range) == XXFV_NO_NODE ||
                add(d, id, "Disassembly", XXFV_VIEW_DISASM, N_DISASM, index, range) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            if ((seg->flags & 8u) &&
                (add(d, id, "Iteration records", XXFV_VIEW_TABLE, N_ITERATIONS, index, range) == XXFV_NO_NODE ||
                 add(d, id, "Expanded data", XXFV_VIEW_TEXT, N_EXPANDED, index, xxfv_range_none()) == XXFV_NO_NODE)) return XXFV_NO_MEMORY;
        }
        rel = relocations(d, ne, index, &declared);
        if (seg->flags & 0x100u) {
            child = add(d, id, "Relocations", XXFV_VIEW_TABLE, N_RELOCS, index, rel);
            if (child == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            xxfv_node_set_flags(d, child, XXFV_NODE_LAZY);
        }
    } else if (tag == N_RELOCS && range.offset >= 0 && range.size >= 2) {
        count = (size_t)((range.size - 2) / 8);
        if (count > NE_RELOC_CHILDREN) count = NE_RELOC_CHILDREN;
        for (i = 0; i < count; ++i) {
            snprintf(name, sizeof(name), "Relocation %zu", i + 1);
            if (add(d, id, name, XXFV_VIEW_FIELDS, N_RELOC, index,
                    span(d, range.offset + 2 + (int64_t)i * 8, 8)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        }
    } else if (tag == N_RESOURCES && xx_ne_has_os2_resources(&ne->format, NULL)) {
        xx_ne_os2_resource_state *s = xx_ne_create_os2_resources_reading(&ne->format, NULL);
        for (i = 0; s && s->has_record && i < NE_CHILDREN; ++i) {
            const xx_ne_os2_resource *r = &s->current_record;
            snprintf(name, sizeof(name), "Resource %zu", i + 1);
            if (add(d, id, name, XXFV_VIEW_HEX, N_HEX, i, span(d, r->offset, r->size)) == XXFV_NO_NODE) {
                xx_ne_free_os2_resources_reading(&ne->format, s);
                return XXFV_NO_MEMORY;
            }
            (void)xx_ne_os2_resource_move_to_next(&ne->format, s, NULL);
        }
        xx_ne_free_os2_resources_reading(&ne->format, s);
    } else if (tag == N_RESOURCES) {
        const xxfv_records *records = xxfv_document_records(d, XXFV_VIEW_RESOURCES);
        count = records ? records->resource_count : 0;
        if (count > NE_CHILDREN) count = NE_CHILDREN;
        for (i = 0; i < count; ++i) {
            const xx_resource_record *r = &records->resources[i];
            snprintf(name, sizeof(name), "Resource %zu", i + 1);
            if (add(d, id, name, XXFV_VIEW_HEX, N_HEX, i, span(d, r->offset, r->size)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        }
    }
    return XXFV_OK;
}

static xxfv_status fill_struct(xxfv_document *d, const xxfv_node *n, xxfv_content *c)
{
    size_t found = xxfv_struct_find(d, (uint32_t)(n->index >> 32), NULL, (uint32_t)n->index);
    if (found != SIZE_MAX) return xxfv_struct_fill(d, found, c);
    c->view = XXFV_VIEW_HEX; c->range = n->range;
    xxfv_content_set_note(c, "DataStructs has no structure for this page%s%s", xxfv_struct_error(d)[0] ? ": " : "", xxfv_struct_error(d));
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static xxfv_status fill_segments(xxfv_document *d, xx_ne *ne, xxfv_content *c)
{
    static const char *const titles[] = {"#", "Sector", "File offset", "File size", "Flags", "Minimum allocation", "Kind"};
    size_t i, count = ne->parsed_segment_count;
    if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 7, titles)) return XXFV_NO_MEMORY;
    if (count > NE_ROWS) count = NE_ROWS;
    for (i = 0; i < count; ++i) {
        const xx_ne_segment *s = xx_ne_get_segment(ne, (uint16_t)i);
        char number[24], sector[24], offset[24], size[24], flags[24], allocation[24];
        const char *cells[7];
        snprintf(number, sizeof(number), "%zu", i + 1);
        snprintf(sector, sizeof(sector), "0x%04X", (unsigned)s->sector_offset);
        snprintf(offset, sizeof(offset), "%lld", (long long)s->file_offset);
        snprintf(size, sizeof(size), "%lld", (long long)s->file_size);
        snprintf(flags, sizeof(flags), "0x%04X", (unsigned)s->flags);
        snprintf(allocation, sizeof(allocation), "%u", s->minimum_allocation ? (unsigned)s->minimum_allocation : 65536u);
        cells[0] = number; cells[1] = sector; cells[2] = offset; cells[3] = size;
        cells[4] = flags; cells[5] = allocation; cells[6] = s->flags & 1u ? "Data" : "Code";
        if (xxfv_content_row(c, cells, span(d, s->file_offset, s->file_size)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (count < ne->segment_count || count > NE_CHILDREN)
        xxfv_content_set_note(c, "First %zu of %u declared segments (%u complete); first %u have lazy children", count,
                              (unsigned)ne->segment_count, (unsigned)ne->parsed_segment_count, NE_CHILDREN);
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

/* Ordinal -> first name (resident table first, then non-resident), from the
 * reader's name cursor; at most NE_ROWS records per table are used. */
static int entry_names(xx_ne *ne, char **names, int *limited)
{
    xx_ne_name_state *s = xx_ne_create_names_reading(&ne->format, NULL);
    if (!s) return 0;
    while (s->has_record) {
        const xx_ne_name *r = &s->current_record;
        if (r->index >= NE_ROWS) *limited = 1;
        else if (r->ordinal && !names[r->ordinal]) {
            char *name = (char *)malloc((size_t)r->length * 2 + 1);
            if (!name) { xx_ne_free_names_reading(&ne->format, s); return 0; }
            latin1(r->name, r->length, name, (size_t)r->length * 2 + 4);
            names[r->ordinal] = name;
        }
        (void)xx_ne_name_move_to_next(&ne->format, s, NULL);
    }
    xx_ne_free_names_reading(&ne->format, s);
    return 1;
}

static void free_names(char **names)
{
    size_t i;
    for (i = 0; i < 65536; ++i) free(names[i]);
    free(names);
}

static xxfv_status fill_entries(xxfv_document *d, xx_ne *ne, xxfv_content *c)
{
    static const char *const titles[] = {"Ordinal", "Segment", "Segment offset/value", "File offset", "Movable", "Initial", "Name", "Kind"};
    char **names;
    size_t i, count = ne->entry_count;
    int limited = 0;
    if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    names = (char **)calloc(65536, sizeof(*names));
    if (!names) return XXFV_NO_MEMORY;
    if (!entry_names(ne, names, &limited)) {
        free_names(names);
        return XXFV_NO_MEMORY;
    }
    if (count > NE_ROWS) count = NE_ROWS;
    for (i = 0; i < count; ++i) {
        const xx_ne_entry *e = xx_ne_get_entry(ne, (uint32_t)i);
        char ordinal[24], segment[24] = "", offset[24], file[24] = "";
        const char *cells[8], *name = e->ordinal < 65536 ? names[e->ordinal] : NULL;
        int constant = e->kind == XX_NE_ENTRY_KIND_CONSTANT;
        int iterated = e->is_iterated;
        xxfv_range range = xxfv_range_none();
        snprintf(ordinal, sizeof(ordinal), "%u", (unsigned)e->ordinal);
        if (!constant) snprintf(segment, sizeof(segment), "%u", (unsigned)e->segment_index);
        snprintf(offset, sizeof(offset), "0x%04X", (unsigned)e->segment_offset);
        /* The reader marks entries whose offset names stored, non-iterated bytes. */
        if (e->has_file_offset) range = span(d, (int64_t)e->offset, 1);
        if (range.offset >= 0) snprintf(file, sizeof(file), "%lld", (long long)range.offset);
        cells[0] = ordinal; cells[1] = segment; cells[2] = offset; cells[3] = file;
        cells[4] = e->is_movable ? "yes" : "no"; cells[5] = e->is_initial ? "yes" : "no"; cells[6] = name ? name : "";
        cells[7] = constant ? "Constant" : iterated ? "Iterated" : e->is_initial ? "Initial" : e->is_movable ? "Movable" : "Fixed";
        if (xxfv_content_row(c, cells, range) == SIZE_MAX) { free_names(names); return XXFV_NO_MEMORY; }
    }
    free_names(names);
    if (count < ne->entry_count || limited)
        xxfv_content_set_note(c, "First %zu of %u entry points; ordinal-name lookup limited to %u records per name table", count, (unsigned)ne->entry_count, NE_ROWS);
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static xxfv_status fill_modules(xxfv_document *d, xx_ne *ne, xxfv_content *c)
{
    static const char *const titles[] = {"#", "NameOffset", "Module"};
    xx_ne_module_reference_state *s;
    size_t i = 0;
    (void)d;
    if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 3, titles)) return XXFV_NO_MEMORY;
    s = xx_ne_create_module_references_reading(&ne->format, NULL);
    if (!s) return XXFV_NO_MEMORY;
    for (; s->has_record && i < NE_ROWS; ++i) {
        const xx_ne_module_reference *m = &s->current_record;
        char index[24], offset[24], name[768];
        const char *cells[3];
        snprintf(index, sizeof(index), "%u", (unsigned)m->index); snprintf(offset, sizeof(offset), "0x%04X", (unsigned)m->name_offset);
        if (m->name_valid) latin1(m->name, m->name_length, name, sizeof(name));
        else snprintf(name, sizeof(name), "(invalid name offset)");
        cells[0] = index; cells[1] = offset; cells[2] = name;
        /* Module metadata has no code address; avoid a map scan for every row. */
        if (xxfv_content_row(c, cells, xxfv_range_make(m->offset, 2, XXFV_NO_ADDRESS)) == SIZE_MAX) {
            xx_ne_free_module_references_reading(&ne->format, s);
            return XXFV_NO_MEMORY;
        }
        (void)xx_ne_module_reference_move_to_next(&ne->format, s, NULL);
    }
    xx_ne_free_module_references_reading(&ne->format, s);
    if (i < ne->module_reference_count) xxfv_content_set_note(c, "First %zu of %u declared module references (bounded by input and row limit)", i, (unsigned)ne->module_reference_count);
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static const char *reloc_type(unsigned type)
{
    static const char *const types[] = {"INTERNALREF", "IMPORTORDINAL", "IMPORTNAME", "OSFIXUP"};
    return types[type & 3u];
}

static xxfv_status fill_relocs(xxfv_document *d, xx_ne *ne, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "Address type", "Type", "Additive", "Patch offset", "Target 1", "Target 2"};
    uint16_t declared = 0;
    int64_t at;
    size_t i = 0;
    xx_ne_relocation_state *s;
    if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 7, titles)) return XXFV_NO_MEMORY;
    (void)xx_ne_get_segment_relocation_table(&ne->format, (uint16_t)(n->index + 1), &at, &declared, NULL);
    s = n->range.offset >= 0 ? xx_ne_create_relocations_reading(&ne->format, (uint16_t)(n->index + 1), NULL) : NULL;
    for (; s && s->has_record && i < NE_ROWS; ++i) {
        const xx_ne_relocation *r = &s->current_record;
        char index[24], address[24], patch[24], t1[24], t2[24];
        const char *cells[7];
        snprintf(index, sizeof(index), "%zu", i + 1); snprintf(address, sizeof(address), "0x%02X", (unsigned)r->source_type);
        snprintf(patch, sizeof(patch), "0x%04X", (unsigned)r->source_offset);
        snprintf(t1, sizeof(t1), "0x%04X", (unsigned)r->target1); snprintf(t2, sizeof(t2), "0x%04X", (unsigned)r->target2);
        cells[0] = index; cells[1] = address; cells[2] = reloc_type(r->flags); cells[3] = r->is_additive ? "yes" : "no";
        cells[4] = patch; cells[5] = t1; cells[6] = t2;
        if (xxfv_content_row(c, cells, span(d, r->offset, 8)) == SIZE_MAX) {
            xx_ne_free_relocations_reading(&ne->format, s);
            return XXFV_NO_MEMORY;
        }
        (void)xx_ne_relocation_move_to_next(&ne->format, s, NULL);
    }
    xx_ne_free_relocations_reading(&ne->format, s);
    if (i < declared || i > NE_RELOC_CHILDREN || n->range.offset < 0)
        xxfv_content_set_note(c, "First %zu of %u declared relocations; first %u have lazy detail pages; incomplete data omitted", i, (unsigned)declared, NE_RELOC_CHILDREN);
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static const char *chain_status(xx_ne_chain_status_t status)
{
    switch (status) {
        case XX_NE_CHAIN_END: return "end of chain";
        case XX_NE_CHAIN_LOOP: return "chain loops back to a visited site";
        case XX_NE_CHAIN_OUTSIDE_DATA: return "next link outside the segment data";
        case XX_NE_CHAIN_CAPACITY: return "more sites follow";
        default: return "segment data unavailable";
    }
}

static xxfv_status fill_reloc(xxfv_document *d, xx_ne *ne, const xxfv_node *n, xxfv_content *c)
{
    const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)n->index);
    xx_ne_relocation record;
    const xx_ne_relocation *r = &record;
    int64_t at;
    uint16_t declared;
    uint64_t wanted;
    unsigned type;
    xxfv_range patch = xxfv_range_none();
    if (!xx_ne_get_segment_relocation_table(&ne->format, (uint16_t)(n->index + 1), &at, &declared, NULL) || n->range.offset < at + 2 ||
        (n->range.offset - at - 2) % 8) return XXFV_INPUT_ERROR;
    wanted = (uint64_t)(n->range.offset - at - 2) / 8;
    if (wanted > 0xFFFFu || !xx_ne_get_relocation(&ne->format, (uint16_t)(n->index + 1), (uint32_t)wanted, &record, NULL)) return XXFV_INPUT_ERROR;
    type = r->target_type;
    if (r->source_file_offset >= 0) patch = span(d, r->source_file_offset, 1);
    xxfv_content_field(c, "AddressType", NULL, span(d, n->range.offset, 1), "0x%02X", (unsigned)r->source_type);
    xxfv_content_field(c, "RelocationType", reloc_type(type), span(d, n->range.offset + 1, 1), "0x%02X", (unsigned)r->flags);
    xxfv_content_field(c, "Offset", seg && (seg->flags & 8u) ? "Expanded segment offset; no direct physical position" : "First patch in this segment",
                       patch, "0x%04X", (unsigned)r->source_offset);
    if (type == XX_NE_RELOCATION_INTERNAL_REFERENCE) {
        xxfv_content_field(c, "Segment", r->is_movable_target ? "Movable entry ordinal follows" : "Fixed segment target", span(d, n->range.offset + 4, 2), "%u", (unsigned)r->target_segment);
        xxfv_content_field(c, r->is_movable_target ? "EntryOrdinal" : "TargetOffset", NULL, span(d, n->range.offset + 6, 2), "0x%04X", (unsigned)r->target_offset);
    } else if (type == XX_NE_RELOCATION_IMPORT_ORDINAL || type == XX_NE_RELOCATION_IMPORT_NAME) {
        char name[768] = "(invalid module index)";
        if (r->module_index_valid) {
            if (r->module_name_valid) latin1(r->module_name, r->module_name_length, name, sizeof(name));
            else name[0] = 0;
        }
        xxfv_content_field(c, "ModuleIndex", name, span(d, n->range.offset + 4, 2), "%u", (unsigned)r->module_index);
        name[0] = 0;
        if (type == XX_NE_RELOCATION_IMPORT_NAME && r->name_valid) latin1(r->name, r->name_length, name, sizeof(name));
        xxfv_content_field(c, type == XX_NE_RELOCATION_IMPORT_ORDINAL ? "Ordinal" : "NameOffset", name, span(d, n->range.offset + 6, 2), "0x%04X", (unsigned)r->target2);
    } else {
        xxfv_content_field(c, "FixupType", "OS fixup", span(d, n->range.offset + 4, 2), "0x%04X", (unsigned)r->os_fixup_type);
    }
    {
        uint16_t sites[NE_CHAIN_SITES];
        uint32_t count = 0, i;
        xx_ne_chain_status_t status = xx_ne_get_relocation_chain(&ne->format, r, sites, NE_CHAIN_SITES, &count, NULL);
        xxfv_text list;
        xxfv_text_init(&list);
        xxfv_text_puts(&list, r->is_additive ? "Additive: one site; " : "");
        for (i = 0; i < count; ++i) xxfv_text_printf(&list, "%s0x%04X", i ? " " : "", (unsigned)sites[i]);
        xxfv_text_printf(&list, "%s%s", count ? "; " : "", chain_status(status));
        xxfv_content_field(c, "PatchSites", list.data ? list.data : "", xxfv_range_none(), "%u%s", (unsigned)count, status == XX_NE_CHAIN_CAPACITY ? "+" : "");
        if (list.failed) c->failed = 1;
        xxfv_text_free(&list);
    }
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static xxfv_status fill_iterations(xxfv_document *d, xx_ne *ne, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "File offset", "Count", "Length", "Logical offset", "Logical size", "Pattern"};
    xx_ne_iteration_record *records;
    uint32_t count = 0, size = 0, i;
    xx_ne_expand_status_t status;
    if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 7, titles)) return XXFV_NO_MEMORY;
    records = (xx_ne_iteration_record *)calloc(16384, sizeof(*records));
    if (!records) return XXFV_NO_MEMORY;
    status = xx_ne_get_iteration_records(&ne->format, (uint16_t)(n->index + 1), records, 16384, &count, NULL);
    (void)xx_ne_expand_segment(&ne->format, (uint16_t)(n->index + 1), NULL, 0, &size, NULL);
    for (i = 0; i < count && i < 16384 && i < NE_ROWS; ++i) {
        const xx_ne_iteration_record *r = &records[i];
        char index[24], offset[24], repeat[24], length[24], logical[24], logical_size[24], pattern[64];
        const char *cells[7];
        unsigned char bytes[16];
        size_t k, shown = r->length < sizeof(bytes) ? r->length : sizeof(bytes), used = 0;
        snprintf(index, sizeof(index), "%u", (unsigned)i + 1);
        snprintf(offset, sizeof(offset), "%lld", (long long)r->offset);
        snprintf(repeat, sizeof(repeat), "%u", (unsigned)r->count);
        snprintf(length, sizeof(length), "%u", (unsigned)r->length);
        snprintf(logical, sizeof(logical), "0x%04X", (unsigned)r->logical_offset);
        snprintf(logical_size, sizeof(logical_size), "%u", (unsigned)r->logical_size);
        pattern[0] = 0;
        if (shown && xxfv_read(d, r->data_offset, bytes, shown))
            for (k = 0; k < shown; ++k) used += (size_t)snprintf(pattern + used, sizeof(pattern) - used, "%s%02X", k ? " " : "", bytes[k]);
        if (r->length > shown) snprintf(pattern + used, sizeof(pattern) - used, " ...");
        cells[0] = index; cells[1] = offset; cells[2] = repeat; cells[3] = length; cells[4] = logical; cells[5] = logical_size; cells[6] = pattern;
        if (xxfv_content_row(c, cells, span(d, r->offset, 4 + (int64_t)r->length)) == SIZE_MAX) { free(records); return XXFV_NO_MEMORY; }
    }
    free(records);
    xxfv_content_set_note(c, "%u records expand to %u bytes%s", (unsigned)count, (unsigned)size,
                          status == XX_NE_EXPAND_CLIPPED ? "; clipped at the minimum allocation" :
                          status == XX_NE_EXPAND_TRUNCATED ? "; the stored records end in an incomplete record" :
                          status == XX_NE_EXPAND_ERROR ? "; segment data unavailable" : "");
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

/* Expanded (logical) bytes of an iterated segment as a hex dump; relocations
 * are not applied. */
static xxfv_status fill_expanded(xx_ne *ne, const xxfv_node *n, xxfv_content *c)
{
    unsigned char *bytes = (unsigned char *)malloc(65536);
    uint32_t size = 0, row, k;
    xx_ne_expand_status_t status;
    xxfv_text text;
    if (!bytes) return XXFV_NO_MEMORY;
    status = xx_ne_expand_segment(&ne->format, (uint16_t)(n->index + 1), bytes, 65536, &size, NULL);
    xxfv_text_init(&text);
    if (size > NE_EXPANDED_TEXT) size = NE_EXPANDED_TEXT;
    for (row = 0; row < size; row += 16) {
        xxfv_text_printf(&text, "%04X ", (unsigned)row);
        for (k = 0; k < 16; ++k) {
            if (row + k < size) xxfv_text_printf(&text, " %02X", bytes[row + k]);
            else xxfv_text_puts(&text, "   ");
        }
        xxfv_text_puts(&text, "  ");
        for (k = 0; k < 16 && row + k < size; ++k) {
            char ch = (char)(bytes[row + k] >= 32 && bytes[row + k] < 127 ? bytes[row + k] : '.');
            xxfv_text_append(&text, &ch, 1);
        }
        xxfv_text_puts(&text, "\n");
    }
    free(bytes);
    if (!text.failed && !xxfv_content_set_text(c, text.data ? text.data : "")) text.failed = 1;
    if (text.failed) c->failed = 1;
    xxfv_text_free(&text);
    xxfv_content_set_note(c, "Expanded iterated segment: %u bytes (relocations not applied)%s", (unsigned)size,
                          status == XX_NE_EXPAND_CLIPPED ? "; clipped at the minimum allocation" :
                          status == XX_NE_EXPAND_TRUNCATED ? "; the stored records end in an incomplete record" :
                          status == XX_NE_EXPAND_ERROR ? "; segment data unavailable" : "");
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

static xxfv_status ne_fill(xxfv_document *d, void *state, size_t id, xxfv_content *c)
{
    xx_ne *ne = (xx_ne *)state;
    const xxfv_node *n = xxfv_node_get(d, id);
    if (!n || !ne) return XXFV_INVALID;
    switch (n->tag) {
        case N_STRUCT: return fill_struct(d, n, c);
        case N_HEX: c->view = XXFV_VIEW_HEX; c->range = n->range; return XXFV_OK;
        case N_DISASM: {
            const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)n->index);
            c->view = XXFV_VIEW_DISASM; c->range = n->range;
            if (seg && (seg->flags & 8u))
                xxfv_content_set_note(c, "Stored iteration records, not expanded instructions; see Expanded data");
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        }
        case N_SEGMENTS: return fill_segments(d, ne, c);
        case N_ENTRIES: return fill_entries(d, ne, c);
        case N_MODULES: return fill_modules(d, ne, c);
        case N_RELOCS: return fill_relocs(d, ne, n, c);
        case N_RELOC: return fill_reloc(d, ne, n, c);
        case N_ITERATIONS: return fill_iterations(d, ne, n, c);
        case N_EXPANDED: return fill_expanded(ne, n, c);
        case N_SEGMENT: {
            const xx_ne_segment *seg = xx_ne_get_segment(ne, (uint16_t)n->index);
            if (!seg) return XXFV_INVALID;
            xxfv_content_field(c, "Segment", NULL, n->range, "%llu", (unsigned long long)n->index + 1);
            xxfv_content_field(c, "Sector", NULL, xxfv_range_none(), "0x%04X", (unsigned)seg->sector_offset);
            xxfv_content_field(c, "File offset", NULL, n->range, "%lld", (long long)seg->file_offset);
            xxfv_content_field(c, "File size", "Clipped to file; sector zero has no file data", n->range, "%lld", (long long)seg->file_size);
            xxfv_content_field(c, "Flags", seg->flags & 1u ? "Data segment" : "Code segment", xxfv_range_none(), "0x%04X", (unsigned)seg->flags);
            if (seg->flags & 8u) {
                uint32_t expanded = 0;
                xx_ne_expand_status_t status = xx_ne_expand_segment(&ne->format, (uint16_t)(n->index + 1), NULL, 0, &expanded, NULL);
                xxfv_content_field(c, "Encoding", "Entry and patch offsets refer to expanded data", n->range, "Iterated (stored records)");
                xxfv_content_field(c, "Expanded size", status == XX_NE_EXPAND_OK ? "Logical bytes after iteration" :
                                   status == XX_NE_EXPAND_CLIPPED ? "Clipped at the minimum allocation" :
                                   status == XX_NE_EXPAND_TRUNCATED ? "Stored records end in an incomplete record" : "Segment data unavailable",
                                   xxfv_range_none(), "%u", (unsigned)expanded);
            }
            xxfv_content_field(c, "Minimum allocation", "Zero encodes 65536 bytes", xxfv_range_none(), "%u", seg->minimum_allocation ? (unsigned)seg->minimum_allocation : 65536u);
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        }
        case N_RESOURCES: if (xx_ne_has_os2_resources(&ne->format, NULL)) {
            static const char *const titles[] = {"#", "Type", "Name", "Offset", "Size", "Segment"};
            xx_ne_os2_resource_state *s = xx_ne_create_os2_resources_reading(&ne->format, NULL);
            size_t i;
            if (!s) return XXFV_NO_MEMORY;
            if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 6, titles)) { xx_ne_free_os2_resources_reading(&ne->format, s); return XXFV_NO_MEMORY; }
            for (i = 0; s->has_record && i < NE_CHILDREN; ++i) {
                const xx_ne_os2_resource *r = &s->current_record;
                char index[24], type[24], name[24], offset[24], size[24], segment[24];
                const char *cells[6];
                snprintf(index, sizeof(index), "%zu", i + 1);
                snprintf(type, sizeof(type), "%u", (unsigned)r->type_id);
                snprintf(name, sizeof(name), "%u", (unsigned)r->name_id);
                snprintf(offset, sizeof(offset), "%lld", (long long)r->offset);
                snprintf(size, sizeof(size), "%lld", (long long)r->size);
                snprintf(segment, sizeof(segment), "%u", (unsigned)r->segment_number);
                cells[0] = index; cells[1] = type; cells[2] = name; cells[3] = offset; cells[4] = size; cells[5] = segment;
                if (xxfv_content_row(c, cells, span(d, r->offset, r->size)) == SIZE_MAX) { xx_ne_free_os2_resources_reading(&ne->format, s); return XXFV_NO_MEMORY; }
                (void)xx_ne_os2_resource_move_to_next(&ne->format, s, NULL);
            }
            if (s->has_record) xxfv_content_set_note(c, "First %zu OS/2 resources", i);
            else if (s->damaged) xxfv_content_set_note(c, "OS/2 resource table: %zu records; declared count exceeds the table or segment list", i);
            xx_ne_free_os2_resources_reading(&ne->format, s);
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        } else {
            static const char *const titles[] = {"#", "Type", "Name", "Offset", "Size"};
            const xxfv_records *records = xxfv_document_records(d, XXFV_VIEW_RESOURCES);
            size_t i, total = records ? records->resource_count : 0, count = total;
            if (!xxfv_content_columns(c, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
            if (count > NE_CHILDREN) count = NE_CHILDREN;
            for (i = 0; i < count; ++i) {
                const xx_resource_record *r = &records->resources[i];
                char index[24], type[24], name[24], offset[24], size[24];
                const char *cells[5];
                snprintf(index, sizeof(index), "%zu", i + 1);
                snprintf(type, sizeof(type), "%u", (unsigned)r->type_id);
                snprintf(name, sizeof(name), "%u", (unsigned)r->name_id);
                snprintf(offset, sizeof(offset), "%lld", (long long)r->offset);
                snprintf(size, sizeof(size), "%lld", (long long)r->size);
                cells[0] = index; cells[1] = r->type_name ? r->type_name : type;
                cells[2] = r->name ? r->name : name; cells[3] = offset; cells[4] = size;
                if (xxfv_content_row(c, cells, span(d, r->offset, r->size)) == SIZE_MAX) return XXFV_NO_MEMORY;
            }
            if (total > count) xxfv_content_set_note(c, "First %zu of %zu resources; additional records available on Resources", count, total);
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        }
        default: return XXFV_UNSUPPORTED;
    }
}

static void ne_overview(xxfv_document *d, void *state, xxfv_content *c)
{
    xx_ne *ne = (xx_ne *)state;
    xx_ne_header h;
    if (!ne) return;
    if (!xx_ne_get_header(ne, &h)) {
        /* The reader parsed a header, so this only happens for a changed input. */
        memset(&h, 0, sizeof(h));
        h.segment_count = ne->segment_count; h.module_reference_count = ne->module_reference_count; h.flags = ne->flags;
        h.initial_cs_ip = ne->initial_cs_ip; h.target_os = ne->target_os; h.expected_windows_version = ne->expected_version;
        h.alignment_shift = ne->alignment_shift;
    }
    xxfv_content_field(c, "NE header offset", NULL, span(d, ne->ne_offset, 64), "0x%08X", (unsigned)ne->ne_offset);
    xxfv_content_field(c, "Segments", "Declared count", xxfv_range_none(), "%u", (unsigned)h.segment_count);
    xxfv_content_field(c, "Parsed segments", "Complete segment table records", xxfv_range_none(), "%u", (unsigned)ne->parsed_segment_count);
    xxfv_content_field(c, "Entry points", "Includes initial CS:IP", xxfv_range_none(), "%u", (unsigned)ne->entry_count);
    xxfv_content_field(c, "Module references", NULL, xxfv_range_none(), "%u", (unsigned)h.module_reference_count);
    xxfv_content_field(c, "NE flags", NULL, xxfv_range_none(), "0x%04X", (unsigned)h.flags);
    xxfv_content_field(c, "Initial CS:IP", "Logical entry; iterated data has no direct physical position", span(d, (int64_t)ne->ne_offset + 20, 4),
                       "0x%08X", (unsigned)h.initial_cs_ip);
    xxfv_content_field(c, "Target OS", "1=OS/2, 2=Windows, 3=DOS 4.x, 4=Windows 386, 0x81=Phar Lap, 0x82=BOSS", xxfv_range_none(), "0x%02X", (unsigned)h.target_os);
    xxfv_content_field(c, "Expected version", NULL, xxfv_range_none(), "%u.%u", (unsigned)(h.expected_windows_version >> 8), (unsigned)(h.expected_windows_version & 255));
    xxfv_content_field(c, "Alignment shift", "Effective segment alignment (0 means 9, bounded to 15 by reader)", xxfv_range_none(), "%u", (unsigned)h.alignment_shift);
}

const xxfv_provider xxfv_provider_ne = {XXFV_PROVIDER_ABI, "ne", "NE", ne_detect, ne_reader, ne_free,
                                       ne_open, NULL, ne_build, ne_expand, ne_fill, ne_overview};
