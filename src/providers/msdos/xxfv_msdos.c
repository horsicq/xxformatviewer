/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The MS-DOS provider: the pages of a plain MZ executable.
 *
 * The header page is the DataStructs IMAGE_DOS_HEADER (msdos.xxds id 1); the
 * relocation table (id 2) is decoded here as a capped row table with bounds
 * checks. Load module, overlay and the secondary-header pointer come from the
 * xx_msdos reader's layout. Imports/exports/resources/symbols are not decoded:
 * the MSDOS reader reports no such records, so the generic pages stay empty. */
#include "xxformatviewer/xxformatviewer.h"

#include <xxfclib/formats/executable/msdos/xx_msdos.h>
#include <xxfclib/formats/xx_memory_map.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const xxfv_provider xxfv_provider_msdos;

#define MSDOS_ROW_LIMIT 20000u /* rows of the natively decoded relocation table */

/* DataStructs ids of msdos.xxds (xx_msdos.h exposes no id enum). */
enum {
    DS_DOS_HEADER = 1,
    DS_RELOCATION = 2,
    DS_LOAD_MODULE = 3,
    DS_OVERLAY = 4,
    DS_HEADER_DATA = 5
};

enum {
    M_STRUCT = 1, /* index = (id << 32) | occurrence; hex fallback */
    M_RELOCATIONS,
    M_LOAD_MODULE,
    M_ENTRY_POINT,
    M_OVERLAY,
    M_OVERLAY_HEX,
    M_SECONDARY,
    M_HEADER_DATA
};

typedef struct msdos_state {
    uint16_t word[14];      /* the fourteen original header words */
    int have_header;        /* at least 28 bytes were read */
    int64_t header_bytes;   /* e_cparhdr * 16, clipped to the file */
    int64_t image_size;     /* declared DOS image, reader fallback applied */
    int64_t overlay_offset; /* -1 when none */
    int64_t overlay_size;
    int64_t reloc_offset;   /* e_lfarlc */
    uint16_t reloc_declared;
    uint64_t reloc_decoded; /* complete entries that fit header and file */
    int layout_valid;
    int64_t secondary_offset; /* recognized NE/LE/LX/PE offset, -1 none */
    char secondary[8];
} msdos_state;

/* ---------------------------------------------------------------- helpers */

static const xxfv_provider *self(void)
{
    return &xxfv_provider_msdos;
}

static int read_u16(xxfv_document *document, int64_t offset, uint16_t *value)
{
    uint8_t b[2];
    if (!xxfv_read(document, offset, b, 2)) return 0;
    *value = (uint16_t)(b[0] | (b[1] << 8));
    return 1;
}

static int read_u32(xxfv_document *document, int64_t offset, uint32_t *value)
{
    uint8_t b[4];
    if (!xxfv_read(document, offset, b, 4)) return 0;
    *value = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return 1;
}

static size_t add(xxfv_document *document, size_t parent, const char *title, xxfv_view view, uint32_t tag, uint64_t index, xxfv_range range)
{
    return xxfv_node_add(document, parent, title, view, self(), tag, index, range);
}

static uint64_t struct_key(uint32_t id, size_t occurrence)
{
    return ((uint64_t)id << 32) | (uint32_t)occurrence;
}

static void pair_text(uint16_t segment, uint16_t offset, char *out, size_t size)
{
    snprintf(out, size, "%04X:%04X", (unsigned)segment, (unsigned)offset);
}

/* --------------------------------------------------------------- provider */

static int msdos_detect(xxfv_document *document)
{
    uint8_t magic[2];
    int64_t size = xxfv_document_size(document);
    if (!xxfv_read(document, 0, magic, 2)) return 0;
    if (!(magic[0] == 'M' && magic[1] == 'Z') && !(magic[0] == 'Z' && magic[1] == 'M')) return 0;
    if (size < 28) return 20; /* an MZ prefix too short for the reader */
    /* a wrapping format outranks its DOS container */
    if (size >= 64) {
        uint32_t lfanew;
        if (read_u32(document, 0x3C, &lfanew) && lfanew > 0 && (int64_t)lfanew + 2 <= size) {
            uint8_t sub[4];
            if (xxfv_read(document, lfanew, sub, 2)) {
                if ((sub[0] == 'N' && sub[1] == 'E') || (sub[0] == 'L' && sub[1] == 'E') || (sub[0] == 'L' && sub[1] == 'X')) return 10;
                if ((int64_t)lfanew + 4 <= size && xxfv_read(document, lfanew, sub, 4) && sub[0] == 'P' && sub[1] == 'E' && !sub[2] && !sub[3]) return 10;
            }
        }
    }
    return magic[0] == 'M' ? 100 : 80; /* ZM (reversed) is unusual */
}

static Abstractformat *msdos_create_reader(xxfv_document *document)
{
    return xx_msdos_to_format(xx_msdos_create(xxfv_document_device(document), 0));
}

static void msdos_free_reader(Abstractformat *reader)
{
    xx_msdos_free((xx_msdos *)reader);
}

/* The reader's image sizing (xx_msdos.c): a zero page count or a last-page
 * count above 511 keeps every available byte; an image smaller than the
 * header falls back to the whole file. */
static void compute_layout(xxfv_document *document, msdos_state *state)
{
    int64_t size = xxfv_document_size(document);
    uint64_t declared, header;
    state->header_bytes = (int64_t)state->word[4] * 16;
    if (state->header_bytes > size) state->header_bytes = size;
    if (state->word[2] == 0 || state->word[1] > 511) declared = (uint64_t)size;
    else {
        declared = (uint64_t)(state->word[2] - 1) * 512 + (state->word[1] ? state->word[1] : 512);
        if (declared > (uint64_t)size) declared = (uint64_t)size;
    }
    header = (uint64_t)state->header_bytes;
    if (declared < header) declared = (uint64_t)size;
    state->image_size = (int64_t)declared;
    if (state->image_size < size) {
        state->overlay_offset = state->image_size;
        state->overlay_size = size - state->image_size;
    } else {
        state->overlay_offset = -1;
        state->overlay_size = 0;
    }
    state->layout_valid = state->header_bytes >= 28 && state->image_size >= state->header_bytes;
}

static void compute_relocations(xxfv_document *document, msdos_state *state)
{
    int64_t header_end = state->header_bytes;
    (void)document;
    state->reloc_offset = state->word[12];
    state->reloc_declared = state->word[3];
    state->reloc_decoded = 0;
    if (!state->layout_valid || !state->reloc_declared) return;
    if (state->reloc_offset < 28 || state->reloc_offset >= header_end) return;
    state->reloc_decoded = (uint64_t)((header_end - state->reloc_offset) / 4);
    if (state->reloc_decoded > state->reloc_declared) state->reloc_decoded = state->reloc_declared;
}

static void detect_secondary(xxfv_document *document, msdos_state *state)
{
    int64_t size = xxfv_document_size(document);
    uint32_t lfanew;
    uint8_t sub[4];
    state->secondary_offset = -1;
    state->secondary[0] = 0;
    if (size < 64 || !read_u32(document, 0x3C, &lfanew) || !lfanew || (int64_t)lfanew + 2 > size) return;
    if (!xxfv_read(document, lfanew, sub, 2)) return;
    if (sub[0] == 'N' && sub[1] == 'E') strcpy(state->secondary, "NE");
    else if (sub[0] == 'L' && sub[1] == 'E') strcpy(state->secondary, "LE");
    else if (sub[0] == 'L' && sub[1] == 'X') strcpy(state->secondary, "LX");
    else if ((int64_t)lfanew + 4 <= size && xxfv_read(document, lfanew, sub, 4) && sub[0] == 'P' && sub[1] == 'E' && !sub[2] && !sub[3]) strcpy(state->secondary, "PE");
    else return;
    state->secondary_offset = (int64_t)lfanew;
}

static xxfv_status msdos_open(xxfv_document *document, void **out)
{
    msdos_state *state = (msdos_state *)calloc(1, sizeof(*state));
    int i;
    if (!state) return XXFV_NO_MEMORY;
    state->have_header = 1;
    for (i = 0; i < 14; ++i) {
        if (!read_u16(document, (int64_t)i * 2, &state->word[i])) {
            state->have_header = 0;
            break;
        }
    }
    if (state->have_header) {
        uint64_t displacement = (uint64_t)state->word[11] * 16 + state->word[10];
        int64_t body;
        compute_layout(document, state);
        compute_relocations(document, state);
        detect_secondary(document, state);
        xxfv_document_set_arch(document, XX_ARCH_X86_16);
        /* a DOS entry at load-module offset 0 is real; the shared open path
         * drops address 0, so publish it here (module address is 0) */
        body = state->image_size - state->header_bytes;
        if (displacement >= 0x100000) displacement -= 0x100000;
        if (body > 0 && displacement < (uint64_t)body) xxfv_document_set_entry(document, displacement);
    }
    *out = state;
    return XXFV_OK;
}

static void msdos_close(void *opaque)
{
    free(opaque);
}

/* ------------------------------------------------------------------ tree */

static xxfv_status msdos_build(xxfv_document *document, void *opaque, size_t parent)
{
    msdos_state *state = (msdos_state *)opaque;
    int64_t size = xxfv_document_size(document);
    size_t node;
#define ADD(title, view, tag, index, range)                                                     \
    if (add(document, parent, title, view, tag, index, range) == XXFV_NO_NODE) return XXFV_NO_MEMORY
    ADD("DOS header", XXFV_VIEW_STRUCT, M_STRUCT, struct_key(DS_DOS_HEADER, 0), xxfv_range_make(0, size < 28 ? size : 28, XXFV_NO_ADDRESS));
    if (!state->have_header) {
        node = add(document, parent, "MS-DOS header", XXFV_VIEW_TEXT, M_ENTRY_POINT, 0, xxfv_range_none());
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
        return XXFV_OK;
    }
    if (state->reloc_declared) {
        xxfv_range table = state->reloc_decoded ? xxfv_range_make(state->reloc_offset, (int64_t)state->reloc_decoded * 4, XXFV_NO_ADDRESS) : xxfv_range_none();
        node = add(document, parent, "Relocations", XXFV_VIEW_TABLE, M_RELOCATIONS, 0, table);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (!state->reloc_decoded) xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
    }
    if (state->image_size > state->header_bytes) {
        int64_t body = state->image_size - state->header_bytes;
        uint64_t address = xxfv_document_offset_to_address(document, state->header_bytes);
        ADD("Load module", XXFV_VIEW_HEX, M_LOAD_MODULE, 0, xxfv_range_make(state->header_bytes, body, address));
    }
    ADD("Entry point", XXFV_VIEW_FIELDS, M_ENTRY_POINT, 0, xxfv_range_none());
    if (state->overlay_size > 0 && state->overlay_offset >= 0) {
        xxfv_range overlay = xxfv_range_make(state->overlay_offset, state->overlay_size, XXFV_NO_ADDRESS);
        node = add(document, parent, "Overlay", XXFV_VIEW_FIELDS, M_OVERLAY, 0, overlay);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (add(document, node, "Hex", XXFV_VIEW_HEX, M_OVERLAY_HEX, 0, overlay) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
    if (state->secondary_offset >= 0) {
        ADD("Secondary header", XXFV_VIEW_FIELDS, M_SECONDARY, 0, xxfv_range_make(state->secondary_offset, 4, XXFV_NO_ADDRESS));
    }
    {
        size_t occurrence = 0, index;
        while ((index = xxfv_struct_find(document, DS_HEADER_DATA, NULL, occurrence)) != SIZE_MAX) {
            const xxfv_struct *s = xxfv_struct_at(document, index);
            char title[64];
            snprintf(title, sizeof(title), "Header data [%zu]", occurrence);
            ADD(title, XXFV_VIEW_HEX, M_HEADER_DATA, occurrence, xxfv_range_make(s->data.offset, s->data.total_size, XXFV_NO_ADDRESS));
            ++occurrence;
            if (occurrence > 64) break;
        }
    }
#undef ADD
    return XXFV_OK;
}

static xxfv_status msdos_expand(xxfv_document *document, void *opaque, size_t node)
{
    (void)document;
    (void)opaque;
    (void)node;
    return XXFV_OK;
}

/* ------------------------------------------------------------------ fill */

static xxfv_status fill_struct(xxfv_document *document, const xxfv_node *node, xxfv_content *content)
{
    uint32_t id = (uint32_t)(node->index >> 32);
    size_t occurrence = (size_t)(node->index & 0xFFFFFFFFu), index = xxfv_struct_find(document, id, NULL, occurrence);
    if (index != SIZE_MAX) return xxfv_struct_fill(document, index, content);
    content->view = XXFV_VIEW_HEX;
    content->range = node->range;
    xxfv_content_set_note(content, "DataStructs has no structure for this page%s%s", xxfv_struct_error(document)[0] ? ": " : "", xxfv_struct_error(document));
    return XXFV_OK;
}

static xxfv_status fill_relocations(xxfv_document *document, msdos_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Offset", "e_offset", "e_segment", "segment:offset", "Target", "File offset", "Status"};
    int64_t body = state->image_size - state->header_bytes;
    uint64_t row;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    if (!state->reloc_decoded) {
        xxfv_content_set_note(content, "%u entries declared; none fits the declared header and file", (unsigned)state->reloc_declared);
        return XXFV_OK;
    }
    for (row = 0; row < state->reloc_decoded && row < MSDOS_ROW_LIMIT; ++row) {
        int64_t at = state->reloc_offset + (int64_t)row * 4;
        uint16_t offset = 0, segment = 0;
        uint64_t target;
        int64_t file_target;
        char number[16], at_text[24], off_text[16], seg_text[16], pair[16], target_text[24], file_text[24];
        const char *cells[8];
        const char *status;
        if (!read_u16(document, at, &offset) || !read_u16(document, at + 2, &segment)) break;
        target = (uint64_t)segment * 16 + offset;
        file_target = state->header_bytes + (int64_t)target;
        if (target + 2 <= (uint64_t)body && file_target + 2 <= xxfv_document_size(document)) status = "valid";
        else status = "outside module";
        snprintf(number, sizeof(number), "%llu", (unsigned long long)row);
        snprintf(at_text, sizeof(at_text), "0x%llX", (unsigned long long)at);
        snprintf(off_text, sizeof(off_text), "0x%04X", (unsigned)offset);
        snprintf(seg_text, sizeof(seg_text), "0x%04X", (unsigned)segment);
        pair_text(segment, offset, pair, sizeof(pair));
        snprintf(target_text, sizeof(target_text), "0x%llX", (unsigned long long)target);
        if (target + 2 <= (uint64_t)body && file_target + 2 <= xxfv_document_size(document)) snprintf(file_text, sizeof(file_text), "0x%llX", (unsigned long long)file_target);
        else file_text[0] = 0;
        cells[0] = number;
        cells[1] = at_text;
        cells[2] = off_text;
        cells[3] = seg_text;
        cells[4] = pair;
        cells[5] = target_text;
        cells[6] = file_text;
        cells[7] = status;
        if (xxfv_content_row(content, cells, xxfv_range_make(at, 4, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (row < state->reloc_decoded) xxfv_content_set_note(content, "first %llu of %llu entries", (unsigned long long)row, (unsigned long long)state->reloc_decoded);
    else if (state->reloc_decoded < state->reloc_declared)
        xxfv_content_set_note(content, "%llu of %u declared entries fit the header and file", (unsigned long long)state->reloc_decoded, (unsigned)state->reloc_declared);
    return XXFV_OK;
}

static xxfv_status fill_entry_point(xxfv_document *document, msdos_state *state, xxfv_content *content)
{
    uint64_t displacement = (uint64_t)state->word[11] * 16 + state->word[10];
    uint64_t entry = xxfv_document_entry(document);
    int64_t offset = xxfv_document_address_to_offset(document, entry);
    char pair[16];
    xxfv_range none = xxfv_range_none();
    if (displacement >= 0x100000) displacement -= 0x100000;
    pair_text(state->word[11], state->word[10], pair, sizeof(pair));
    xxfv_content_field(content, "CS:IP", "relative to the load segment", none, "%s", pair);
    xxfv_content_field(content, "e_cs", NULL, xxfv_range_make(22, 2, XXFV_NO_ADDRESS), "0x%04X", (unsigned)state->word[11]);
    xxfv_content_field(content, "e_ip", NULL, xxfv_range_make(20, 2, XXFV_NO_ADDRESS), "0x%04X", (unsigned)state->word[10]);
    xxfv_content_field(content, "Load-module offset", "CS*16+IP, 20-bit wrap", none, "0x%llX", (unsigned long long)displacement);
    if (entry != XXFV_NO_ADDRESS) {
        xxfv_content_field(content, "Entry address", offset >= 0 ? "file offset in Offset" : "not in the file", xxfv_range_make(offset, 0, entry), "0x%llX",
                           (unsigned long long)entry);
        if (offset >= 0) xxfv_content_field(content, "Entry file offset", NULL, xxfv_range_make(offset, 0, entry), "0x%llX", (unsigned long long)offset);
    } else xxfv_content_field(content, "Entry address", "outside the physical load module", none, "none");
    return XXFV_OK;
}

static xxfv_status fill_overlay(xxfv_document *document, msdos_state *state, const xxfv_node *node, xxfv_content *content)
{
    (void)document;
    xxfv_content_field(content, "Offset", NULL, node->range, "0x%llX", (unsigned long long)state->overlay_offset);
    xxfv_content_field(content, "Size", NULL, node->range, "0x%llX (%lld)", (unsigned long long)state->overlay_size, (long long)state->overlay_size);
    xxfv_content_field(content, "Entropy", NULL, node->range, "%.5f", xxfv_entropy(document, state->overlay_offset, state->overlay_size));
    xxfv_content_field(content, "e_ovno", "header overlay number, not these bytes", xxfv_range_make(26, 2, XXFV_NO_ADDRESS), "%u", (unsigned)state->word[13]);
    return XXFV_OK;
}

static xxfv_status fill_secondary(xxfv_document *document, msdos_state *state, xxfv_content *content)
{
    xxfv_range range = xxfv_range_make(state->secondary_offset, 4, XXFV_NO_ADDRESS);
    (void)document;
    xxfv_content_field(content, "Signature", "recognized at e_lfanew", range, "%s", state->secondary);
    xxfv_content_field(content, "e_lfanew", NULL, xxfv_range_make(0x3C, 4, XXFV_NO_ADDRESS), "0x%llX", (unsigned long long)state->secondary_offset);
    xxfv_content_field(content, "Note", "the MSDOS reader does not parse this header", range, "%s", "open it with its own viewer");
    return XXFV_OK;
}

static xxfv_status msdos_fill(xxfv_document *document, void *opaque, size_t id, xxfv_content *content)
{
    msdos_state *state = (msdos_state *)opaque;
    const xxfv_node *node = xxfv_node_get(document, id);
    switch (node->tag) {
        case M_STRUCT: return fill_struct(document, node, content);
        case M_RELOCATIONS: return fill_relocations(document, state, content);
        case M_LOAD_MODULE:
        case M_OVERLAY_HEX:
        case M_HEADER_DATA:
            content->view = XXFV_VIEW_HEX;
            content->range = node->range;
            return XXFV_OK;
        case M_ENTRY_POINT:
            if (!state->have_header) {
                content->view = XXFV_VIEW_TEXT;
                xxfv_content_set_text(content, "The MS-DOS header cannot be read: the file is damaged or truncated.\n");
                return XXFV_OK;
            }
            return fill_entry_point(document, state, content);
        case M_OVERLAY: return fill_overlay(document, state, node, content);
        case M_SECONDARY: return fill_secondary(document, state, content);
        default: return XXFV_UNSUPPORTED;
    }
}

static void msdos_overview(xxfv_document *document, void *opaque, xxfv_content *content)
{
    msdos_state *state = (msdos_state *)opaque;
    xxfv_range none = xxfv_range_none();
    char pair[16];
    if (!state || !state->have_header) {
        xxfv_content_field(content, "MS-DOS", "damaged", none, "the header cannot be read");
        return;
    }
    xxfv_content_field(content, "Format", NULL, none, "MS-DOS %s", state->word[0] == 0x5A4D ? "(MZ)" : "(ZM, reversed)");
    xxfv_content_field(content, "Header", NULL, xxfv_range_make(0, 28, XXFV_NO_ADDRESS), "%u paragraphs (%lld bytes)", (unsigned)state->word[4],
                       (long long)state->header_bytes);
    xxfv_content_field(content, "Image pages", NULL, none, "%u", (unsigned)state->word[2]);
    xxfv_content_field(content, "DOS image size", NULL, none, "0x%llX (%lld)", (unsigned long long)state->image_size, (long long)state->image_size);
    xxfv_content_field(content, "Relocations", NULL, none, "%u", (unsigned)state->reloc_declared);
    pair_text(state->word[11], state->word[10], pair, sizeof(pair));
    xxfv_content_field(content, "Entry CS:IP", NULL, none, "%s", pair);
    pair_text(state->word[7], state->word[8], pair, sizeof(pair));
    xxfv_content_field(content, "Stack SS:SP", NULL, none, "%s", pair);
    if (state->overlay_size > 0)
        xxfv_content_field(content, "Overlay", NULL, xxfv_range_make(state->overlay_offset, state->overlay_size, XXFV_NO_ADDRESS), "offset 0x%llX size 0x%llX",
                           (unsigned long long)state->overlay_offset, (unsigned long long)state->overlay_size);
    if (state->secondary_offset >= 0) xxfv_content_field(content, "Secondary header", NULL, xxfv_range_make(state->secondary_offset, 4, XXFV_NO_ADDRESS), "%s at 0x%llX",
                                                        state->secondary, (unsigned long long)state->secondary_offset);
    (void)document;
}

const xxfv_provider xxfv_provider_msdos = {XXFV_PROVIDER_ABI, "msdos",   "MS-DOS",    msdos_detect, msdos_create_reader, msdos_free_reader,
                                           msdos_open,      msdos_close, msdos_build, msdos_expand, msdos_fill,          msdos_overview};