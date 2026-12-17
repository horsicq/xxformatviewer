/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The PE provider: the pages of a Windows PE/PE32+ image (also .NET).
 *
 * Headers come from xx_pe_inspection (xxfclib's native PE summary); the
 * structure pages (DOS header, file/optional header, section headers, export
 * directory, TLS, load config, ...) are the DataStructs structures of pe.xxds,
 * looked up by XX_PE_DATA_STRUCT_* id when the page is shown. Tables that
 * DataStructs lists one entry at a time (relocations, exception entries,
 * certificates, debug entries) are decoded here. */
#include "xxformatviewer/xxformatviewer.h"

#include <xxfclib/formats/executable/dotnet/xx_dotnet_inspect.h>
#include <xxfclib/formats/executable/pe/xx_pe.h>
#include <xxfclib/formats/executable/pe/xx_pe_inspect.h>
#include <xxfclib/memory/xx_memory.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const xxfv_provider xxfv_provider_pe;

#define PE_ROW_LIMIT 20000u /* rows of a natively decoded table */

enum {
    P_STRUCT = 1, /* index = (id << 32) | occurrence; hex fallback */
    P_DOS_STUB,
    P_RICH,
    P_NT,
    P_DATA_DIRECTORIES,
    P_SECTIONS,
    P_SECTION,
    P_SECTION_HEX,
    P_SECTION_DISASM,
    P_IMPORT_DESCRIPTORS,
    P_DELAY_IMPORTS,
    P_BOUND_IMPORTS,
    P_RELOCATIONS,
    P_RELOCATION_BLOCK,
    P_EXCEPTIONS,
    P_TLS_CALLBACKS,
    P_DEBUG,
    P_CODEVIEW,
    P_CERTIFICATES,
    P_CERTIFICATE,
    P_DOTNET,
    P_DOTNET_STREAMS,
    P_DOTNET_TABLES,
    P_OVERLAY,
    P_OVERLAY_HEX,
    P_MANIFEST,
    P_VERSION
};

typedef struct pe_state {
    xx_pe_inspection pe;
    int valid;
    xx_dotnet_inspection net;
    int has_net;
    int net_parsed;
} pe_state;

static const char *const k_directory_names[16] = {"Export",        "Import",       "Resource",     "Exception", "Security",  "Base relocation",
                                                  "Debug",         "Architecture", "Global pointer", "TLS",     "Load config", "Bound import",
                                                  "IAT",           "Delay import", "COM descriptor", "Reserved"};

/* ---------------------------------------------------------------- helpers */

static const xxfv_provider *self(void)
{
    return &xxfv_provider_pe;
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

static int read_u64(xxfv_document *document, int64_t offset, uint64_t *value)
{
    uint32_t low, high;
    if (!read_u32(document, offset, &low) || !read_u32(document, offset + 4, &high)) return 0;
    *value = ((uint64_t)high << 32) | low;
    return 1;
}

static int64_t rva_offset(pe_state *state, uint32_t rva)
{
    int64_t offset = xx_pe_inspect_rva_to_offset(&state->pe, rva);
    return offset < 0 ? XXFV_NO_OFFSET : offset;
}

static uint64_t rva_address(pe_state *state, uint32_t rva)
{
    return state->pe.nImageBase + rva;
}

static xxfv_range rva_range(pe_state *state, uint32_t rva, uint32_t size)
{
    return xxfv_range_make(rva ? rva_offset(state, rva) : XXFV_NO_OFFSET, size, rva ? rva_address(state, rva) : XXFV_NO_ADDRESS);
}

static int directory_present(const pe_state *state, int index)
{
    return state->valid && (uint32_t)index < state->pe.nNumberOfRvaAndSizes && state->pe.pDirRVA[index] && state->pe.pDirSize[index];
}

static void section_name(const xx_pe_inspect_section *section, char *out, size_t size)
{
    size_t i, n = 0;
    for (i = 0; i < 8 && section->sName[i] && n + 1 < size; ++i) {
        unsigned char c = (unsigned char)section->sName[i];
        out[n++] = c >= 0x20 && c < 0x7F ? (char)c : '?';
    }
    out[n] = 0;
    if (!n) snprintf(out, size, "(no name)");
}

const char *xxfv_pe_machine_name(uint16_t machine);
const char *xxfv_pe_machine_name(uint16_t machine)
{
    switch (machine) {
        case 0x014C: return "I386";
        case 0x8664: return "AMD64";
        case 0x01C0: return "ARM";
        case 0x01C4: return "ARMNT";
        case 0xAA64: return "ARM64";
        case 0xA641: return "ARM64EC";
        case 0xA64E: return "ARM64X";
        case 0x0200: return "IA64";
        case 0x0166: return "R4000";
        case 0x01F0: return "POWERPC";
        case 0x01A2: return "SH3";
        case 0x01A6: return "SH4";
        case 0x0EBC: return "EBC";
        case 0x5064: return "RISCV64";
        case 0x5032: return "RISCV32";
        case 0x6264: return "LOONGARCH64";
        case 0: return "UNKNOWN";
        default: return "?";
    }
}

static const char *subsystem_name(uint16_t subsystem)
{
    switch (subsystem) {
        case 1: return "Native";
        case 2: return "Windows GUI";
        case 3: return "Windows console";
        case 5: return "OS/2 console";
        case 7: return "POSIX console";
        case 9: return "Windows CE GUI";
        case 10: return "EFI application";
        case 11: return "EFI boot service driver";
        case 12: return "EFI runtime driver";
        case 13: return "EFI ROM";
        case 14: return "Xbox";
        case 16: return "Windows boot application";
        default: return "?";
    }
}

static size_t add(xxfv_document *document, size_t parent, const char *title, xxfv_view view, uint32_t tag, uint64_t index, xxfv_range range)
{
    return xxfv_node_add(document, parent, title, view, self(), tag, index, range);
}

static uint64_t struct_key(uint32_t id, size_t occurrence)
{
    return ((uint64_t)id << 32) | (uint32_t)occurrence;
}

/* --------------------------------------------------------------- provider */

static int pe_detect(xxfv_document *document)
{
    uint8_t mz[2], pe[4];
    uint32_t lfanew;
    if (!xxfv_read(document, 0, mz, 2) || mz[0] != 'M' || mz[1] != 'Z') return 0;
    if (!read_u32(document, 0x3C, &lfanew) || lfanew < 4 || (int64_t)lfanew > xxfv_document_size(document) - 24) return 0;
    if (!xxfv_read(document, lfanew, pe, 4) || memcmp(pe, "PE\0\0", 4)) return 0;
    return 100;
}

static Abstractformat *pe_create_reader(xxfv_document *document)
{
    return xx_pe_to_format(xx_pe_create(xxfv_document_device(document), 0));
}

static void pe_free_reader(Abstractformat *reader)
{
    xx_pe_free((xx_pe *)reader);
}

static xxfv_status pe_open(xxfv_document *document, void **out)
{
    pe_state *state = (pe_state *)calloc(1, sizeof(*state));
    if (!state) return XXFV_NO_MEMORY;
    state->valid = xx_pe_inspect_analyze_from_device(&state->pe, xxfv_document_device(document), 0, NULL) && state->pe.bValid;
    if (state->valid && state->pe.nNumberOfRvaAndSizes > 14 && state->pe.pDirRVA[14] && state->pe.pDirSize[14]) {
        state->net_parsed = xx_dotnet_inspect_analyze_from_device(&state->net, xxfv_document_device(document), 0, NULL);
        state->has_net = state->net_parsed && state->net.cli.bValid;
    }
    if (state->valid) {
        uint64_t entry = state->pe.nAddressOfEntryPoint ? state->pe.nImageBase + state->pe.nAddressOfEntryPoint : XXFV_NO_ADDRESS;
        /* the header decides: AddressOfEntryPoint 0 (.NET x64, resource DLLs) has no entry point */
        xxfv_document_set_entry(document, entry);
        if (xxfv_document_arch(document) == XX_ARCH_UNKNOWN) {
            uint16_t m = state->pe.nMachine;
            xxfv_document_set_arch(document, m == 0x8664 ? XX_ARCH_X86_64 : m == 0xAA64 || m == 0xA641 || m == 0xA64E ? XX_ARCH_ARM64 : m == 0x01C0 || m == 0x01C4 ? XX_ARCH_ARM : XX_ARCH_X86);
        }
    }
    *out = state;
    return XXFV_OK;
}

static void pe_close(void *opaque)
{
    pe_state *state = (pe_state *)opaque;
    if (!state) return;
    if (state->net_parsed) xx_dotnet_inspect_free(&state->net);
    xx_pe_inspect_free(&state->pe);
    free(state);
}

/* ------------------------------------------------------------------ tree */

static int is_executable_section(const xx_pe_inspect_section *section)
{
    return (section->nCharacteristics & 0x20000000u) || (section->nCharacteristics & 0x00000020u);
}

static xxfv_status build_sections(xxfv_document *document, pe_state *state, size_t parent)
{
    int i;
    size_t node = add(document, parent, "Sections", XXFV_VIEW_TABLE, P_SECTIONS, 0, xxfv_range_none());
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    for (i = 0; i < state->pe.nSectionCount; ++i) {
        const xx_pe_inspect_section *s = &state->pe.pSections[i];
        char name[16];
        size_t child, leaf;
        int64_t header = state->pe.nLfanew + 24 + state->pe.nSizeOfOptionalHeader + (int64_t)i * 40;
        xxfv_range data = xxfv_range_make(s->nMappedSize > 0 ? s->nMappedOffset : XXFV_NO_OFFSET, s->nMappedSize, rva_address(state, s->nVirtualAddress));
        section_name(s, name, sizeof(name));
        child = add(document, node, name, XXFV_VIEW_TABLE, P_SECTION, (uint64_t)i, data);
        if (child == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        leaf = add(document, child, "Header", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(XX_PE_DATA_STRUCT_SECTION_HEADER, (size_t)i), xxfv_range_make(header, 40, XXFV_NO_ADDRESS));
        if (leaf == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (add(document, child, "Hex", XXFV_VIEW_HEX, P_SECTION_HEX, (uint64_t)i, data) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (is_executable_section(s) && s->nMappedSize > 0 &&
            add(document, child, "Disassembly", XXFV_VIEW_DISASM, P_SECTION_DISASM, (uint64_t)i, data) == XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status pe_build(xxfv_document *document, void *opaque, size_t parent)
{
    pe_state *state = (pe_state *)opaque;
    int64_t size = xxfv_document_size(document);
    size_t node;
#define ADD(title, view, tag, index, range)                                                     \
    if (add(document, parent, title, view, tag, index, range) == XXFV_NO_NODE) return XXFV_NO_MEMORY
    ADD("DOS header", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(XX_PE_DATA_STRUCT_DOS_HEADER, 0), xxfv_range_make(0, size < 64 ? size : 64, XXFV_NO_ADDRESS));
    if (!state->valid) {
        node = add(document, parent, "PE headers", XXFV_VIEW_TEXT, P_NT, 0, xxfv_range_none());
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
        return XXFV_OK;
    }
    if (state->pe.nLfanew > 64) {
        ADD("DOS stub", XXFV_VIEW_HEX, P_DOS_STUB, 0, xxfv_range_make(64, state->pe.nLfanew - 64, XXFV_NO_ADDRESS));
    }
    if (state->pe.bRichPresent) {
        ADD("Rich header", XXFV_VIEW_TABLE, P_RICH, 0, xxfv_range_none());
    }
    node = add(document, parent, "NT headers", XXFV_VIEW_GROUP, P_NT, 0, xxfv_range_make(state->pe.nLfanew, 24 + state->pe.nSizeOfOptionalHeader, XXFV_NO_ADDRESS));
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if (add(document, node, "Signature", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(XX_PE_DATA_STRUCT_NT_SIGNATURE, 0), xxfv_range_make(state->pe.nLfanew, 4, XXFV_NO_ADDRESS)) ==
            XXFV_NO_NODE ||
        add(document, node, "File header", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(XX_PE_DATA_STRUCT_FILE_HEADER, 0), xxfv_range_make(state->pe.nLfanew + 4, 20, XXFV_NO_ADDRESS)) ==
            XXFV_NO_NODE ||
        add(document, node, "Optional header", XXFV_VIEW_STRUCT, P_STRUCT,
            struct_key(state->pe.bIs64 ? XX_PE_DATA_STRUCT_OPTIONAL_HEADER64 : XX_PE_DATA_STRUCT_OPTIONAL_HEADER32, 0),
            xxfv_range_make(state->pe.nLfanew + 24, state->pe.nSizeOfOptionalHeader, XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
        return XXFV_NO_MEMORY;
    ADD("Data directories", XXFV_VIEW_TABLE, P_DATA_DIRECTORIES, 0, xxfv_range_none());
    if (build_sections(document, state, parent) != XXFV_OK) return XXFV_NO_MEMORY;
    if (directory_present(state, 0)) {
        ADD("Export directory", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(XX_PE_DATA_STRUCT_EXPORT_DIRECTORY, 0), rva_range(state, state->pe.pDirRVA[0], 40));
    }
    if (directory_present(state, 1)) {
        ADD("Import descriptors", XXFV_VIEW_TABLE, P_IMPORT_DESCRIPTORS, 0, rva_range(state, state->pe.pDirRVA[1], state->pe.pDirSize[1]));
    }
    if (directory_present(state, 13)) {
        ADD("Delay import descriptors", XXFV_VIEW_TABLE, P_DELAY_IMPORTS, 0, rva_range(state, state->pe.pDirRVA[13], state->pe.pDirSize[13]));
    }
    if (directory_present(state, 11)) {
        /* the bound import directory lies in the headers: its RVA is a file offset */
        ADD("Bound imports", XXFV_VIEW_TABLE, P_BOUND_IMPORTS, 0, xxfv_range_make(state->pe.pDirRVA[11], state->pe.pDirSize[11], XXFV_NO_ADDRESS));
    }
    if (directory_present(state, 5)) {
        node = add(document, parent, "Relocations", XXFV_VIEW_TABLE, P_RELOCATIONS, 0, rva_range(state, state->pe.pDirRVA[5], state->pe.pDirSize[5]));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_LAZY);
    }
    if (directory_present(state, 3)) {
        ADD("Exceptions", XXFV_VIEW_TABLE, P_EXCEPTIONS, 0, rva_range(state, state->pe.pDirRVA[3], state->pe.pDirSize[3]));
    }
    if (directory_present(state, 9)) {
        node = add(document, parent, "TLS", XXFV_VIEW_STRUCT, P_STRUCT,
                   struct_key(state->pe.bIs64 ? XX_PE_DATA_STRUCT_TLS_DIRECTORY64 : XX_PE_DATA_STRUCT_TLS_DIRECTORY32, 0),
                   rva_range(state, state->pe.pDirRVA[9], state->pe.bIs64 ? 40 : 24));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (add(document, node, "Callbacks", XXFV_VIEW_TABLE, P_TLS_CALLBACKS, 0, xxfv_range_none()) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
    if (directory_present(state, 10)) {
        ADD("Load config", XXFV_VIEW_STRUCT, P_STRUCT, struct_key(state->pe.bIs64 ? XX_PE_DATA_STRUCT_LOAD_CONFIG64 : XX_PE_DATA_STRUCT_LOAD_CONFIG32, 0),
            rva_range(state, state->pe.pDirRVA[10], state->pe.pDirSize[10]));
    }
    if (directory_present(state, 6)) {
        xx_pe_codeview_info info;
        Abstractformat *reader = xxfv_document_reader(document);
        node = add(document, parent, "Debug", XXFV_VIEW_TABLE, P_DEBUG, 0, rva_range(state, state->pe.pDirRVA[6], state->pe.pDirSize[6]));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (reader && xx_pe_get_codeview_info((xx_pe *)reader, &info) &&
            add(document, node, "CodeView", XXFV_VIEW_FIELDS, P_CODEVIEW, 0, xxfv_range_make(info.record_offset, info.record_size, XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
    }
    if (directory_present(state, 4)) {
        /* the security directory holds a file offset, not an RVA */
        node = add(document, parent, "Certificates", XXFV_VIEW_TABLE, P_CERTIFICATES, 0,
                   xxfv_range_make(state->pe.pDirRVA[4], state->pe.pDirSize[4], XXFV_NO_ADDRESS));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_LAZY);
    }
    if (directory_present(state, 14)) {
        node = add(document, parent, ".NET", XXFV_VIEW_FIELDS, P_DOTNET, 0, rva_range(state, state->pe.pDirRVA[14], state->pe.pDirSize[14]));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (state->has_net) {
            if (add(document, node, "Streams", XXFV_VIEW_TABLE, P_DOTNET_STREAMS, 0, xxfv_range_make(state->net.cli.nMetaOffset, state->net.cli.nMetaSize, XXFV_NO_ADDRESS)) ==
                    XXFV_NO_NODE ||
                add(document, node, "Metadata tables", XXFV_VIEW_TABLE, P_DOTNET_TABLES, 0,
                    xxfv_range_make(state->net.cli.nTablesOffset, state->net.cli.nTablesSize, XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
                return XXFV_NO_MEMORY;
        } else xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
    }
    if (state->pe.pManifest && state->pe.pManifest[0]) {
        ADD("Manifest", XXFV_VIEW_TEXT, P_MANIFEST, 0, xxfv_range_none());
    }
    if (state->pe.nVersionCount > 0 || state->pe.nFileVersionMS || state->pe.nFileVersionLS) {
        ADD("Version info", XXFV_VIEW_TABLE, P_VERSION, 0, xxfv_range_none());
    }
    if (state->pe.nOverlaySize > 0 && state->pe.nOverlayOffset >= 0) {
        xxfv_range overlay = xxfv_range_make(state->pe.nOverlayOffset, state->pe.nOverlaySize, XXFV_NO_ADDRESS);
        node = add(document, parent, "Overlay", XXFV_VIEW_FIELDS, P_OVERLAY, 0, overlay);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (add(document, node, "Hex", XXFV_VIEW_HEX, P_OVERLAY_HEX, 0, overlay) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
#undef ADD
    return XXFV_OK;
}

/* Relocation blocks become the children of Relocations. */
static xxfv_status expand_relocations(xxfv_document *document, pe_state *state, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    int64_t offset = n->range.offset, end = n->range.offset + n->range.size;
    size_t blocks = 0;
    if (offset < 0) return XXFV_OK;
    if (end > xxfv_document_size(document)) end = xxfv_document_size(document);
    while (offset + 8 <= end && blocks < PE_ROW_LIMIT) {
        uint32_t page, size;
        char title[48];
        if (!read_u32(document, offset, &page) || !read_u32(document, offset + 4, &size) || size < 8 || (size & 1)) break;
        snprintf(title, sizeof(title), "0x%08X", (unsigned)page);
        if (add(document, node, title, XXFV_VIEW_TABLE, P_RELOCATION_BLOCK, (uint64_t)offset, xxfv_range_make(offset, size, rva_address(state, page))) == XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
        offset += size;
        ++blocks;
    }
    return XXFV_OK;
}

static xxfv_status expand_certificates(xxfv_document *document, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    int64_t offset = n->range.offset, end = n->range.offset + n->range.size;
    unsigned count = 0;
    if (end > xxfv_document_size(document)) end = xxfv_document_size(document);
    while (offset + 8 <= end && count < 64) {
        uint32_t length;
        char title[48];
        if (!read_u32(document, offset, &length) || length < 8 || length > end - offset) break;
        snprintf(title, sizeof(title), "Certificate %u", count);
        if (add(document, node, title, XXFV_VIEW_HEX, P_CERTIFICATE, (uint64_t)offset, xxfv_range_make(offset, length, XXFV_NO_ADDRESS)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        offset += ((int64_t)length + 7) & ~(int64_t)7;
        ++count;
    }
    return XXFV_OK;
}

static xxfv_status pe_expand(xxfv_document *document, void *opaque, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    if (n->tag == P_RELOCATIONS) return expand_relocations(document, (pe_state *)opaque, node);
    if (n->tag == P_CERTIFICATES) return expand_certificates(document, node);
    return XXFV_OK;
}

/* ------------------------------------------------------------------ fill */

static xxfv_status fill_struct(xxfv_document *document, const xxfv_node *node, xxfv_content *content)
{
    uint32_t id = (uint32_t)(node->index >> 32);
    size_t occurrence = (size_t)(node->index & 0xFFFFFFFFu), index = xxfv_struct_find(document, id, NULL, occurrence);
    if (index != SIZE_MAX) return xxfv_struct_fill(document, index, content);
    /* no DataStructs structure: the bytes */
    content->view = XXFV_VIEW_HEX;
    content->range = node->range;
    xxfv_content_set_note(content, "DataStructs has no structure for this page%s%s", xxfv_struct_error(document)[0] ? ": " : "", xxfv_struct_error(document));
    return XXFV_OK;
}

static xxfv_status fill_rich(pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"Product id", "Build", "Count"};
    int i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 3, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < state->pe.nRichCount; ++i) {
        char id[16], build[16], count[16];
        const char *cells[3];
        snprintf(id, sizeof(id), "%u", (unsigned)state->pe.pRichRecords[i].nId);
        snprintf(build, sizeof(build), "%u", (unsigned)state->pe.pRichRecords[i].nVersion);
        snprintf(count, sizeof(count), "%u", (unsigned)state->pe.pRichRecords[i].nCount);
        cells[0] = id;
        cells[1] = build;
        cells[2] = count;
        if (xxfv_content_row(content, cells, xxfv_range_none()) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static int section_of_rva(pe_state *state, uint32_t rva, char *out, size_t size)
{
    int index = xx_pe_inspect_section_number_by_rva(&state->pe, rva);
    out[0] = 0;
    if (index < 0 || index >= state->pe.nSectionCount) return 0;
    section_name(&state->pe.pSections[index], out, size);
    return 1;
}

static xxfv_status fill_data_directories(pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Directory", "RVA", "Size", "Offset", "Section"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 6, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < 16 && i < state->pe.nNumberOfRvaAndSizes; ++i) {
        char number[8], rva[16], size[16], offset[24] = "", section[16] = "";
        const char *cells[6];
        xxfv_range range = xxfv_range_none();
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(rva, sizeof(rva), "0x%08X", (unsigned)state->pe.pDirRVA[i]);
        snprintf(size, sizeof(size), "0x%08X", (unsigned)state->pe.pDirSize[i]);
        if (state->pe.pDirRVA[i]) {
            if (i == 4) range = xxfv_range_make(state->pe.pDirRVA[i], state->pe.pDirSize[i], XXFV_NO_ADDRESS);
            else {
                range = rva_range(state, state->pe.pDirRVA[i], state->pe.pDirSize[i]);
                section_of_rva(state, state->pe.pDirRVA[i], section, sizeof(section));
            }
            if (range.offset >= 0) snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)range.offset);
        }
        cells[0] = number;
        cells[1] = k_directory_names[i];
        cells[2] = rva;
        cells[3] = size;
        cells[4] = offset;
        cells[5] = section;
        if (xxfv_content_row(content, cells, range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static void characteristics_text(uint32_t value, char *out, size_t size)
{
    size_t used = 0;
    out[0] = 0;
    if (value & 0x00000020u) used += (size_t)snprintf(out + used, size - used, "code ");
    if ((value & 0x00000040u) && used < size) used += (size_t)snprintf(out + used, size - used, "idata ");
    if ((value & 0x00000080u) && used < size) used += (size_t)snprintf(out + used, size - used, "udata ");
    if ((value & 0x20000000u) && used < size) used += (size_t)snprintf(out + used, size - used, "X");
    if ((value & 0x40000000u) && used < size) used += (size_t)snprintf(out + used, size - used, "R");
    if ((value & 0x80000000u) && used < size) (void)snprintf(out + used, size - used, "W");
}

static xxfv_status fill_sections(xxfv_document *document, pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"Name", "Virtual address", "Virtual size", "Raw offset", "Raw size", "Characteristics", "Flags", "Entropy"};
    int i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < state->pe.nSectionCount; ++i) {
        const xx_pe_inspect_section *s = &state->pe.pSections[i];
        char name[16], va[16], vs[16], ro[16], rs[16], ch[16], flags[48], entropy[16] = "";
        const char *cells[8];
        section_name(s, name, sizeof(name));
        snprintf(va, sizeof(va), "0x%08X", (unsigned)s->nVirtualAddress);
        snprintf(vs, sizeof(vs), "0x%08X", (unsigned)s->nVirtualSize);
        snprintf(ro, sizeof(ro), "0x%08X", (unsigned)s->nPointerToRawData);
        snprintf(rs, sizeof(rs), "0x%08X", (unsigned)s->nSizeOfRawData);
        snprintf(ch, sizeof(ch), "0x%08X", (unsigned)s->nCharacteristics);
        characteristics_text(s->nCharacteristics, flags, sizeof(flags));
        if (s->nMappedSize > 0) snprintf(entropy, sizeof(entropy), "%.4f", xxfv_entropy(document, s->nMappedOffset, s->nMappedSize));
        cells[0] = name;
        cells[1] = va;
        cells[2] = vs;
        cells[3] = ro;
        cells[4] = rs;
        cells[5] = ch;
        cells[6] = flags;
        cells[7] = entropy;
        if (xxfv_content_row(content, cells, xxfv_range_make(s->nMappedSize > 0 ? s->nMappedOffset : XXFV_NO_OFFSET, s->nMappedSize, rva_address(state, s->nVirtualAddress))) ==
            SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_section(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    const xx_pe_inspect_section *s;
    char flags[48];
    xxfv_range none = xxfv_range_none();
    if (node->index >= (uint64_t)state->pe.nSectionCount) return XXFV_NOT_FOUND;
    s = &state->pe.pSections[node->index];
    characteristics_text(s->nCharacteristics, flags, sizeof(flags));
    xxfv_content_field(content, "Virtual address", NULL, xxfv_range_make(XXFV_NO_OFFSET, 0, rva_address(state, s->nVirtualAddress)), "0x%08X (VA 0x%llX)",
                       (unsigned)s->nVirtualAddress, (unsigned long long)rva_address(state, s->nVirtualAddress));
    xxfv_content_field(content, "Virtual size", NULL, none, "0x%08X", (unsigned)s->nVirtualSize);
    xxfv_content_field(content, "Raw offset", NULL, node->range, "0x%08X", (unsigned)s->nPointerToRawData);
    xxfv_content_field(content, "Raw size", NULL, none, "0x%08X", (unsigned)s->nSizeOfRawData);
    xxfv_content_field(content, "Characteristics", flags, none, "0x%08X", (unsigned)s->nCharacteristics);
    if (s->nMappedSize > 0) xxfv_content_field(content, "Entropy", NULL, node->range, "%.5f", xxfv_entropy(document, s->nMappedOffset, s->nMappedSize));
    return XXFV_OK;
}

static xxfv_status fill_import_descriptors(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Library", "OriginalFirstThunk", "TimeDateStamp", "ForwarderChain", "Name RVA", "FirstThunk", "Functions"};
    int64_t offset = node->range.offset;
    unsigned count = 0;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 7, titles)) return XXFV_NO_MEMORY;
    if (offset < 0) return XXFV_OK;
    while (count < 4096) {
        uint32_t v[5];
        char name[260] = "", cell[5][16], functions[16] = "";
        const char *cells[7];
        int64_t name_offset;
        int k;
        for (k = 0; k < 5; ++k)
            if (!read_u32(document, offset + k * 4, &v[k])) return XXFV_OK;
        if (!v[0] && !v[3] && !v[4]) break;
        name_offset = rva_offset(state, v[3]);
        if (name_offset >= 0) {
            size_t length;
            if (!xxfv_read(document, name_offset, name, sizeof(name) - 1)) {
                int64_t left = xxfv_document_size(document) - name_offset;
                if (left > 0 && left < (int64_t)sizeof(name)) (void)xxfv_read(document, name_offset, name, (size_t)left);
            }
            name[sizeof(name) - 1] = 0;
            for (length = 0; name[length]; ++length)
                if ((unsigned char)name[length] < 0x20 || (unsigned char)name[length] >= 0x7F) name[length] = '?';
        }
        for (k = 0; k < state->pe.nImportCount; ++k)
            if (state->pe.pImports[k].pName && !strcmp(state->pe.pImports[k].pName, name)) {
                snprintf(functions, sizeof(functions), "%d", state->pe.pImports[k].nFunctionCount);
                break;
            }
        for (k = 0; k < 5; ++k) snprintf(cell[k], sizeof(cell[k]), "0x%08X", (unsigned)v[k]);
        cells[0] = name;
        cells[1] = cell[0];
        cells[2] = cell[1];
        cells[3] = cell[2];
        cells[4] = cell[3];
        cells[5] = cell[4];
        cells[6] = functions;
        if (xxfv_content_row(content, cells, xxfv_range_make(offset, 20, xxfv_document_offset_to_address(document, offset))) == SIZE_MAX) return XXFV_NO_MEMORY;
        offset += 20;
        ++count;
    }
    return XXFV_OK;
}

/* A printable NUL-terminated name at offset ("" when unreadable). */
static void read_name(xxfv_document *document, int64_t offset, char *out, size_t size)
{
    size_t length;
    int64_t left = xxfv_document_size(document) - offset;
    out[0] = 0;
    if (offset < 0 || left <= 0 || size < 2) return;
    if ((int64_t)(size - 1) < left) left = (int64_t)(size - 1);
    if (!xxfv_read(document, offset, out, (size_t)left)) {
        out[0] = 0;
        return;
    }
    out[left] = 0;
    for (length = 0; out[length]; ++length)
        if ((unsigned char)out[length] < 0x20 || (unsigned char)out[length] >= 0x7F) out[length] = '?';
}

/* IMAGE_DELAYLOAD_DESCRIPTOR (32 bytes); old descriptors (Attributes bit 0
 * clear) hold VAs instead of RVAs. */
static xxfv_status fill_delay_imports(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Library", "Attributes", "DllNameRVA", "ModuleHandleRVA", "ImportAddressTableRVA", "ImportNameTableRVA", "BoundIATRVA", "UnloadIATRVA",
                                         "TimeDateStamp"};
    int64_t offset = node->range.offset;
    unsigned count = 0;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    if (offset < 0) return XXFV_OK;
    while (count < 4096) {
        uint32_t v[8], name_rva;
        char name[260], cell[8][16];
        const char *cells[9];
        int k;
        for (k = 0; k < 8; ++k)
            if (!read_u32(document, offset + k * 4, &v[k])) return XXFV_OK;
        if (!v[1] && !v[3] && !v[4]) break;
        name_rva = v[1];
        if (!(v[0] & 1u) && state->pe.nImageBase <= 0xFFFFFFFFu && name_rva >= (uint32_t)state->pe.nImageBase) name_rva -= (uint32_t)state->pe.nImageBase;
        read_name(document, rva_offset(state, name_rva), name, sizeof(name));
        for (k = 0; k < 8; ++k) snprintf(cell[k], sizeof(cell[k]), "0x%08X", (unsigned)v[k]);
        cells[0] = name;
        for (k = 0; k < 8; ++k) cells[k + 1] = cell[k];
        if (xxfv_content_row(content, cells, xxfv_range_make(offset, 32, xxfv_document_offset_to_address(document, offset))) == SIZE_MAX) return XXFV_NO_MEMORY;
        offset += 32;
        ++count;
    }
    return XXFV_OK;
}

/* IMAGE_BOUND_IMPORT_DESCRIPTOR (8 bytes) followed by its forwarder refs;
 * module names are relative to the start of the directory. */
static xxfv_status fill_bound_imports(xxfv_document *document, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Module", "Kind", "TimeDateStamp", "OffsetModuleName", "NumberOfModuleForwarderRefs"};
    int64_t base = node->range.offset, offset = base, end = base + node->range.size;
    unsigned count = 0;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    if (base < 0) return XXFV_OK;
    while (offset + 8 <= end && count < 4096) {
        uint32_t stamp;
        uint16_t name_offset, forwarders, k;
        char name[260], cell[3][16];
        const char *cells[5];
        if (!read_u32(document, offset, &stamp) || !read_u16(document, offset + 4, &name_offset) || !read_u16(document, offset + 6, &forwarders)) break;
        if (!stamp && !name_offset && !forwarders) break;
        for (k = 0; k <= forwarders && offset + 8 <= end && count < 4096; ++k) {
            if (k && (!read_u32(document, offset, &stamp) || !read_u16(document, offset + 4, &name_offset))) return XXFV_OK;
            read_name(document, base + name_offset, name, sizeof(name));
            snprintf(cell[0], sizeof(cell[0]), "0x%08X", (unsigned)stamp);
            snprintf(cell[1], sizeof(cell[1]), "0x%04X", (unsigned)name_offset);
            snprintf(cell[2], sizeof(cell[2]), "%u", k ? 0u : (unsigned)forwarders);
            cells[0] = name;
            cells[1] = k ? "forwarder ref" : "descriptor";
            cells[2] = cell[0];
            cells[3] = cell[1];
            cells[4] = k ? "" : cell[2];
            if (xxfv_content_row(content, cells, xxfv_range_make(offset, 8, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
            offset += 8;
            ++count;
        }
    }
    return XXFV_OK;
}

static xxfv_status fill_relocations(xxfv_document *document, size_t id, xxfv_content *content)
{
    static const char *const titles[] = {"Page RVA", "Block size", "Entries", "Offset"};
    size_t child;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    for (child = xxfv_node_child(document, id, 0); child != XXFV_NO_NODE; child = xxfv_node_get(document, child)->next_sibling) {
        const xxfv_node *n = xxfv_node_get(document, child);
        char size[16], entries[16], offset[24];
        const char *cells[4];
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)n->range.size);
        snprintf(entries, sizeof(entries), "%llu", (unsigned long long)((n->range.size - 8) / 2));
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)n->range.offset);
        cells[0] = n->title;
        cells[1] = size;
        cells[2] = entries;
        cells[3] = offset;
        if (xxfv_content_row(content, cells, n->range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static const char *relocation_type(unsigned type)
{
    static const char *const names[16] = {"ABSOLUTE", "HIGH", "LOW", "HIGHLOW", "HIGHADJ", "MACHINE_5", "RESERVED", "MACHINE_7",
                                          "MACHINE_8", "MACHINE_9", "DIR64", "11", "12", "13", "14", "15"};
    return names[type & 15];
}

static xxfv_status fill_relocation_block(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Type", "Page offset", "RVA", "Entry offset", "Raw"};
    uint32_t page;
    int64_t offset = node->range.offset, end = node->range.offset + node->range.size;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    if (!read_u32(document, offset, &page)) return XXFV_INPUT_ERROR;
    for (offset += 8; offset + 2 <= end; offset += 2) {
        uint16_t entry;
        char page_offset[16], rva[16], at[24], raw[16];
        const char *cells[5];
        uint32_t target;
        if (!read_u16(document, offset, &entry)) break;
        target = page + (entry & 0x0FFFu);
        snprintf(page_offset, sizeof(page_offset), "0x%03X", (unsigned)(entry & 0x0FFFu));
        snprintf(rva, sizeof(rva), "0x%08X", (unsigned)target);
        snprintf(at, sizeof(at), "0x%llX", (unsigned long long)offset);
        snprintf(raw, sizeof(raw), "0x%04X", (unsigned)entry);
        cells[0] = relocation_type(entry >> 12);
        cells[1] = page_offset;
        cells[2] = rva;
        cells[3] = at;
        cells[4] = raw;
        if (xxfv_content_row(content, cells, (entry >> 12) ? rva_range(state, target, state->pe.bIs64 ? 8 : 4) : xxfv_range_make(offset, 2, XXFV_NO_ADDRESS)) ==
            SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_exceptions(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    int arm = state->pe.nMachine == 0xAA64 || state->pe.nMachine == 0xA641 || state->pe.nMachine == 0xA64E || state->pe.nMachine == 0x01C4;
    int64_t offset = node->range.offset, end = node->range.offset + node->range.size, entry = arm ? 8 : 12;
    uint64_t rows = 0, total;
    if (offset < 0) {
        xxfv_content_set_note(content, "the exception directory is not in the file");
        return XXFV_OK;
    }
    if (end > xxfv_document_size(document)) end = xxfv_document_size(document);
    total = end > offset ? (uint64_t)((end - offset) / entry) : 0;
    if (arm) {
        static const char *const titles[] = {"Begin", "Unwind data", "Packed", "Offset"};
        if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    } else {
        static const char *const titles[] = {"Begin", "End", "Unwind info", "Version", "Flags", "Prolog", "Codes", "Offset"};
        if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    }
    for (; offset + entry <= end && rows < PE_ROW_LIMIT; offset += entry, ++rows) {
        uint32_t begin, second, third = 0;
        char a[16], b[16], c[16], d[8] = "", e[8] = "", f[8] = "", g[8] = "", at[24];
        if (!read_u32(document, offset, &begin) || !read_u32(document, offset + 4, &second)) break;
        if (!arm && !read_u32(document, offset + 8, &third)) break;
        if (!begin && !second && !third) continue;
        snprintf(a, sizeof(a), "0x%08X", (unsigned)begin);
        snprintf(b, sizeof(b), "0x%08X", (unsigned)second);
        snprintf(at, sizeof(at), "0x%llX", (unsigned long long)offset);
        if (arm) {
            const char *cells[4];
            cells[0] = a;
            cells[1] = b;
            cells[2] = (second & 3u) ? "yes" : "";
            cells[3] = at;
            if (xxfv_content_row(content, cells, rva_range(state, begin, 0)) == SIZE_MAX) return XXFV_NO_MEMORY;
        } else {
            const char *cells[8];
            int64_t unwind = rva_offset(state, third & ~1u);
            uint8_t info[4];
            snprintf(c, sizeof(c), "0x%08X", (unsigned)third);
            if (unwind >= 0 && xxfv_read(document, unwind, info, 4)) {
                snprintf(d, sizeof(d), "%u", (unsigned)(info[0] & 7u));
                snprintf(e, sizeof(e), "0x%X", (unsigned)(info[0] >> 3));
                snprintf(f, sizeof(f), "%u", (unsigned)info[1]);
                snprintf(g, sizeof(g), "%u", (unsigned)info[2]);
            }
            cells[0] = a;
            cells[1] = b;
            cells[2] = c;
            cells[3] = d;
            cells[4] = e;
            cells[5] = f;
            cells[6] = g;
            cells[7] = at;
            if (xxfv_content_row(content, cells, rva_range(state, begin, second > begin ? second - begin : 0)) == SIZE_MAX) return XXFV_NO_MEMORY;
        }
    }
    if (rows < total) xxfv_content_set_note(content, "first %llu of %llu entries", (unsigned long long)rows, (unsigned long long)total);
    return XXFV_OK;
}

static xxfv_status fill_tls_callbacks(xxfv_document *document, pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Address", "RVA", "Offset"};
    int64_t tls = rva_offset(state, state->pe.pDirRVA[9]), table;
    uint64_t callbacks = 0;
    unsigned i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    if (tls < 0) return XXFV_OK;
    if (state->pe.bIs64) {
        if (!read_u64(document, tls + 24, &callbacks)) return XXFV_OK;
    } else {
        uint32_t value;
        if (!read_u32(document, tls + 12, &value)) return XXFV_OK;
        callbacks = value;
    }
    if (!callbacks || callbacks < state->pe.nImageBase) return XXFV_OK;
    table = xxfv_document_address_to_offset(document, callbacks);
    for (i = 0; table >= 0 && i < 256; ++i) {
        uint64_t address = 0;
        char number[8], va[24], rva[16], offset[24] = "";
        const char *cells[4];
        int64_t at;
        if (state->pe.bIs64) {
            if (!read_u64(document, table + (int64_t)i * 8, &address)) break;
        } else {
            uint32_t value;
            if (!read_u32(document, table + (int64_t)i * 4, &value)) break;
            address = value;
        }
        if (!address) break;
        at = xxfv_document_address_to_offset(document, address);
        snprintf(number, sizeof(number), "%u", i);
        snprintf(va, sizeof(va), "0x%llX", (unsigned long long)address);
        snprintf(rva, sizeof(rva), "0x%08llX", (unsigned long long)(address - state->pe.nImageBase));
        if (at >= 0) snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)at);
        cells[0] = number;
        cells[1] = va;
        cells[2] = rva;
        cells[3] = offset;
        if (xxfv_content_row(content, cells, xxfv_range_make(at, 0, address)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_debug(xxfv_document *document, pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Type", "TimeDateStamp", "Version", "Size", "RVA", "File offset"};
    int64_t offset = node->range.offset, end = node->range.offset + node->range.size;
    unsigned count = 0;
    (void)state;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 6, titles)) return XXFV_NO_MEMORY;
    if (offset < 0) return XXFV_OK;
    for (; offset + 28 <= end && count < 256; offset += 28, ++count) {
        uint32_t stamp, type, size, rva, pointer;
        uint16_t major, minor;
        char type_text[64], s[16], version[16], sz[16], r[16], p[16];
        const char *cells[6];
        if (!read_u32(document, offset + 4, &stamp) || !read_u16(document, offset + 8, &major) || !read_u16(document, offset + 10, &minor) ||
            !read_u32(document, offset + 12, &type) || !read_u32(document, offset + 16, &size) || !read_u32(document, offset + 20, &rva) ||
            !read_u32(document, offset + 24, &pointer))
            break;
        snprintf(type_text, sizeof(type_text), "%s (%u)", xx_pe_inspect_debug_type_name(type), (unsigned)type);
        snprintf(s, sizeof(s), "0x%08X", (unsigned)stamp);
        snprintf(version, sizeof(version), "%u.%u", (unsigned)major, (unsigned)minor);
        snprintf(sz, sizeof(sz), "0x%X", (unsigned)size);
        snprintf(r, sizeof(r), "0x%08X", (unsigned)rva);
        snprintf(p, sizeof(p), "0x%08X", (unsigned)pointer);
        cells[0] = type_text;
        cells[1] = s;
        cells[2] = version;
        cells[3] = sz;
        cells[4] = r;
        cells[5] = p;
        if (xxfv_content_row(content, cells, xxfv_range_make(pointer ? (int64_t)pointer : XXFV_NO_OFFSET, size, rva ? rva_address(state, rva) : XXFV_NO_ADDRESS)) == SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_codeview(xxfv_document *document, const xxfv_node *node, xxfv_content *content)
{
    xx_pe_codeview_info info;
    Abstractformat *reader = xxfv_document_reader(document);
    xxfv_range none = xxfv_range_none();
    if (!reader || !xx_pe_get_codeview_info((xx_pe *)reader, &info)) return XXFV_NOT_FOUND;
    if (info.signature == XX_PE_CODEVIEW_SIGNATURE_RSDS) {
        char guid[40], key[34];
        (void)xx_pe_codeview_guid_to_string(info.guid, true, guid, sizeof(guid));
        (void)xx_pe_codeview_guid_to_string(info.guid, false, key, sizeof(key));
        xxfv_content_field(content, "Signature", NULL, node->range, "RSDS");
        xxfv_content_field(content, "GUID", NULL, none, "%s", guid);
        xxfv_content_field(content, "Age", NULL, none, "%u", (unsigned)info.age);
        xxfv_content_field(content, "Symbol store key", "GUID + age", none, "%s%X", key, (unsigned)info.age);
    } else {
        xxfv_content_field(content, "Signature", NULL, node->range, "NB10");
        xxfv_content_field(content, "Time stamp", NULL, none, "0x%08X", (unsigned)info.nb10_signature);
        xxfv_content_field(content, "Age", NULL, none, "%u", (unsigned)info.age);
    }
    xxfv_content_field(content, "PDB path", info.is_path_truncated ? "truncated" : NULL, none, "%s", info.pdb_path);
    return XXFV_OK;
}

static const char *certificate_type(uint16_t type)
{
    return type == 1 ? "X509" : type == 2 ? "PKCS#7 signed data" : type == 3 ? "reserved" : type == 4 ? "terminal server key" : "?";
}

static xxfv_status fill_certificates(xxfv_document *document, size_t id, xxfv_content *content)
{
    static const char *const titles[] = {"Certificate", "Offset", "Length", "Revision", "Type"};
    size_t child;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    for (child = xxfv_node_child(document, id, 0); child != XXFV_NO_NODE; child = xxfv_node_get(document, child)->next_sibling) {
        const xxfv_node *n = xxfv_node_get(document, child);
        uint16_t revision = 0, type = 0;
        char offset[24], length[16], rev[16], ty[48];
        const char *cells[5];
        (void)read_u16(document, n->range.offset + 4, &revision);
        (void)read_u16(document, n->range.offset + 6, &type);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)n->range.offset);
        snprintf(length, sizeof(length), "0x%llX", (unsigned long long)n->range.size);
        snprintf(rev, sizeof(rev), "0x%04X", (unsigned)revision);
        snprintf(ty, sizeof(ty), "%s (%u)", certificate_type(type), (unsigned)type);
        cells[0] = n->title;
        cells[1] = offset;
        cells[2] = length;
        cells[3] = rev;
        cells[4] = ty;
        if (xxfv_content_row(content, cells, n->range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_dotnet(pe_state *state, const xxfv_node *node, xxfv_content *content)
{
    const xx_dotnet_inspect_cli *cli = &state->net.cli;
    xxfv_range none = xxfv_range_none();
    if (!state->has_net) {
        xxfv_content_field(content, "COM descriptor", "the CLI header cannot be read", node->range, "RVA 0x%08X size 0x%X", (unsigned)state->pe.pDirRVA[14],
                           (unsigned)state->pe.pDirSize[14]);
        return XXFV_OK;
    }
    xxfv_content_field(content, "CLI header", NULL, xxfv_range_make(cli->nCliOffset, 72, XXFV_NO_ADDRESS), "offset 0x%llX", (unsigned long long)cli->nCliOffset);
    xxfv_content_field(content, "Runtime version", NULL, none, "%s", state->net.pNetVersion ? state->net.pNetVersion : "");
    xxfv_content_field(content, "Flags", (cli->nFlags & 1u) ? "IL only" : NULL, none, "0x%08X", (unsigned)cli->nFlags);
    if (cli->nEntryPointToken) xxfv_content_field(content, "Entry point token", NULL, none, "0x%08X", (unsigned)cli->nEntryPointToken);
    else if (cli->nEntryPointRVA) xxfv_content_field(content, "Entry point RVA", "native", none, "0x%08X", (unsigned)cli->nEntryPointRVA);
    xxfv_content_field(content, "Metadata", NULL, xxfv_range_make(cli->nMetaOffset, cli->nMetaSize, XXFV_NO_ADDRESS), "offset 0x%llX size 0x%llX",
                       (unsigned long long)cli->nMetaOffset, (unsigned long long)cli->nMetaSize);
    {
        char *assembly = xx_dotnet_inspect_net_assembly_name(&state->net);
        char *module = xx_dotnet_inspect_net_module_name(&state->net);
        if (assembly && *assembly) xxfv_content_field(content, "Assembly", NULL, none, "%s", assembly);
        if (module && *module) xxfv_content_field(content, "Module", NULL, none, "%s", module);
        if (assembly) xx_mem_free(assembly);
        if (module) xx_mem_free(module);
    }
    return XXFV_OK;
}

static xxfv_status fill_dotnet_streams(pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"Stream", "Offset", "Size"};
    const xx_dotnet_inspect_cli *cli = &state->net.cli;
    const char *names[5] = {"#~", "#Strings", "#Blob", "#GUID", "#US"};
    int64_t offsets[5], sizes[5];
    int i;
    offsets[0] = cli->nTablesOffset;
    sizes[0] = cli->nTablesSize;
    offsets[1] = cli->nStringsOffset;
    sizes[1] = cli->nStringsSize;
    offsets[2] = cli->nBlobOffset;
    sizes[2] = cli->nBlobSize;
    offsets[3] = cli->nGuidOffset;
    sizes[3] = cli->nGuidSize;
    offsets[4] = cli->nUSOffset;
    sizes[4] = cli->nUSSize;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 3, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < 5; ++i) {
        char offset[24], size[24];
        const char *cells[3];
        if (offsets[i] <= 0 && sizes[i] <= 0) continue;
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)offsets[i]);
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)sizes[i]);
        cells[0] = names[i];
        cells[1] = offset;
        cells[2] = size;
        if (xxfv_content_row(content, cells, xxfv_range_make(offsets[i], sizes[i], XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static const char *metadata_table_name(unsigned index)
{
    static const char *const names[0x38] = {"Module",          "TypeRef",          "TypeDef",          "FieldPtr",
                                            "Field",           "MethodPtr",        "MethodDef",        "ParamPtr",
                                            "Param",           "InterfaceImpl",    "MemberRef",        "Constant",
                                            "CustomAttribute", "FieldMarshal",     "DeclSecurity",     "ClassLayout",
                                            "FieldLayout",     "StandAloneSig",    "EventMap",         "EventPtr",
                                            "Event",           "PropertyMap",      "PropertyPtr",      "Property",
                                            "MethodSemantics", "MethodImpl",       "ModuleRef",        "TypeSpec",
                                            "ImplMap",         "FieldRVA",         "ENCLog",           "ENCMap",
                                            "Assembly",        "AssemblyProcessor", "AssemblyOS",      "AssemblyRef",
                                            "AssemblyRefProcessor", "AssemblyRefOS", "File",           "ExportedType",
                                            "ManifestResource", "NestedClass",     "GenericParam",     "MethodSpec",
                                            "GenericParamConstraint", "0x2D",      "0x2E",             "0x2F",
                                            "Document",        "MethodDebugInformation", "LocalScope", "LocalVariable",
                                            "LocalConstant",   "ImportScope",      "StateMachineMethod", "CustomDebugInformation"};
    return index < 0x38 ? names[index] : "?";
}

static xxfv_status fill_dotnet_tables(pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Table", "Rows", "Row size", "Offset"};
    unsigned i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < 64; ++i) {
        char number[8], rows[16], size[16], offset[24];
        const char *cells[5];
        if (!state->net.cli.pRows[i]) continue;
        snprintf(number, sizeof(number), "0x%02X", i);
        snprintf(rows, sizeof(rows), "%u", (unsigned)state->net.cli.pRows[i]);
        snprintf(size, sizeof(size), "%d", state->net.cli.pElementSize[i]);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)state->net.cli.pTableOffset[i]);
        cells[0] = number;
        cells[1] = metadata_table_name(i);
        cells[2] = rows;
        cells[3] = size;
        cells[4] = offset;
        if (xxfv_content_row(content, cells,
                             xxfv_range_make(state->net.cli.pTableOffset[i], (int64_t)state->net.cli.pRows[i] * state->net.cli.pElementSize[i], XXFV_NO_ADDRESS)) == SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_version(pe_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"Key", "Value"};
    int i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 2, titles)) return XXFV_NO_MEMORY;
    if (state->pe.nFileVersionMS || state->pe.nFileVersionLS) {
        char value[48];
        const char *cells[2];
        snprintf(value, sizeof(value), "%u.%u.%u.%u", (unsigned)(state->pe.nFileVersionMS >> 16), (unsigned)(state->pe.nFileVersionMS & 0xFFFFu),
                 (unsigned)(state->pe.nFileVersionLS >> 16), (unsigned)(state->pe.nFileVersionLS & 0xFFFFu));
        cells[0] = "(fixed) FileVersion";
        cells[1] = value;
        if (xxfv_content_row(content, cells, xxfv_range_none()) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    for (i = 0; i < state->pe.nVersionCount; ++i) {
        const char *cells[2];
        cells[0] = state->pe.pVersionRecords[i].pKey;
        cells[1] = state->pe.pVersionRecords[i].pValue;
        if (xxfv_content_row(content, cells, xxfv_range_none()) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status pe_fill(xxfv_document *document, void *opaque, size_t id, xxfv_content *content)
{
    pe_state *state = (pe_state *)opaque;
    const xxfv_node *node = xxfv_node_get(document, id);
    switch (node->tag) {
        case P_STRUCT: return fill_struct(document, node, content);
        case P_DOS_STUB:
        case P_SECTION_HEX:
        case P_CERTIFICATE:
        case P_OVERLAY_HEX:
            content->view = XXFV_VIEW_HEX;
            content->range = node->range;
            return XXFV_OK;
        case P_SECTION_DISASM:
            content->view = XXFV_VIEW_DISASM;
            content->range = node->range;
            return XXFV_OK;
        case P_NT:
            if (!state->valid) {
                content->view = XXFV_VIEW_TEXT;
                xxfv_content_set_text(content, "The PE headers cannot be read: the file is damaged or truncated.\n");
                return XXFV_OK;
            }
            return XXFV_UNSUPPORTED; /* the default folder listing */
        case P_RICH: return fill_rich(state, content);
        case P_DATA_DIRECTORIES: return fill_data_directories(state, content);
        case P_SECTIONS: return fill_sections(document, state, content);
        case P_SECTION: return fill_section(document, state, node, content);
        case P_IMPORT_DESCRIPTORS: return fill_import_descriptors(document, state, node, content);
        case P_DELAY_IMPORTS: return fill_delay_imports(document, state, node, content);
        case P_BOUND_IMPORTS: return fill_bound_imports(document, node, content);
        case P_RELOCATIONS: return fill_relocations(document, id, content);
        case P_RELOCATION_BLOCK: return fill_relocation_block(document, state, node, content);
        case P_EXCEPTIONS: return fill_exceptions(document, state, node, content);
        case P_TLS_CALLBACKS: return fill_tls_callbacks(document, state, content);
        case P_DEBUG: return fill_debug(document, state, node, content);
        case P_CODEVIEW: return fill_codeview(document, node, content);
        case P_CERTIFICATES: return fill_certificates(document, id, content);
        case P_DOTNET: return fill_dotnet(state, node, content);
        case P_DOTNET_STREAMS: return fill_dotnet_streams(state, content);
        case P_DOTNET_TABLES: return fill_dotnet_tables(state, content);
        case P_OVERLAY:
            xxfv_content_field(content, "Offset", NULL, node->range, "0x%llX", (unsigned long long)node->range.offset);
            xxfv_content_field(content, "Size", NULL, node->range, "0x%llX (%lld)", (unsigned long long)node->range.size, (long long)node->range.size);
            xxfv_content_field(content, "Entropy", NULL, node->range, "%.5f", xxfv_entropy(document, node->range.offset, node->range.size));
            return XXFV_OK;
        case P_MANIFEST:
            content->view = XXFV_VIEW_TEXT;
            xxfv_content_set_text(content, state->pe.pManifest);
            return XXFV_OK;
        case P_VERSION: return fill_version(state, content);
        default: return XXFV_UNSUPPORTED;
    }
}

static void pe_overview(xxfv_document *document, void *opaque, xxfv_content *content)
{
    pe_state *state = (pe_state *)opaque;
    xxfv_range none = xxfv_range_none();
    (void)document;
    if (!state || !state->valid) {
        xxfv_content_field(content, "PE", "damaged", none, "the PE headers cannot be read");
        return;
    }
    xxfv_content_field(content, "Format", NULL, none, "%s%s", state->pe.bIs64 ? "PE32+" : "PE32", state->has_net ? " (.NET)" : "");
    xxfv_content_field(content, "Machine", xxfv_pe_machine_name(state->pe.nMachine), none, "0x%04X", (unsigned)state->pe.nMachine);
    xxfv_content_field(content, "Subsystem", subsystem_name(state->pe.nSubsystem), none, "%u", (unsigned)state->pe.nSubsystem);
    xxfv_content_field(content, "Characteristics", (state->pe.nCharacteristics & 0x2000u) ? "DLL" : "executable", none, "0x%04X", (unsigned)state->pe.nCharacteristics);
    xxfv_content_field(content, "TimeDateStamp", NULL, none, "0x%08X", (unsigned)state->pe.nTimeDateStamp);
    xxfv_content_field(content, "Linker", NULL, none, "%u.%u", (unsigned)state->pe.nMajorLinkerVersion, (unsigned)state->pe.nMinorLinkerVersion);
    xxfv_content_field(content, "AddressOfEntryPoint", NULL, none, "0x%08X", (unsigned)state->pe.nAddressOfEntryPoint);
    xxfv_content_field(content, "Sections", NULL, none, "%d", state->pe.nSectionCount);
    xxfv_content_field(content, "CheckSum", NULL, none, "0x%08X", (unsigned)state->pe.nCheckSum);
    if (state->pe.nImportHash64) xxfv_content_field(content, "Import hash", "xxfclib position hash", none, "%016llX", (unsigned long long)state->pe.nImportHash64);
    if (state->pe.nOverlaySize > 0)
        xxfv_content_field(content, "Overlay", NULL, xxfv_range_make(state->pe.nOverlayOffset, state->pe.nOverlaySize, XXFV_NO_ADDRESS), "offset 0x%llX size 0x%llX",
                           (unsigned long long)state->pe.nOverlayOffset, (unsigned long long)state->pe.nOverlaySize);
}

const xxfv_provider xxfv_provider_pe = {XXFV_PROVIDER_ABI, "pe",      "PE",      pe_detect, pe_create_reader, pe_free_reader,
                                        pe_open,           pe_close, pe_build, pe_expand, pe_fill,          pe_overview};
