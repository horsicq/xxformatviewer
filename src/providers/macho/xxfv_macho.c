/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The Mach-O provider: thin Mach-O files (32/64-bit, either byte order) and
 * universal (fat) files, whose every architecture slice gets the thin pages.
 *
 * Header and load-command pages are the DataStructs structures of
 * macho.xxds (XX_MACHO_DATA_STRUCT_*), looked up by their file offset. A thin
 * file uses the document's reader (xxfv_struct_*); each slice of a fat file
 * has its own xx_macho reader over a sub-device, and its structures are
 * shifted to file offsets here. The tables the reader does not expose
 * (load commands, segments/sections, dylibs, rebase/bind opcode streams,
 * export trie, nlist symbols, string table, indirect symbols, relocations,
 * function starts, data in code, code-signature blobs, chained-fixup
 * imports) are decoded natively with bounds checks and row caps. */
#include "xxformatviewer/xxformatviewer.h"

#include <xxfclib/formats/executable/macho/xx_macho.h>
#include <xxfclib/formats/xx_format_streams.h>
#include <xxfclib/io/xx_io.h>
#include <xxfclib/strings/xx_string.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const xxfv_provider xxfv_provider_macho;

#define MACHO_ROW_LIMIT 20000u          /* rows of a natively decoded table */
#define MACHO_MAX_COMMANDS 4096u        /* load commands parsed */
#define MACHO_MAX_SECTIONS 8192u
#define MACHO_MAX_SLICES 64u            /* fat architectures shown */
#define MACHO_MAX_PAYLOAD (64u << 20)   /* bytes of a linkedit payload decoded */
#define MACHO_MAX_SYMBOLS 2000000u      /* nlist entries loaded for name lookups */
#define MACHO_MAX_CHILDREN 4096u        /* DataStructs children of one load command */
#define MACHO_DISASM_LIMIT 2000u

enum {
    P_STRUCT = 1, /* DataStructs structure at an offset; hex fallback */
    P_DAMAGED,
    P_FAT_HEADER,
    P_ARCHS,
    P_ARCH,
    P_ARCH_RAW,
    P_COMMANDS,
    P_SEGMENTS,
    P_SEGMENT,
    P_SECTIONS,
    P_HEX,
    P_DISASM,
    P_DISASM_TABLE,
    P_SECTION_RELOCS,
    P_LIBRARIES,
    P_REBASE,
    P_BIND,
    P_WEAK_BIND,
    P_LAZY_BIND,
    P_EXPORT_TRIE,
    P_SYMBOLS,
    P_STRING_TABLE,
    P_INDIRECT,
    P_EXTREL,
    P_LOCREL,
    P_TOC,
    P_MODULES,
    P_EXTREFS,
    P_FUNCTIONS,
    P_DATA_IN_CODE,
    P_CODE_SIGNATURE,
    P_BLOB_TEXT,
    P_CHAINED_IMPORTS,
    P_EXCEPTIONS,
    P_OVERLAY,
    P_ENTRY
};

/* node->index: image (8 bits) | id (16 bits) | item (40 bits) */
#define KEY(image, id, item) (((uint64_t)(image) << 56) | ((uint64_t)((id) & 0xFFFFu) << 40) | ((uint64_t)(item) & 0xFFFFFFFFFFull))
#define KEY_IMAGE(index) ((size_t)((index) >> 56))
#define KEY_ID(index) ((uint32_t)(((index) >> 40) & 0xFFFFu))
#define KEY_ITEM(index) ((uint64_t)((index) & 0xFFFFFFFFFFull))

typedef struct mcommand {
    int64_t offset; /* relative to the image */
    uint32_t cmd, size;
} mcommand;

typedef struct msegment {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t maxprot, initprot, nsects, flags;
    int64_t command; /* relative offset of the command */
    uint32_t first_section, section_count;
} msegment;

typedef struct msection {
    char sectname[17], segname[17];
    uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
    int64_t header; /* relative offset of the section header */
    uint32_t segment;
} msection;

typedef struct mlinkedit {
    int present;
    int64_t command;
    uint32_t dataoff, datasize;
} mlinkedit;

typedef struct msymbol {
    uint32_t strx;
    uint8_t type, sect;
    uint16_t desc;
    uint64_t value;
} msymbol;

typedef struct mimage {
    int64_t base, size; /* the Mach-O bytes in the file */
    int valid, is64, big;
    uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags;
    int64_t header_size;
    mcommand *commands;
    uint32_t command_count;
    int commands_cut;
    msegment *segments;
    uint32_t segment_count;
    msection *sections;
    uint32_t section_count;
    int has_symtab;
    uint32_t symoff, nsyms, stroff, strsize;
    int has_dysymtab;
    uint32_t dys[18];
    int has_dyld_info, dyld_only;
    int64_t dyld_command;
    uint32_t dyld[10];
    mlinkedit function_starts, data_in_code, code_signature, chained_fixups, exports_trie;
    int has_main;
    uint64_t entryoff, stacksize;
    uint64_t entry; /* address, XXFV_NO_ADDRESS none */
    int has_uuid;
    uint8_t uuid[16];
    char version_text[96], build_text[128], source_text[48];
    uint32_t library_count;
    int64_t end; /* measured end (relative) */
    /* fat slices: an own reader over a sub-device; thin: the document reader */
    xx_io_device *sub;
    xx_macho *reader;
    xx_data_struct *structs;
    char **struct_names;
    size_t struct_count;
    int structs_loaded;
    /* caches for name lookups */
    char *strtab;
    uint32_t strtab_size;
    int strtab_loaded;
    msymbol *symbols;
    uint32_t symbol_count;
    int symbols_loaded;
} mimage;

typedef struct march {
    uint32_t cputype, cpusubtype, align, reserved;
    uint64_t offset, size;
    int image; /* index into images, -1: not a Mach-O slice */
} march;

typedef struct macho_state {
    int fat, fat64, fat_le;
    uint32_t nfat;
    march *archs;
    uint32_t arch_count;
    mimage *images;
    size_t image_count;
} macho_state;

/* ---------------------------------------------------------------- helpers */

static const xxfv_provider *self(void)
{
    return &xxfv_provider_macho;
}

static size_t add(xxfv_document *document, size_t parent, const char *title, xxfv_view view, uint32_t tag, uint64_t index, xxfv_range range)
{
    return xxfv_node_add(document, parent, title, view, self(), tag, index, range);
}

static uint32_t get32(const uint8_t *p, int big)
{
    return big ? ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]
               : (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t get16(const uint8_t *p, int big)
{
    return big ? (uint16_t)((p[0] << 8) | p[1]) : (uint16_t)(p[0] | (p[1] << 8));
}

static uint64_t get64(const uint8_t *p, int big)
{
    uint64_t a = get32(p, big), b = get32(p + 4, big);
    return big ? (a << 32) | b : (b << 32) | a;
}

/* Bytes of the image: relative offset, bounded by the image. */
static int img_read(xxfv_document *document, const mimage *img, int64_t rel, void *buffer, size_t size)
{
    if (rel < 0 || (int64_t)size > img->size || rel > img->size - (int64_t)size) return 0;
    return xxfv_read(document, img->base + rel, buffer, size);
}

static int img_u32(xxfv_document *document, const mimage *img, int64_t rel, uint32_t *value)
{
    uint8_t b[4];
    if (!img_read(document, img, rel, b, 4)) return 0;
    *value = get32(b, img->big);
    return 1;
}

/* A file range of the image: relative offset/size clipped to the image. */
static xxfv_range img_range(const mimage *img, int64_t rel, int64_t size, uint64_t address)
{
    if (rel < 0 || rel >= img->size || size < 0) return xxfv_range_make(XXFV_NO_OFFSET, 0, address);
    if (size > img->size - rel) size = img->size - rel;
    return xxfv_range_make(img->base + rel, size, address);
}

/* The payload of a linkedit range (relative offset/size), clipped and capped. */
static uint8_t *img_payload(xxfv_document *document, const mimage *img, int64_t rel, uint64_t size, size_t *out_size, int *cut)
{
    uint8_t *data;
    *out_size = 0;
    *cut = 0;
    if (rel < 0 || rel >= img->size || !size) return NULL;
    if ((int64_t)size > img->size - rel) {
        size = (uint64_t)(img->size - rel);
        *cut = 1;
    }
    if (size > MACHO_MAX_PAYLOAD) {
        size = MACHO_MAX_PAYLOAD;
        *cut = 1;
    }
    data = (uint8_t *)malloc((size_t)size + 1);
    if (!data) return NULL;
    if (!img_read(document, img, rel, data, (size_t)size)) {
        free(data);
        return NULL;
    }
    data[size] = 0;
    *out_size = (size_t)size;
    return data;
}

static int read_uleb(const uint8_t *data, size_t size, size_t *position, uint64_t *value)
{
    uint64_t result = 0;
    unsigned shift = 0;
    while (*position < size) {
        uint8_t b = data[(*position)++];
        if (shift < 64) result |= (uint64_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            *value = result;
            return 1;
        }
        if (shift > 70) return 0;
    }
    return 0;
}

static int read_sleb(const uint8_t *data, size_t size, size_t *position, int64_t *value)
{
    int64_t result = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    while (*position < size) {
        b = data[(*position)++];
        if (shift < 64) result |= (int64_t)((uint64_t)(b & 0x7F) << shift);
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) result |= (int64_t)(~(uint64_t)0 << shift);
            *value = result;
            return 1;
        }
        if (shift > 70) return 0;
    }
    return 0;
}

static void copy_name(char *out, const uint8_t *in, size_t size)
{
    size_t i;
    for (i = 0; i < size && in[i]; ++i) out[i] = in[i] >= 0x20 && in[i] < 0x7F ? (char)in[i] : '?';
    out[i] = 0;
}

static void version_text(uint32_t v, char *out, size_t size)
{
    if (v & 0xFF) snprintf(out, size, "%u.%u.%u", (unsigned)(v >> 16), (unsigned)((v >> 8) & 0xFF), (unsigned)(v & 0xFF));
    else snprintf(out, size, "%u.%u", (unsigned)(v >> 16), (unsigned)((v >> 8) & 0xFF));
}

static const char *cpu_name(uint32_t cputype)
{
    switch (cputype) {
        case 7: return "x86";
        case 0x01000007: return "x86_64";
        case 12: return "ARM";
        case 0x0100000C: return "ARM64";
        case 0x0200000C: return "ARM64_32";
        case 18: return "PowerPC";
        case 0x01000012: return "PowerPC64";
        case 6: return "MC680x0";
        case 8: return "MIPS";
        case 10: return "MC98000";
        case 11: return "HPPA";
        case 13: return "MC88000";
        case 14: return "SPARC";
        case 15: return "i860";
        case 16: return "Alpha";
        case 0xFFFFFFFFu: return "ANY";
        default: return "?";
    }
}

static const char *arch_short(uint32_t cputype, uint32_t subtype)
{
    switch (cputype) {
        case 7: return "i386";
        case 0x01000007: return (subtype & 0xFF) == 8 ? "x86_64h" : "x86_64";
        case 12: return "arm";
        case 0x0100000C: return (subtype & 0xFF) == 2 ? "arm64e" : "arm64";
        case 0x0200000C: return "arm64_32";
        case 18: return "ppc";
        case 0x01000012: return "ppc64";
        case 6: return "m68k";
        case 14: return "sparc";
        case 15: return "i860";
        case 11: return "hppa";
        case 13: return "m88k";
        default: return "unknown";
    }
}

static const char *file_type_name(uint32_t type)
{
    static const char *const names[] = {"?",      "OBJECT",     "EXECUTE",     "FVMLIB", "CORE",       "PRELOAD",     "DYLIB",      "DYLINKER",
                                        "BUNDLE", "DYLIB_STUB", "DSYM",        "KEXT_BUNDLE", "FILESET", "GPU_EXECUTE", "GPU_DYLIB"};
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : "?";
}

static const char *command_name(uint32_t cmd)
{
    switch (cmd) {
        case 0x1: return "LC_SEGMENT";
        case 0x2: return "LC_SYMTAB";
        case 0x3: return "LC_SYMSEG";
        case 0x4: return "LC_THREAD";
        case 0x5: return "LC_UNIXTHREAD";
        case 0x6: return "LC_LOADFVMLIB";
        case 0x7: return "LC_IDFVMLIB";
        case 0x8: return "LC_IDENT";
        case 0x9: return "LC_FVMFILE";
        case 0xA: return "LC_PREPAGE";
        case 0xB: return "LC_DYSYMTAB";
        case 0xC: return "LC_LOAD_DYLIB";
        case 0xD: return "LC_ID_DYLIB";
        case 0xE: return "LC_LOAD_DYLINKER";
        case 0xF: return "LC_ID_DYLINKER";
        case 0x10: return "LC_PREBOUND_DYLIB";
        case 0x11: return "LC_ROUTINES";
        case 0x12: return "LC_SUB_FRAMEWORK";
        case 0x13: return "LC_SUB_UMBRELLA";
        case 0x14: return "LC_SUB_CLIENT";
        case 0x15: return "LC_SUB_LIBRARY";
        case 0x16: return "LC_TWOLEVEL_HINTS";
        case 0x17: return "LC_PREBIND_CKSUM";
        case 0x80000018: return "LC_LOAD_WEAK_DYLIB";
        case 0x19: return "LC_SEGMENT_64";
        case 0x1A: return "LC_ROUTINES_64";
        case 0x1B: return "LC_UUID";
        case 0x8000001C: return "LC_RPATH";
        case 0x1D: return "LC_CODE_SIGNATURE";
        case 0x1E: return "LC_SEGMENT_SPLIT_INFO";
        case 0x8000001F: return "LC_REEXPORT_DYLIB";
        case 0x20: return "LC_LAZY_LOAD_DYLIB";
        case 0x21: return "LC_ENCRYPTION_INFO";
        case 0x22: return "LC_DYLD_INFO";
        case 0x80000022: return "LC_DYLD_INFO_ONLY";
        case 0x80000023: return "LC_LOAD_UPWARD_DYLIB";
        case 0x24: return "LC_VERSION_MIN_MACOSX";
        case 0x25: return "LC_VERSION_MIN_IPHONEOS";
        case 0x26: return "LC_FUNCTION_STARTS";
        case 0x27: return "LC_DYLD_ENVIRONMENT";
        case 0x80000028: return "LC_MAIN";
        case 0x29: return "LC_DATA_IN_CODE";
        case 0x2A: return "LC_SOURCE_VERSION";
        case 0x2B: return "LC_DYLIB_CODE_SIGN_DRS";
        case 0x2C: return "LC_ENCRYPTION_INFO_64";
        case 0x2D: return "LC_LINKER_OPTION";
        case 0x2E: return "LC_LINKER_OPTIMIZATION_HINT";
        case 0x2F: return "LC_VERSION_MIN_TVOS";
        case 0x30: return "LC_VERSION_MIN_WATCHOS";
        case 0x31: return "LC_NOTE";
        case 0x32: return "LC_BUILD_VERSION";
        case 0x80000033: return "LC_DYLD_EXPORTS_TRIE";
        case 0x80000034: return "LC_DYLD_CHAINED_FIXUPS";
        case 0x80000035: return "LC_FILESET_ENTRY";
        case 0x36: return "LC_ATOM_INFO";
        case 0x37: return "LC_FUNCTION_VARIANTS";
        case 0x38: return "LC_FUNCTION_VARIANT_FIXUPS";
        case 0x39: return "LC_TARGET_TRIPLE";
        case 0x3A: return "LC_LAZY_LOAD_DYLIB_INFO";
        default: return "LC_?";
    }
}

static const char *platform_name(uint32_t platform)
{
    static const char *const names[] = {"?",         "macOS",         "iOS",          "tvOS",       "watchOS", "bridgeOS", "Mac Catalyst",
                                        "iOS simulator", "tvOS simulator", "watchOS simulator", "DriverKit", "visionOS", "visionOS simulator"};
    return platform < sizeof(names) / sizeof(names[0]) ? names[platform] : "?";
}

static void header_flags_text(uint32_t flags, char *out, size_t size)
{
    static const struct {
        uint32_t bit;
        const char *name;
    } names[] = {{0x1, "NOUNDEFS"},         {0x2, "INCRLINK"},        {0x4, "DYLDLINK"},          {0x8, "BINDATLOAD"},        {0x10, "PREBOUND"},
                 {0x20, "SPLIT_SEGS"},      {0x40, "LAZY_INIT"},      {0x80, "TWOLEVEL"},         {0x100, "FORCE_FLAT"},      {0x200, "NOMULTIDEFS"},
                 {0x400, "NOFIXPREBINDING"}, {0x800, "PREBINDABLE"},  {0x1000, "ALLMODSBOUND"},   {0x2000, "SUBSECTIONS_VIA_SYMBOLS"},
                 {0x4000, "CANONICAL"},     {0x8000, "WEAK_DEFINES"}, {0x10000, "BINDS_TO_WEAK"}, {0x20000, "ALLOW_STACK_EXECUTION"},
                 {0x40000, "ROOT_SAFE"},    {0x80000, "SETUID_SAFE"}, {0x100000, "NO_REEXPORTED_DYLIBS"}, {0x200000, "PIE"},
                 {0x400000, "DEAD_STRIPPABLE_DYLIB"}, {0x800000, "HAS_TLV_DESCRIPTORS"}, {0x1000000, "NO_HEAP_EXECUTION"},
                 {0x2000000, "APP_EXTENSION_SAFE"}, {0x4000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"}, {0x8000000, "SIM_SUPPORT"},
                 {0x80000000u, "DYLIB_IN_CACHE"}};
    size_t i, used = 0;
    out[0] = 0;
    for (i = 0; i < sizeof(names) / sizeof(names[0]) && used < size; ++i)
        if (flags & names[i].bit) used += (size_t)snprintf(out + used, size - used, "%s%s", used ? " " : "", names[i].name);
}

static const char *section_type_name(uint32_t flags)
{
    static const char *const names[] = {"regular",
                                        "zerofill",
                                        "cstring_literals",
                                        "4byte_literals",
                                        "8byte_literals",
                                        "literal_pointers",
                                        "non_lazy_symbol_pointers",
                                        "lazy_symbol_pointers",
                                        "symbol_stubs",
                                        "mod_init_func_pointers",
                                        "mod_term_func_pointers",
                                        "coalesced",
                                        "gb_zerofill",
                                        "interposing",
                                        "16byte_literals",
                                        "dtrace_dof",
                                        "lazy_dylib_symbol_pointers",
                                        "thread_local_regular",
                                        "thread_local_zerofill",
                                        "thread_local_variables",
                                        "thread_local_variable_pointers",
                                        "thread_local_init_function_pointers",
                                        "init_func_offsets"};
    uint32_t type = flags & 0xFF;
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : "?";
}

static int section_is_zerofill(const msection *s)
{
    uint32_t type = s->flags & 0xFF;
    return type == 1 || type == 12 || type == 18;
}

static int section_is_code(const msection *s)
{
    return (s->flags & 0x80000000u) || (s->flags & 0x00000400u);
}

static xxfv_range section_range(const mimage *img, const msection *s)
{
    if (section_is_zerofill(s) || !s->offset || !s->size) return xxfv_range_make(XXFV_NO_OFFSET, 0, s->addr);
    return img_range(img, s->offset, (int64_t)s->size, s->addr);
}

static void protection_text(uint32_t p, char *out)
{
    out[0] = (p & 1) ? 'r' : '-';
    out[1] = (p & 2) ? 'w' : '-';
    out[2] = (p & 4) ? 'x' : '-';
    out[3] = 0;
}

/* Address of a relative file offset through the segments; XXFV_NO_ADDRESS. */
static uint64_t img_address(const mimage *img, uint64_t rel)
{
    uint32_t i;
    for (i = 0; i < img->segment_count; ++i) {
        const msegment *s = &img->segments[i];
        if (s->filesize && rel >= s->fileoff && rel - s->fileoff < s->filesize) return s->vmaddr + (rel - s->fileoff);
    }
    return XXFV_NO_ADDRESS;
}

/* Relative file offset of an address; -1 none. */
static int64_t img_offset(const mimage *img, uint64_t address)
{
    uint32_t i;
    for (i = 0; i < img->segment_count; ++i) {
        const msegment *s = &img->segments[i];
        if (s->filesize && address >= s->vmaddr && address - s->vmaddr < s->filesize && address - s->vmaddr < s->vmsize + 1) {
            uint64_t rel = s->fileoff + (address - s->vmaddr);
            return rel < (uint64_t)img->size ? (int64_t)rel : -1;
        }
    }
    return -1;
}

/* The base address of the image (the segment mapping file offset 0). */
static uint64_t img_text_base(const mimage *img)
{
    uint32_t i;
    for (i = 0; i < img->segment_count; ++i)
        if (img->segments[i].fileoff == 0 && img->segments[i].filesize) return img->segments[i].vmaddr;
    for (i = 0; i < img->segment_count; ++i)
        if (!strcmp(img->segments[i].name, "__TEXT")) return img->segments[i].vmaddr;
    return 0;
}

/* Disassembler mode of the image's CPU (xxfv_disasm_mode_name index). */
static size_t img_mode(const mimage *img)
{
    const char *name;
    size_t i;
    switch (img->cputype) {
        case 0x01000007: name = "x86-64"; break;
        case 7: name = "x86-32"; break;
        case 0x0100000C:
        case 0x0200000C: name = "arm64"; break;
        case 12: name = "arm32"; break;
        default: return SIZE_MAX;
    }
    for (i = 0; i < xxfv_disasm_mode_count(); ++i)
        if (!strcmp(xxfv_disasm_mode_name(i), name)) return i;
    return SIZE_MAX;
}

/* ----------------------------------------------------------- string/nlist */

static void load_strtab(xxfv_document *document, mimage *img)
{
    size_t size = 0;
    int cut = 0;
    if (img->strtab_loaded) return;
    img->strtab_loaded = 1;
    if (!img->has_symtab || !img->strsize) return;
    img->strtab = (char *)img_payload(document, img, img->stroff, img->strsize, &size, &cut);
    img->strtab_size = (uint32_t)size;
}

static const char *string_at(xxfv_document *document, mimage *img, uint32_t strx)
{
    load_strtab(document, img);
    if (!img->strtab || strx >= img->strtab_size) return "";
    return img->strtab + strx; /* the buffer ends with a NUL */
}

static void load_symbols(xxfv_document *document, mimage *img)
{
    uint32_t n, entry = img->is64 ? 16u : 12u, count;
    size_t size = 0;
    int cut = 0;
    uint8_t *data;
    if (img->symbols_loaded) return;
    img->symbols_loaded = 1;
    if (!img->has_symtab || !img->nsyms) return;
    count = img->nsyms > MACHO_MAX_SYMBOLS ? MACHO_MAX_SYMBOLS : img->nsyms;
    data = img_payload(document, img, img->symoff, (uint64_t)count * entry, &size, &cut);
    if (!data) return;
    count = (uint32_t)(size / entry);
    img->symbols = (msymbol *)calloc(count ? count : 1, sizeof(msymbol));
    if (img->symbols) {
        for (n = 0; n < count; ++n) {
            const uint8_t *p = data + (size_t)n * entry;
            img->symbols[n].strx = get32(p, img->big);
            img->symbols[n].type = p[4];
            img->symbols[n].sect = p[5];
            img->symbols[n].desc = get16(p + 6, img->big);
            img->symbols[n].value = img->is64 ? get64(p + 8, img->big) : get32(p + 8, img->big);
        }
        img->symbol_count = count;
    }
    free(data);
}

static const char *symbol_name(xxfv_document *document, mimage *img, uint32_t index)
{
    load_symbols(document, img);
    if (index >= img->symbol_count) return "";
    return string_at(document, img, img->symbols[index].strx);
}

/* The defined (N_SECT) symbol whose value is address, "" when none. */
static const char *symbol_at_address(xxfv_document *document, mimage *img, uint64_t address)
{
    uint32_t i;
    load_symbols(document, img);
    for (i = 0; i < img->symbol_count; ++i) {
        const msymbol *s = &img->symbols[i];
        if (!(s->type & 0xE0) && (s->type & 0x0E) == 0x0E && s->value == address) {
            const char *name = string_at(document, img, s->strx);
            if (*name) return name;
        }
    }
    return "";
}

/* -------------------------------------------------------------- parsing */

static int is_thin_magic(const uint8_t m[4], int *is64, int *big)
{
    uint32_t le = (uint32_t)m[0] | ((uint32_t)m[1] << 8) | ((uint32_t)m[2] << 16) | ((uint32_t)m[3] << 24);
    if (le == XX_MACHO_MAGIC_32 || le == XX_MACHO_MAGIC_64) {
        *big = 0;
        *is64 = le == XX_MACHO_MAGIC_64;
        return 1;
    }
    if (le == XX_MACHO_CIGAM_32 || le == XX_MACHO_CIGAM_64) {
        *big = 1;
        *is64 = le == XX_MACHO_CIGAM_64;
        return 1;
    }
    return 0;
}

/* A plausible thin header: magic, command table inside the file, first command sane. */
static int known_cpu(uint32_t cputype)
{
    switch (cputype & 0x00FFFFFFu) {
        case 1: case 6: case 7: case 8: case 10: case 11: case 12: case 13: case 14: case 15: case 16: case 18: return 1;
        default: return 0;
    }
}

/* 2: a consistent Mach header; 1: a damaged one (known CPU and file type,
 * but the load commands do not fit: truncated or overwritten); 0: none. */
static int thin_header_check(xxfv_document *document, int64_t base, int64_t size)
{
    uint8_t h[32], c[8];
    int is64, big;
    uint32_t ncmds, sizeofcmds, filetype, first, cputype;
    int64_t header;
    int plausible;
    if (size < 28 || !xxfv_read(document, base, h, 28) || !is_thin_magic(h, &is64, &big)) return 0;
    header = is64 ? 32 : 28;
    cputype = get32(h + 4, big);
    filetype = get32(h + 12, big);
    ncmds = get32(h + 16, big);
    sizeofcmds = get32(h + 20, big);
    if (filetype == 0 || filetype > 0x40) return 0;
    plausible = known_cpu(cputype) && filetype <= 0x10 && size >= header ? 1 : 0;
    if (ncmds == 0) return sizeofcmds == 0 && size >= header ? 2 : plausible;
    if (ncmds > 0x10000 || sizeofcmds < 8 || (uint64_t)ncmds * 8 > sizeofcmds || (int64_t)sizeofcmds > size - header) return plausible;
    if (!xxfv_read(document, base + header, c, 8)) return plausible;
    first = get32(c + 4, big);
    return first >= 8 && first <= sizeofcmds && !(first & 3) ? 2 : plausible;
}

static int thin_header_ok(xxfv_document *document, int64_t base, int64_t size)
{
    return thin_header_check(document, base, size) != 0;
}

static void image_free(mimage *img)
{
    size_t i;
    free(img->commands);
    free(img->segments);
    free(img->sections);
    free(img->strtab);
    free(img->symbols);
    for (i = 0; i < img->struct_count; ++i) free(img->struct_names[i]);
    free(img->struct_names);
    free(img->structs);
    if (img->reader) xx_macho_free(img->reader);
    if (img->sub) (void)xx_io_close(img->sub);
    memset(img, 0, sizeof(*img));
}

static int push_section(mimage *img, uint32_t *capacity, const msection *s)
{
    if (img->section_count >= MACHO_MAX_SECTIONS) return 0;
    if (img->section_count == *capacity) {
        uint32_t grown = *capacity ? *capacity * 2 : 32;
        msection *list = (msection *)realloc(img->sections, grown * sizeof(*list));
        if (!list) return 0;
        img->sections = list;
        *capacity = grown;
    }
    img->sections[img->section_count++] = *s;
    return 1;
}

static void linkedit(xxfv_document *document, const mimage *img, int64_t offset, mlinkedit *out)
{
    uint8_t b[16];
    if (!img_read(document, img, offset, b, 16)) return;
    out->present = 1;
    out->command = offset;
    out->dataoff = get32(b + 8, img->big);
    out->datasize = get32(b + 12, img->big);
}

static void note_end(mimage *img, uint64_t offset, uint64_t size)
{
    if (offset < (uint64_t)img->size && size && offset + size > (uint64_t)img->end)
        img->end = (int64_t)(offset + size > (uint64_t)img->size ? (uint64_t)img->size : offset + size);
}

/* Program counter of a LC_THREAD/LC_UNIXTHREAD state; 0 none. */
static uint64_t thread_pc(xxfv_document *document, const mimage *img, const mcommand *c)
{
    int64_t position = c->offset + 8, end = c->offset + c->size;
    unsigned guard = 0;
    while (position + 8 <= end && guard++ < 16) {
        uint32_t flavor, count;
        uint8_t b[8];
        int64_t state = position + 8;
        if (!img_u32(document, img, position, &flavor) || !img_u32(document, img, position + 4, &count)) return 0;
        if (count > 0x10000 || state + (int64_t)count * 4 > end) return 0;
        if (img->cputype == 0x01000007 && flavor == 4 && count >= 34 && img_read(document, img, state + 16 * 8, b, 8)) return get64(b, img->big);
        if (img->cputype == 7 && flavor == 1 && count >= 16 && img_read(document, img, state + 10 * 4, b, 4)) return get32(b, img->big);
        if (img->cputype == 0x0100000C && flavor == 6 && count >= 68 && img_read(document, img, state + 32 * 8, b, 8)) return get64(b, img->big);
        if (img->cputype == 12 && flavor == 1 && count >= 17 && img_read(document, img, state + 15 * 4, b, 4)) return get32(b, img->big);
        if (img->cputype == 18 && flavor == 1 && count >= 1 && img_read(document, img, state, b, 4)) return get32(b, img->big);
        position = state + (int64_t)count * 4;
    }
    return 0;
}

static xxfv_status image_parse(xxfv_document *document, mimage *img)
{
    uint8_t h[32];
    uint32_t i, section_capacity = 0;
    int64_t position, end;
    if (!img_read(document, img, 0, h, 28) || !is_thin_magic(h, &img->is64, &img->big)) return XXFV_OK;
    img->magic = get32(h, img->big);
    img->cputype = get32(h + 4, img->big);
    img->cpusubtype = get32(h + 8, img->big);
    img->filetype = get32(h + 12, img->big);
    img->ncmds = get32(h + 16, img->big);
    img->sizeofcmds = get32(h + 20, img->big);
    img->flags = get32(h + 24, img->big);
    img->header_size = img->is64 ? 32 : 28;
    img->entry = XXFV_NO_ADDRESS;
    if (img->header_size > img->size) return XXFV_OK;
    img->valid = 1;
    img->end = img->header_size;
    note_end(img, (uint64_t)img->header_size, img->sizeofcmds);
    /* the load commands */
    {
        uint32_t count = img->ncmds > MACHO_MAX_COMMANDS ? MACHO_MAX_COMMANDS : img->ncmds;
        img->commands = (mcommand *)calloc(count ? count : 1, sizeof(mcommand));
        if (!img->commands) return XXFV_NO_MEMORY;
        position = img->header_size;
        end = img->header_size + (int64_t)img->sizeofcmds;
        if (end > img->size) end = img->size;
        for (i = 0; i < count; ++i) {
            uint32_t cmd, size;
            if (position + 8 > end || !img_u32(document, img, position, &cmd) || !img_u32(document, img, position + 4, &size) || size < 8 ||
                (int64_t)size > end - position)
                break;
            img->commands[img->command_count].offset = position;
            img->commands[img->command_count].cmd = cmd;
            img->commands[img->command_count].size = size;
            ++img->command_count;
            position += size;
        }
        img->commands_cut = img->command_count < img->ncmds;
    }
    /* segments and sections */
    for (i = 0; i < img->command_count; ++i) {
        const mcommand *c = &img->commands[i];
        if (c->cmd == XX_MACHO_LOAD_SEGMENT || c->cmd == XX_MACHO_LOAD_SEGMENT_64) {
            int wide = c->cmd == XX_MACHO_LOAD_SEGMENT_64;
            uint8_t b[72];
            uint32_t need = wide ? 72u : 56u, sect_size = wide ? 80u : 68u, n;
            msegment *seg;
            if (c->size < need || !img_read(document, img, c->offset, b, need)) continue;
            if (!img->segments) {
                img->segments = (msegment *)calloc(img->command_count, sizeof(msegment));
                if (!img->segments) return XXFV_NO_MEMORY;
            }
            seg = &img->segments[img->segment_count];
            copy_name(seg->name, b + 8, 16);
            if (wide) {
                seg->vmaddr = get64(b + 24, img->big);
                seg->vmsize = get64(b + 32, img->big);
                seg->fileoff = get64(b + 40, img->big);
                seg->filesize = get64(b + 48, img->big);
                seg->maxprot = get32(b + 56, img->big);
                seg->initprot = get32(b + 60, img->big);
                seg->nsects = get32(b + 64, img->big);
                seg->flags = get32(b + 68, img->big);
            } else {
                seg->vmaddr = get32(b + 24, img->big);
                seg->vmsize = get32(b + 28, img->big);
                seg->fileoff = get32(b + 32, img->big);
                seg->filesize = get32(b + 36, img->big);
                seg->maxprot = get32(b + 40, img->big);
                seg->initprot = get32(b + 44, img->big);
                seg->nsects = get32(b + 48, img->big);
                seg->flags = get32(b + 52, img->big);
            }
            seg->command = c->offset;
            seg->first_section = img->section_count;
            note_end(img, seg->fileoff, seg->filesize);
            for (n = 0; n < seg->nsects && need + (uint64_t)(n + 1) * sect_size <= c->size; ++n) {
                uint8_t s[80];
                msection sec;
                int64_t at = c->offset + need + (int64_t)n * sect_size;
                if (!img_read(document, img, at, s, sect_size)) break;
                memset(&sec, 0, sizeof(sec));
                copy_name(sec.sectname, s, 16);
                copy_name(sec.segname, s + 16, 16);
                if (wide) {
                    sec.addr = get64(s + 32, img->big);
                    sec.size = get64(s + 40, img->big);
                    sec.offset = get32(s + 48, img->big);
                    sec.align = get32(s + 52, img->big);
                    sec.reloff = get32(s + 56, img->big);
                    sec.nreloc = get32(s + 60, img->big);
                    sec.flags = get32(s + 64, img->big);
                    sec.reserved1 = get32(s + 68, img->big);
                    sec.reserved2 = get32(s + 72, img->big);
                    sec.reserved3 = get32(s + 76, img->big);
                } else {
                    sec.addr = get32(s + 32, img->big);
                    sec.size = get32(s + 36, img->big);
                    sec.offset = get32(s + 40, img->big);
                    sec.align = get32(s + 44, img->big);
                    sec.reloff = get32(s + 48, img->big);
                    sec.nreloc = get32(s + 52, img->big);
                    sec.flags = get32(s + 56, img->big);
                    sec.reserved1 = get32(s + 60, img->big);
                    sec.reserved2 = get32(s + 64, img->big);
                }
                sec.header = at;
                sec.segment = img->segment_count;
                if (!push_section(img, &section_capacity, &sec)) break;
                if (!section_is_zerofill(&sec)) note_end(img, sec.offset, sec.size);
                if (sec.nreloc) note_end(img, sec.reloff, (uint64_t)sec.nreloc * 8);
            }
            seg->section_count = img->section_count - seg->first_section;
            ++img->segment_count;
        }
    }
    /* the other commands */
    for (i = 0; i < img->command_count; ++i) {
        const mcommand *c = &img->commands[i];
        uint8_t b[64];
        switch (c->cmd) {
            case XX_MACHO_LOAD_SYMTAB:
                if (!img->has_symtab && c->size >= 24 && img_read(document, img, c->offset, b, 24)) {
                    img->has_symtab = 1;
                    img->symoff = get32(b + 8, img->big);
                    img->nsyms = get32(b + 12, img->big);
                    img->stroff = get32(b + 16, img->big);
                    img->strsize = get32(b + 20, img->big);
                    note_end(img, img->symoff, (uint64_t)img->nsyms * (img->is64 ? 16 : 12));
                    note_end(img, img->stroff, img->strsize);
                }
                break;
            case XX_MACHO_LOAD_DYSYMTAB:
                if (!img->has_dysymtab && c->size >= 80) {
                    uint8_t d[80];
                    unsigned k;
                    if (!img_read(document, img, c->offset, d, 80)) break;
                    img->has_dysymtab = 1;
                    for (k = 0; k < 18; ++k) img->dys[k] = get32(d + 8 + k * 4, img->big);
                    note_end(img, img->dys[12], (uint64_t)img->dys[13] * 4);
                }
                break;
            case XX_MACHO_LOAD_DYLD_INFO:
            case XX_MACHO_LOAD_DYLD_INFO_ONLY:
                if (!img->has_dyld_info && c->size >= 48 && img_read(document, img, c->offset, b, 48)) {
                    unsigned k;
                    img->has_dyld_info = 1;
                    img->dyld_only = c->cmd == XX_MACHO_LOAD_DYLD_INFO_ONLY;
                    img->dyld_command = c->offset;
                    for (k = 0; k < 10; ++k) img->dyld[k] = get32(b + 8 + k * 4, img->big);
                    for (k = 0; k < 10; k += 2) note_end(img, img->dyld[k], img->dyld[k + 1]);
                }
                break;
            case XX_MACHO_LOAD_FUNCTION_STARTS:
                if (!img->function_starts.present) linkedit(document, img, c->offset, &img->function_starts);
                note_end(img, img->function_starts.dataoff, img->function_starts.datasize);
                break;
            case XX_MACHO_LOAD_DATA_IN_CODE:
                if (!img->data_in_code.present) linkedit(document, img, c->offset, &img->data_in_code);
                note_end(img, img->data_in_code.dataoff, img->data_in_code.datasize);
                break;
            case XX_MACHO_LOAD_CODE_SIGNATURE:
                if (!img->code_signature.present) linkedit(document, img, c->offset, &img->code_signature);
                note_end(img, img->code_signature.dataoff, img->code_signature.datasize);
                break;
            case XX_MACHO_LOAD_DYLD_CHAINED_FIXUPS:
                if (!img->chained_fixups.present) linkedit(document, img, c->offset, &img->chained_fixups);
                note_end(img, img->chained_fixups.dataoff, img->chained_fixups.datasize);
                break;
            case XX_MACHO_LOAD_DYLD_EXPORTS_TRIE:
                if (!img->exports_trie.present) linkedit(document, img, c->offset, &img->exports_trie);
                note_end(img, img->exports_trie.dataoff, img->exports_trie.datasize);
                break;
            case XX_MACHO_LOAD_MAIN:
                if (!img->has_main && c->size >= 24 && img_read(document, img, c->offset, b, 24)) {
                    img->has_main = 1;
                    img->entryoff = get64(b + 8, img->big);
                    img->stacksize = get64(b + 16, img->big);
                }
                break;
            case XX_MACHO_LOAD_THREAD:
            case XX_MACHO_LOAD_UNIXTHREAD:
                if (img->entry == XXFV_NO_ADDRESS && !img->has_main) {
                    uint64_t pc = thread_pc(document, img, c);
                    if (pc) img->entry = pc;
                }
                break;
            case XX_MACHO_LOAD_UUID:
                if (!img->has_uuid && c->size >= 24 && img_read(document, img, c->offset + 8, img->uuid, 16)) img->has_uuid = 1;
                break;
            case XX_MACHO_LOAD_VERSION_MIN_MACOSX:
            case XX_MACHO_LOAD_VERSION_MIN_IPHONEOS:
            case XX_MACHO_LOAD_VERSION_MIN_TVOS:
            case XX_MACHO_LOAD_VERSION_MIN_WATCHOS:
                if (!img->version_text[0] && c->size >= 16 && img_read(document, img, c->offset, b, 16)) {
                    char v[24], s[24];
                    version_text(get32(b + 8, img->big), v, sizeof(v));
                    version_text(get32(b + 12, img->big), s, sizeof(s));
                    snprintf(img->version_text, sizeof(img->version_text), "%s %s (SDK %s)",
                             c->cmd == XX_MACHO_LOAD_VERSION_MIN_MACOSX     ? "macOS"
                             : c->cmd == XX_MACHO_LOAD_VERSION_MIN_IPHONEOS ? "iOS"
                             : c->cmd == XX_MACHO_LOAD_VERSION_MIN_TVOS     ? "tvOS"
                                                                            : "watchOS",
                             v, s);
                }
                break;
            case XX_MACHO_LOAD_BUILD_VERSION:
                if (!img->build_text[0] && c->size >= 24 && img_read(document, img, c->offset, b, 24)) {
                    char v[24], s[24];
                    uint32_t platform = get32(b + 8, img->big);
                    version_text(get32(b + 12, img->big), v, sizeof(v));
                    version_text(get32(b + 16, img->big), s, sizeof(s));
                    snprintf(img->build_text, sizeof(img->build_text), "%s %s (SDK %s), %u tools", platform_name(platform), v, s, (unsigned)get32(b + 20, img->big));
                }
                break;
            case XX_MACHO_LOAD_SOURCE_VERSION:
                if (!img->source_text[0] && c->size >= 16 && img_read(document, img, c->offset, b, 16)) {
                    uint64_t v = get64(b + 8, img->big);
                    snprintf(img->source_text, sizeof(img->source_text), "%u.%u.%u.%u.%u", (unsigned)(v >> 40), (unsigned)((v >> 30) & 0x3FF),
                             (unsigned)((v >> 20) & 0x3FF), (unsigned)((v >> 10) & 0x3FF), (unsigned)(v & 0x3FF));
                }
                break;
            case XX_MACHO_LOAD_DYLIB:
            case XX_MACHO_LOAD_WEAK_DYLIB:
            case XX_MACHO_LOAD_REEXPORT_DYLIB:
            case XX_MACHO_LOAD_LAZY_DYLIB:
            case XX_MACHO_LOAD_UPWARD_DYLIB: ++img->library_count; break;
            default: break;
        }
    }
    if (img->has_main) img->entry = img_address(img, img->entryoff);
    return XXFV_OK;
}

/* ------------------------------------------------------------ DataStructs */

/* Structures of a fat slice: its own reader over a sub-device; offsets are
 * relative to the slice. */
static int image_struct_push(mimage *img, size_t *capacity, const xx_data_struct *data, const char *name)
{
    size_t length;
    char *copy;
    if (img->struct_count >= 200000u) return 0;
    if (img->struct_count == *capacity) {
        size_t grown = *capacity ? *capacity * 2 : 256;
        xx_data_struct *list = (xx_data_struct *)realloc(img->structs, grown * sizeof(*list));
        char **names;
        if (!list) return 0;
        img->structs = list;
        names = (char **)realloc(img->struct_names, grown * sizeof(*names));
        if (!names) return 0;
        img->struct_names = names;
        *capacity = grown;
    }
    length = strlen(name);
    copy = (char *)malloc(length + 1);
    if (!copy) return 0;
    memcpy(copy, name, length + 1);
    img->structs[img->struct_count] = *data;
    img->struct_names[img->struct_count] = copy;
    ++img->struct_count;
    return 1;
}

static void image_structs_load(mimage *img)
{
    Abstractformat *reader;
    xx_data_struct_state *state;
    const xx_data_struct *data;
    size_t capacity = 0;
    if (img->structs_loaded) return;
    img->structs_loaded = 1;
    reader = xx_macho_to_format(img->reader);
    if (!reader) return;
    state = xx_format_create_data_structs_reading(reader, NULL);
    if (!state) return;
    for (data = xx_format_get_current_data_struct(reader, state); data; data = xx_format_get_current_data_struct(reader, state)) {
        const char *name = data->id == XX_DATA_STRUCT_ID_RAW_DATA ? "RAW_DATA" : xx_format_data_struct_id_to_string(reader, data->id);
        int ok = 1;
        if (!name || !*name) name = "UNKNOWN";
        /* a table of fixed entries becomes one structure per entry, as the
         * document's own list does */
        if ((data->type == XX_DATA_STRUCT_TYPE_STRUCT || data->type == XX_DATA_STRUCT_TYPE_ENTRY) && data->count > 1 && data->entry_size > 0 && data->count <= 200000u) {
            uint64_t n;
            for (n = 0; n < data->count && ok; ++n) {
                xx_data_struct entry = *data;
                entry.count = 1;
                entry.total_size = data->entry_size;
                entry.offset = data->offset >= 0 ? data->offset + (int64_t)n * data->entry_size : -1;
                entry.address = data->address >= 0 ? data->address + (int64_t)n * data->entry_size : -1;
                ok = image_struct_push(img, &capacity, &entry, name);
            }
        } else ok = image_struct_push(img, &capacity, data, name);
        if (!ok || !xx_format_data_struct_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_data_structs_reading(reader, state);
}

/* Number of structures of the image, and one by index (file offsets). */
static size_t image_struct_count(xxfv_document *document, mimage *img)
{
    if (!img->reader) return xxfv_struct_count(document);
    image_structs_load(img);
    return img->struct_count;
}

static int image_struct_get(xxfv_document *document, mimage *img, size_t index, uint32_t *id, int64_t *offset, int64_t *size, const char **name)
{
    if (!img->reader) {
        const xxfv_struct *s = xxfv_struct_at(document, index);
        if (!s) return 0;
        *id = s->data.id;
        *offset = s->data.offset;
        *size = s->data.count > 1 && s->data.entry_size > 0 ? s->data.entry_size : s->data.total_size;
        *name = s->name;
        return 1;
    }
    image_structs_load(img);
    if (index >= img->struct_count) return 0;
    *id = img->structs[index].id;
    *offset = img->structs[index].offset >= 0 ? img->base + img->structs[index].offset : -1;
    *size = img->structs[index].total_size;
    *name = img->struct_names[index];
    return 1;
}

/* The structure at a file offset: `id` when given, else any but load_command
 * (then load_command). SIZE_MAX none. */
static size_t image_struct_at(xxfv_document *document, mimage *img, int64_t offset, uint32_t id)
{
    size_t i, count = image_struct_count(document, img), fallback = SIZE_MAX;
    for (i = 0; i < count; ++i) {
        uint32_t sid;
        int64_t soffset, ssize;
        const char *name;
        if (!image_struct_get(document, img, i, &sid, &soffset, &ssize, &name) || soffset != offset) continue;
        if (id ? sid == id : (sid != XX_MACHO_DATA_STRUCT_LOAD_COMMAND && sid != XX_DATA_STRUCT_ID_RAW_DATA)) return i;
        if (!id && sid == XX_MACHO_DATA_STRUCT_LOAD_COMMAND && fallback == SIZE_MAX) fallback = i;
    }
    return fallback;
}

static const char *role_text(uint32_t property, char *out, size_t size)
{
    static const struct {
        uint32_t bit;
        const char *name;
    } roles[] = {{XX_DATA_STRUCT_RECORD_PROPERTY_ID, "id"},         {XX_DATA_STRUCT_RECORD_PROPERTY_VIRTUAL_ADDRESS, "address"},
                 {XX_DATA_STRUCT_RECORD_PROPERTY_OFFSET, "offset"}, {XX_DATA_STRUCT_RECORD_PROPERTY_SIZE, "size"},
                 {XX_DATA_STRUCT_RECORD_PROPERTY_COUNT, "count"},   {XX_DATA_STRUCT_RECORD_PROPERTY_POINTER, "pointer"},
                 {XX_DATA_STRUCT_RECORD_PROPERTY_FLAGS, "flags"},   {XX_DATA_STRUCT_RECORD_PROPERTY_TIMESTAMP, "timestamp"},
                 {XX_DATA_STRUCT_RECORD_PROPERTY_STRING, "string"}, {XX_DATA_STRUCT_RECORD_PROPERTY_RESERVED, "reserved"},
                 {XX_DATA_STRUCT_RECORD_PROPERTY_SIGNATURE, "signature"}, {XX_DATA_STRUCT_RECORD_PROPERTY_CHECKSUM, "checksum"}};
    size_t i, used = 0;
    out[0] = 0;
    for (i = 0; i < sizeof(roles) / sizeof(roles[0]); ++i) {
        if (!(property & roles[i].bit)) continue;
        used += (size_t)snprintf(out + used, used < size ? size - used : 0, "%s%s", used ? "," : "", roles[i].name);
        if (used >= size) break;
    }
    if (!out[0]) snprintf(out, size, "data");
    return out;
}

static char *wide_utf8(const wchar_t *text)
{
    char *converted, *copy;
    size_t length;
    if (!text) text = L"";
    converted = xx_str_unicode_to_utf8(text);
    if (!converted) return NULL;
    length = strlen(converted);
    copy = (char *)malloc(length + 1);
    if (copy) memcpy(copy, converted, length + 1);
    xx_str_free_ansi(converted);
    return copy;
}

/* The nine-column STRUCT content of a fat slice's structure (the layout of
 * xxfv_struct_fill, offsets shifted to the file). */
static xxfv_status slice_struct_fill(xxfv_document *document, mimage *img, size_t index, xxfv_content *content)
{
    static const char *const titles[XXFV_STRUCT_COLUMNS] = {"Name", "Type", "Relative", "Offset", "Size", "Role", "Raw", "Value", "Comment"};
    Abstractformat *reader = xx_macho_to_format(img->reader);
    const xx_data_struct *data;
    xx_data_struct_record_state *state;
    const xx_data_struct_record *record;
    int64_t base;
    (void)document;
    image_structs_load(img);
    if (!reader || index >= img->struct_count) return XXFV_NOT_FOUND;
    data = &img->structs[index];
    base = data->offset >= 0 ? img->base + data->offset : -1;
    if (!xxfv_content_columns(content, XXFV_VIEW_STRUCT, XXFV_STRUCT_COLUMNS, titles)) return XXFV_NO_MEMORY;
    content->range = xxfv_range_make(base, data->total_size, data->address >= 0 ? (uint64_t)data->address : XXFV_NO_ADDRESS);
    if (data->type == XX_DATA_STRUCT_TYPE_RAW_DATA) {
        content->view = XXFV_VIEW_HEX;
        xxfv_content_set_note(content, "%s: raw bytes", img->struct_names[index]);
        return XXFV_OK;
    }
    state = xx_format_create_data_struct_records_reading(reader, data, NULL);
    if (!state) {
        xxfv_content_set_note(content, "%s has no field decoder", img->struct_names[index]);
        return XXFV_OK;
    }
    for (record = xx_format_get_current_data_struct_record(reader, state); record; record = xx_format_get_current_data_struct_record(reader, state)) {
        char *name = wide_utf8(record->name), *type = wide_utf8(record->type), *raw = wide_utf8(record->raw_value), *value = wide_utf8(record->display_value);
        char *comment = wide_utf8(record->comment), *description = wide_utf8(record->description);
        char relative[24], offset[24] = "", size[24], role[96];
        xxfv_text full;
        const char *cells[XXFV_STRUCT_COLUMNS];
        int64_t file_offset = base >= 0 && record->offset >= 0 ? base + record->offset : -1;
        uint64_t address = data->address >= 0 && record->offset >= 0 ? (uint64_t)data->address + (uint64_t)record->offset : XXFV_NO_ADDRESS;
        size_t row = SIZE_MAX;
        xxfv_text_init(&full);
        if (comment) xxfv_text_puts(&full, comment);
        if (description && *description) xxfv_text_printf(&full, "%s%s", full.size ? "; " : "", description);
        snprintf(relative, sizeof(relative), "0x%llX", (unsigned long long)record->offset);
        if (file_offset >= 0) snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)file_offset);
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)record->size);
        cells[0] = name;
        cells[1] = type;
        cells[2] = relative;
        cells[3] = offset;
        cells[4] = size;
        cells[5] = role_text(record->property, role, sizeof(role));
        cells[6] = raw;
        cells[7] = value;
        cells[8] = full.data ? full.data : "";
        if (name && type && raw && value && comment && description && !full.failed) row = xxfv_content_row(content, cells, xxfv_range_make(file_offset, record->size, address));
        if (row != SIZE_MAX) content->row_properties[row] = record->property;
        free(name);
        free(type);
        free(raw);
        free(value);
        free(comment);
        free(description);
        xxfv_text_free(&full);
        if (row == SIZE_MAX) {
            xx_format_free_data_struct_records_reading(reader, state);
            return XXFV_NO_MEMORY;
        }
        if (!xx_format_data_struct_record_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_data_struct_records_reading(reader, state);
    return XXFV_OK;
}

/* ------------------------------------------------------------- provider */

static int macho_detect(xxfv_document *document)
{
    uint8_t m[8];
    int64_t size = xxfv_document_size(document);
    if (!xxfv_read(document, 0, m, 8)) return 0;
    if (m[0] == 0xCA && m[1] == 0xFE && m[2] == 0xBA && (m[3] == 0xBE || m[3] == 0xBF)) {
        /* universal; CAFEBABE is also a Java class: every architecture must
         * lie inside the file and the first must be a Mach-O */
        int fat64 = m[3] == 0xBF;
        uint32_t n = get32(m + 4, 1), i, entry = fat64 ? 32u : 20u;
        int macho = 0, damaged = 0;
        if (n == 0 || n > 4096) return 0;
        if (8 + (int64_t)entry > size) return 0;
        if (8 + (int64_t)n * entry > size) damaged = 1; /* the table is cut */
        for (i = 0; i < n && i < MACHO_MAX_SLICES; ++i) {
            uint8_t e[32];
            uint64_t offset, length;
            uint32_t align;
            if (!xxfv_read(document, 8 + (int64_t)i * entry, e, entry)) break;
            offset = fat64 ? get64(e + 8, 1) : get32(e + 8, 1);
            length = fat64 ? get64(e + 16, 1) : get32(e + 12, 1);
            align = get32(e + (fat64 ? 24 : 16), 1);
            if (align > 30 || offset < 8 + (uint64_t)n * entry) return 0;
            if (i == 0) {
                /* the first slice decides: CAFEBABE is also a Java class */
                if (offset >= (uint64_t)size) return 0;
                if (length > (uint64_t)size - offset) {
                    damaged = 1;
                    length = (uint64_t)size - offset;
                }
                macho = thin_header_check(document, (int64_t)offset, (int64_t)length);
                if (!macho) return 0;
                if (macho == 1) damaged = 1;
            } else if (offset > (uint64_t)size || length > (uint64_t)size - offset)
                damaged = 1;
        }
        return damaged ? 60 : 100;
    }
    switch (thin_header_check(document, 0, size)) {
        case 2: return 100;
        case 1: return 60; /* damaged: still shown as Mach-O, with notes */
        default: return 0;
    }
}

static int first_slice(xxfv_document *document, int64_t *offset, int64_t *length)
{
    uint8_t m[8], e[32];
    int fat64;
    if (!xxfv_read(document, 0, m, 8) || m[0] != 0xCA || m[1] != 0xFE || m[2] != 0xBA) return 0;
    fat64 = m[3] == 0xBF;
    if (!xxfv_read(document, 8, e, fat64 ? 32 : 20)) return 0;
    *offset = fat64 ? (int64_t)get64(e + 8, 1) : (int64_t)get32(e + 8, 1);
    *length = fat64 ? (int64_t)get64(e + 16, 1) : (int64_t)get32(e + 12, 1);
    if (*offset <= 0 || *offset >= xxfv_document_size(document)) return 0;
    if (*length < 0 || *length > xxfv_document_size(document) - *offset) *length = xxfv_document_size(document) - *offset;
    return 1;
}

/* Thin: the Mach-O reader of the file. Fat: the reader of the first slice
 * (base = its file offset), so the generic pages show that slice. */
static Abstractformat *macho_create_reader(xxfv_document *document)
{
    int64_t base = 0, length = 0;
    if (first_slice(document, &base, &length) && !thin_header_ok(document, base, length)) return NULL;
    return xx_macho_to_format(xx_macho_create(xxfv_document_device(document), base));
}

static void macho_free_reader(Abstractformat *reader)
{
    xx_macho_free((xx_macho *)reader);
}

static void macho_close(void *opaque)
{
    macho_state *state = (macho_state *)opaque;
    size_t i;
    if (!state) return;
    for (i = 0; i < state->image_count; ++i) image_free(&state->images[i]);
    free(state->images);
    free(state->archs);
    free(state);
}

static xxfv_status macho_open(xxfv_document *document, void **out)
{
    macho_state *state = (macho_state *)calloc(1, sizeof(*state));
    uint8_t m[8];
    xxfv_status status = XXFV_OK;
    int64_t size = xxfv_document_size(document);
    if (!state) return XXFV_NO_MEMORY;
    *out = NULL;
    if (!xxfv_read(document, 0, m, size < 8 ? (size_t)(size > 0 ? size : 0) : 8)) memset(m, 0, sizeof(m));
    if ((m[0] == 0xCA && m[1] == 0xFE && m[2] == 0xBA && (m[3] == 0xBE || m[3] == 0xBF)) ||
        (m[3] == 0xCA && m[2] == 0xFE && m[1] == 0xBA && (m[0] == 0xBE || m[0] == 0xBF))) {
        int le = m[0] != 0xCA;
        uint32_t i, entry;
        state->fat = 1;
        state->fat_le = le;
        state->fat64 = le ? m[0] == 0xBF : m[3] == 0xBF;
        state->nfat = get32(m + 4, !le);
        entry = state->fat64 ? 32u : 20u;
        state->arch_count = state->nfat > MACHO_MAX_SLICES ? MACHO_MAX_SLICES : state->nfat;
        state->archs = (march *)calloc(state->arch_count ? state->arch_count : 1, sizeof(march));
        state->images = (mimage *)calloc(state->arch_count ? state->arch_count : 1, sizeof(mimage));
        if (!state->archs || !state->images) {
            macho_close(state);
            return XXFV_NO_MEMORY;
        }
        for (i = 0; i < state->arch_count; ++i) {
            uint8_t e[32];
            march *a = &state->archs[i];
            a->image = -1;
            if (!xxfv_read(document, 8 + (int64_t)i * entry, e, entry)) {
                state->arch_count = i;
                break;
            }
            a->cputype = get32(e, !le);
            a->cpusubtype = get32(e + 4, !le);
            if (state->fat64) {
                a->offset = get64(e + 8, !le);
                a->size = get64(e + 16, !le);
                a->align = get32(e + 24, !le);
                a->reserved = get32(e + 28, !le);
            } else {
                a->offset = get32(e + 8, !le);
                a->size = get32(e + 12, !le);
                a->align = get32(e + 16, !le);
            }
            if (a->offset < (uint64_t)size && a->size &&
                thin_header_ok(document, (int64_t)a->offset, (int64_t)(a->size <= (uint64_t)size - a->offset ? a->size : (uint64_t)size - a->offset))) {
                mimage *img = &state->images[state->image_count];
                img->base = (int64_t)a->offset;
                /* a slice cut by the end of the file keeps what is there */
                img->size = (int64_t)(a->size <= (uint64_t)size - a->offset ? a->size : (uint64_t)size - a->offset);
                img->sub = xx_io_sub_open_ro(xxfv_document_device(document), img->base, img->size);
                if (img->sub) {
                    img->reader = xx_macho_create(img->sub, 0);
                    if (img->reader && !xx_format_handle_base_info(xx_macho_to_format(img->reader), NULL)) {
                        xx_macho_free(img->reader);
                        img->reader = NULL;
                    }
                }
                status = image_parse(document, img);
                if (status != XXFV_OK) break;
                a->image = (int)state->image_count++;
            }
        }
    } else {
        state->images = (mimage *)calloc(1, sizeof(mimage));
        if (!state->images) {
            macho_close(state);
            return XXFV_NO_MEMORY;
        }
        state->image_count = 1;
        state->images[0].base = 0;
        state->images[0].size = size;
        status = image_parse(document, &state->images[0]);
    }
    if (status != XXFV_OK) {
        macho_close(state);
        return status;
    }
    if (state->image_count && state->images[0].valid) {
        mimage *img = &state->images[0];
        if (xxfv_document_entry(document) == XXFV_NO_ADDRESS && img->entry != XXFV_NO_ADDRESS && !state->fat) xxfv_document_set_entry(document, img->entry);
        if (xxfv_document_arch(document) == XX_ARCH_UNKNOWN) {
            switch (img->cputype) {
                case 0x01000007: xxfv_document_set_arch(document, XX_ARCH_X86_64); break;
                case 7: xxfv_document_set_arch(document, XX_ARCH_X86); break;
                case 0x0100000C:
                case 0x0200000C: xxfv_document_set_arch(document, XX_ARCH_ARM64); break;
                case 12: xxfv_document_set_arch(document, XX_ARCH_ARM); break;
                default: break;
            }
        }
    }
    *out = state;
    return XXFV_OK;
}

/* ------------------------------------------------------------------ tree */

static const char *command_detail(xxfv_document *document, mimage *img, const mcommand *c, char *out, size_t size)
{
    out[0] = 0;
    if (c->cmd == XX_MACHO_LOAD_SEGMENT || c->cmd == XX_MACHO_LOAD_SEGMENT_64) {
        uint8_t b[16];
        if (img_read(document, img, c->offset + 8, b, 16)) copy_name(out, b, size - 1 < 16 ? size - 1 : 16);
    } else if (c->cmd == XX_MACHO_LOAD_DYLIB || c->cmd == XX_MACHO_LOAD_ID_DYLIB || c->cmd == XX_MACHO_LOAD_WEAK_DYLIB || c->cmd == XX_MACHO_LOAD_REEXPORT_DYLIB ||
               c->cmd == XX_MACHO_LOAD_LAZY_DYLIB || c->cmd == XX_MACHO_LOAD_UPWARD_DYLIB || c->cmd == XX_MACHO_LOAD_DYLINKER || c->cmd == XX_MACHO_LOAD_ID_DYLINKER ||
               c->cmd == XX_MACHO_LOAD_RPATH) {
        uint32_t name_offset;
        uint8_t b[256];
        size_t length;
        if (!img_u32(document, img, c->offset + 8, &name_offset) || name_offset < 12 || name_offset >= c->size) return out;
        length = c->size - name_offset < sizeof(b) - 1 ? c->size - name_offset : sizeof(b) - 1;
        if (!img_read(document, img, c->offset + name_offset, b, length)) return out;
        b[length] = 0;
        {
            const char *text = (const char *)b, *slash = strrchr(text, '/');
            if (c->cmd != XX_MACHO_LOAD_RPATH && slash && slash[1]) text = slash + 1;
            copy_name(out, (const uint8_t *)text, strlen(text) < size - 1 ? strlen(text) : size - 1);
        }
    }
    return out;
}

/* One node per load command, with the structures DataStructs reports inside it. */
static xxfv_status expand_commands(xxfv_document *document, macho_state *state, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    size_t image = KEY_IMAGE(n->index), *ids, count, i;
    mimage *img;
    uint32_t c, *children;
    if (image >= state->image_count) return XXFV_OK;
    img = &state->images[image];
    if (!img->command_count) return XXFV_OK;
    ids = (size_t *)malloc(img->command_count * sizeof(size_t));
    children = (uint32_t *)calloc(img->command_count, sizeof(uint32_t));
    if (!ids || !children) {
        free(ids);
        free(children);
        return XXFV_NO_MEMORY;
    }
    for (c = 0; c < img->command_count; ++c) {
        const mcommand *cmd = &img->commands[c];
        char title[96], detail[64];
        command_detail(document, img, cmd, detail, sizeof(detail));
        if (detail[0]) snprintf(title, sizeof(title), "%s %s", command_name(cmd->cmd), detail);
        else snprintf(title, sizeof(title), "%s", command_name(cmd->cmd));
        ids[c] = add(document, node, title, XXFV_VIEW_STRUCT, P_STRUCT, KEY(image, 0, cmd->offset), img_range(img, cmd->offset, cmd->size, XXFV_NO_ADDRESS));
        if (ids[c] == XXFV_NO_NODE) {
            free(ids);
            free(children);
            return XXFV_NO_MEMORY;
        }
    }
    /* structures inside a command (sections, thread states, tools, ...) */
    count = image_struct_count(document, img);
    for (i = 0; i < count; ++i) {
        uint32_t id;
        int64_t offset, size, rel;
        const char *name;
        uint32_t lo = 0, hi = img->command_count;
        if (!image_struct_get(document, img, i, &id, &offset, &size, &name) || offset < 0 || id == XX_MACHO_DATA_STRUCT_LOAD_COMMAND || id == XX_DATA_STRUCT_ID_RAW_DATA)
            continue;
        rel = offset - img->base;
        if (rel < img->header_size || rel >= img->commands[img->command_count - 1].offset + img->commands[img->command_count - 1].size) continue;
        while (lo + 1 < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (img->commands[mid].offset <= rel) lo = mid;
            else hi = mid;
        }
        if (rel <= img->commands[lo].offset || rel >= img->commands[lo].offset + img->commands[lo].size || children[lo] >= MACHO_MAX_CHILDREN) continue;
        {
            char title[96];
            if ((id == XX_MACHO_DATA_STRUCT_SECTION || id == XX_MACHO_DATA_STRUCT_SECTION_64)) {
                uint8_t b[16];
                char sect[17] = "";
                if (img_read(document, img, rel, b, 16)) copy_name(sect, b, 16);
                snprintf(title, sizeof(title), "%s %s", name, sect);
            } else snprintf(title, sizeof(title), "%s", name);
            if (add(document, ids[lo], title, XXFV_VIEW_STRUCT, P_STRUCT, KEY(image, id, rel), img_range(img, rel, size, XXFV_NO_ADDRESS)) == XXFV_NO_NODE) {
                free(ids);
                free(children);
                return XXFV_NO_MEMORY;
            }
            ++children[lo];
        }
    }
    free(ids);
    free(children);
    return XXFV_OK;
}

static xxfv_status add_code_pages(xxfv_document *document, mimage *img, size_t image, size_t parent, xxfv_range range, uint64_t item)
{
    size_t mode = img_mode(img);
    if (add(document, parent, "Hex", XXFV_VIEW_HEX, P_HEX, KEY(image, 0, item), range) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if (mode == SIZE_MAX || !xxfv_range_has_bytes(&range)) return XXFV_OK;
    if (mode == xxfv_disasm_default_mode(document)) {
        if (add(document, parent, "Disassembly", XXFV_VIEW_DISASM, P_DISASM, KEY(image, 0, item), range) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    } else if (add(document, parent, "Disassembly", XXFV_VIEW_TABLE, P_DISASM_TABLE, KEY(image, 0, item), range) == XXFV_NO_NODE)
        return XXFV_NO_MEMORY;
    return XXFV_OK;
}

static xxfv_status build_segments(xxfv_document *document, mimage *img, size_t image, size_t parent)
{
    uint32_t i, k;
    size_t node = add(document, parent, "Segments", XXFV_VIEW_TABLE, P_SEGMENTS, KEY(image, 0, 0), xxfv_range_none());
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    for (i = 0; i < img->segment_count; ++i) {
        const msegment *s = &img->segments[i];
        xxfv_range range = s->filesize ? img_range(img, (int64_t)s->fileoff, (int64_t)s->filesize, s->vmaddr) : xxfv_range_make(XXFV_NO_OFFSET, 0, s->vmaddr);
        size_t child = add(document, node, s->name[0] ? s->name : "(no name)", XXFV_VIEW_TABLE, P_SEGMENT, KEY(image, 0, i), range);
        if (child == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (add(document, child, "Header", XXFV_VIEW_STRUCT, P_STRUCT, KEY(image, 0, s->command), img_range(img, s->command, img->is64 ? 72 : 56, XXFV_NO_ADDRESS)) ==
            XXFV_NO_NODE)
            return XXFV_NO_MEMORY;
        if (xxfv_range_has_bytes(&range) && add(document, child, "Hex", XXFV_VIEW_HEX, P_HEX, KEY(image, 0, i), range) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        for (k = 0; k < s->section_count; ++k) {
            const msection *sec = &img->sections[s->first_section + k];
            xxfv_range data = section_range(img, sec);
            size_t leaf = add(document, child, sec->sectname[0] ? sec->sectname : "(no name)", XXFV_VIEW_STRUCT, P_STRUCT,
                              KEY(image, img->is64 ? XX_MACHO_DATA_STRUCT_SECTION_64 : XX_MACHO_DATA_STRUCT_SECTION, sec->header),
                              img_range(img, sec->header, img->is64 ? 80 : 68, XXFV_NO_ADDRESS));
            if (leaf == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            if (xxfv_range_has_bytes(&data)) {
                if (section_is_code(sec)) {
                    if (add_code_pages(document, img, image, leaf, data, s->first_section + k) != XXFV_OK) return XXFV_NO_MEMORY;
                } else if (add(document, leaf, "Hex", XXFV_VIEW_HEX, P_HEX, KEY(image, 0, s->first_section + k), data) == XXFV_NO_NODE)
                    return XXFV_NO_MEMORY;
            }
            if (sec->nreloc &&
                add(document, leaf, "Relocations", XXFV_VIEW_TABLE, P_SECTION_RELOCS, KEY(image, 0, s->first_section + k),
                    img_range(img, sec->reloff, (int64_t)sec->nreloc * 8, XXFV_NO_ADDRESS)) == XXFV_NO_NODE)
                return XXFV_NO_MEMORY;
        }
    }
    return XXFV_OK;
}

static xxfv_status build_image(xxfv_document *document, macho_state *state, size_t image, size_t parent)
{
    mimage *img = &state->images[image];
    size_t node;
    xxfv_range none = xxfv_range_none();
#define ADD(where, title, view, tag, item, range) \
    if (add(document, where, title, view, tag, KEY(image, 0, item), range) == XXFV_NO_NODE) return XXFV_NO_MEMORY
    node = add(document, parent, "Mach header", XXFV_VIEW_STRUCT, P_STRUCT,
               KEY(image, img->is64 ? XX_MACHO_DATA_STRUCT_MACH_HEADER_64 : XX_MACHO_DATA_STRUCT_MACH_HEADER, 0), img_range(img, 0, img->is64 ? 32 : 28, XXFV_NO_ADDRESS));
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if (!img->valid) {
        node = add(document, parent, "Damaged", XXFV_VIEW_TEXT, P_DAMAGED, KEY(image, 0, 0), none);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
        return XXFV_OK;
    }
    node = add(document, parent, "Load commands", XXFV_VIEW_TABLE, P_COMMANDS, KEY(image, 0, 0),
               img_range(img, img->header_size, (int64_t)img->sizeofcmds <= img->size - img->header_size ? (int64_t)img->sizeofcmds : img->size - img->header_size, XXFV_NO_ADDRESS));
    if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    xxfv_node_set_flags(document, node, XXFV_NODE_LAZY | (img->commands_cut ? XXFV_NODE_WARNING : 0u));
    if (img->segment_count && build_segments(document, img, image, parent) != XXFV_OK) return XXFV_NO_MEMORY;
    if (img->section_count) {
        ADD(parent, "Sections", XXFV_VIEW_TABLE, P_SECTIONS, 0, none);
    }
    if (img->entry != XXFV_NO_ADDRESS) {
        int64_t rel = img_offset(img, img->entry);
        if (rel >= 0) {
            int64_t extent = 0x1000;
            uint32_t i;
            for (i = 0; i < img->section_count; ++i) {
                const msection *s = &img->sections[i];
                if (img->entry >= s->addr && img->entry - s->addr < s->size && s->size - (img->entry - s->addr) < 0x1000u)
                    extent = (int64_t)(s->size - (img->entry - s->addr)); /* to the end of its section, at most 4 KiB */
            }
            node = add(document, parent, "Entry point", XXFV_VIEW_GROUP, P_ENTRY, KEY(image, 0, 0), img_range(img, rel, extent, img->entry));
            if (node == XXFV_NO_NODE || add_code_pages(document, img, image, node, img_range(img, rel, extent, img->entry), 0xFFFFFFFFFFull) != XXFV_OK)
                return XXFV_NO_MEMORY;
        }
    }
    if (img->library_count) {
        ADD(parent, "Libraries", XXFV_VIEW_TABLE, P_LIBRARIES, 0, none);
    }
    if (img->has_dyld_info) {
        node = add(document, parent, img->dyld_only ? "Dyld info (LC_DYLD_INFO_ONLY)" : "Dyld info (LC_DYLD_INFO)", XXFV_VIEW_STRUCT, P_STRUCT,
                   KEY(image, XX_MACHO_DATA_STRUCT_DYLD_INFO_COMMAND, img->dyld_command), img_range(img, img->dyld_command, 48, XXFV_NO_ADDRESS));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (img->dyld[1]) {
            ADD(node, "Rebase", XXFV_VIEW_TABLE, P_REBASE, 0, img_range(img, img->dyld[0], img->dyld[1], XXFV_NO_ADDRESS));
        }
        if (img->dyld[3]) {
            ADD(node, "Binding", XXFV_VIEW_TABLE, P_BIND, 0, img_range(img, img->dyld[2], img->dyld[3], XXFV_NO_ADDRESS));
        }
        if (img->dyld[5]) {
            ADD(node, "Weak binding", XXFV_VIEW_TABLE, P_WEAK_BIND, 0, img_range(img, img->dyld[4], img->dyld[5], XXFV_NO_ADDRESS));
        }
        if (img->dyld[7]) {
            ADD(node, "Lazy binding", XXFV_VIEW_TABLE, P_LAZY_BIND, 0, img_range(img, img->dyld[6], img->dyld[7], XXFV_NO_ADDRESS));
        }
        if (img->dyld[9]) {
            ADD(node, "Export trie", XXFV_VIEW_TABLE, P_EXPORT_TRIE, 0, img_range(img, img->dyld[8], img->dyld[9], XXFV_NO_ADDRESS));
        }
    }
    if (img->exports_trie.present && img->exports_trie.datasize) {
        node = add(document, parent, "Exports trie (LC_DYLD_EXPORTS_TRIE)", XXFV_VIEW_STRUCT, P_STRUCT,
                   KEY(image, XX_MACHO_DATA_STRUCT_LINKEDIT_DATA_COMMAND, img->exports_trie.command), img_range(img, img->exports_trie.command, 16, XXFV_NO_ADDRESS));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        ADD(node, "Export trie", XXFV_VIEW_TABLE, P_EXPORT_TRIE, 1, img_range(img, img->exports_trie.dataoff, img->exports_trie.datasize, XXFV_NO_ADDRESS));
    }
    if (img->chained_fixups.present && img->chained_fixups.datasize) {
        node = add(document, parent, "Chained fixups", XXFV_VIEW_STRUCT, P_STRUCT, KEY(image, XX_MACHO_DATA_STRUCT_CHAINED_FIXUPS_HEADER, img->chained_fixups.dataoff),
                   img_range(img, img->chained_fixups.dataoff, img->chained_fixups.datasize, XXFV_NO_ADDRESS));
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        ADD(node, "Imports", XXFV_VIEW_TABLE, P_CHAINED_IMPORTS, 0, img_range(img, img->chained_fixups.dataoff, img->chained_fixups.datasize, XXFV_NO_ADDRESS));
    }
    if (img->has_symtab) {
        if (img->nsyms) {
            ADD(parent, "Symbol table", XXFV_VIEW_TABLE, P_SYMBOLS, 0, img_range(img, img->symoff, (int64_t)img->nsyms * (img->is64 ? 16 : 12), XXFV_NO_ADDRESS));
        }
        if (img->strsize) {
            ADD(parent, "String table", XXFV_VIEW_TABLE, P_STRING_TABLE, 0, img_range(img, img->stroff, img->strsize, XXFV_NO_ADDRESS));
        }
    }
    if (img->has_dysymtab) {
        const uint32_t *d = img->dys;
        size_t dys = XXFV_NO_NODE;
        uint32_t c;
        for (c = 0; c < img->command_count; ++c)
            if (img->commands[c].cmd == XX_MACHO_LOAD_DYSYMTAB) {
                dys = add(document, parent, "Dynamic symbols", XXFV_VIEW_STRUCT, P_STRUCT, KEY(image, XX_MACHO_DATA_STRUCT_DYSYMTAB_COMMAND, img->commands[c].offset),
                          img_range(img, img->commands[c].offset, img->commands[c].size, XXFV_NO_ADDRESS));
                if (dys == XXFV_NO_NODE) return XXFV_NO_MEMORY;
                break;
            }
        if (dys != XXFV_NO_NODE) {
            if (d[7]) {
                ADD(dys, "Table of contents", XXFV_VIEW_TABLE, P_TOC, 0, img_range(img, d[6], (int64_t)d[7] * 8, XXFV_NO_ADDRESS));
            }
            if (d[9]) {
                ADD(dys, "Modules", XXFV_VIEW_TABLE, P_MODULES, 0, img_range(img, d[8], (int64_t)d[9] * (img->is64 ? 56 : 52), XXFV_NO_ADDRESS));
            }
            if (d[11]) {
                ADD(dys, "External references", XXFV_VIEW_TABLE, P_EXTREFS, 0, img_range(img, d[10], (int64_t)d[11] * 4, XXFV_NO_ADDRESS));
            }
            if (d[13]) {
                ADD(dys, "Indirect symbols", XXFV_VIEW_TABLE, P_INDIRECT, 0, img_range(img, d[12], (int64_t)d[13] * 4, XXFV_NO_ADDRESS));
            }
            if (d[15]) {
                ADD(dys, "External relocations", XXFV_VIEW_TABLE, P_EXTREL, 0, img_range(img, d[14], (int64_t)d[15] * 8, XXFV_NO_ADDRESS));
            }
            if (d[17]) {
                ADD(dys, "Local relocations", XXFV_VIEW_TABLE, P_LOCREL, 0, img_range(img, d[16], (int64_t)d[17] * 8, XXFV_NO_ADDRESS));
            }
        }
    }
    if (img->function_starts.present && img->function_starts.datasize) {
        ADD(parent, "Function starts", XXFV_VIEW_TABLE, P_FUNCTIONS, 0, img_range(img, img->function_starts.dataoff, img->function_starts.datasize, XXFV_NO_ADDRESS));
    }
    if (img->data_in_code.present && img->data_in_code.datasize) {
        ADD(parent, "Data in code", XXFV_VIEW_TABLE, P_DATA_IN_CODE, 0, img_range(img, img->data_in_code.dataoff, img->data_in_code.datasize, XXFV_NO_ADDRESS));
    }
    if (img->code_signature.present && img->code_signature.datasize) {
        uint8_t b[12];
        xxfv_range range = img_range(img, img->code_signature.dataoff, img->code_signature.datasize, XXFV_NO_ADDRESS);
        node = add(document, parent, "Code signature", XXFV_VIEW_TABLE, P_CODE_SIGNATURE, KEY(image, 0, 0), range);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (img_read(document, img, img->code_signature.dataoff, b, 12) && get32(b, 1) == 0xFADE0CC0u) {
            uint32_t count = get32(b + 8, 1), i;
            ADD(node, "Superblob", XXFV_VIEW_STRUCT, P_STRUCT, img->code_signature.dataoff, img_range(img, img->code_signature.dataoff, 12, XXFV_NO_ADDRESS));
            for (i = 0; i < count && i < 64; ++i) {
                uint8_t e[8], h[8];
                uint32_t type, offset, magic, length;
                int64_t at;
                char title[64];
                if (!img_read(document, img, img->code_signature.dataoff + 12 + (int64_t)i * 8, e, 8)) break;
                type = get32(e, 1);
                offset = get32(e + 4, 1);
                at = (int64_t)img->code_signature.dataoff + offset;
                if (offset >= img->code_signature.datasize || !img_read(document, img, at, h, 8)) continue;
                magic = get32(h, 1);
                length = get32(h + 4, 1);
                if (length < 8 || length > img->code_signature.datasize - offset) length = img->code_signature.datasize - offset;
                snprintf(title, sizeof(title), "%s",
                         magic == 0xFADE0C02u   ? "Code directory"
                         : magic == 0xFADE0C01u ? "Requirements"
                         : magic == 0xFADE7171u ? "Entitlements"
                         : magic == 0xFADE7172u ? "DER entitlements"
                         : magic == 0xFADE0B01u ? "CMS signature"
                                                : "Blob");
                (void)type;
                if (magic == 0xFADE7171u) {
                    ADD(node, title, XXFV_VIEW_TEXT, P_BLOB_TEXT, (uint64_t)at, img_range(img, at, length, XXFV_NO_ADDRESS));
                } else {
                    ADD(node, title, XXFV_VIEW_STRUCT, P_STRUCT, (uint64_t)at, img_range(img, at, length, XXFV_NO_ADDRESS));
                }
            }
        }
    }
    if (img->reader || (!state->fat && xxfv_document_reader(document))) {
        Abstractformat *reader = img->reader ? xx_macho_to_format(img->reader) : xxfv_document_reader(document);
        if (xx_macho_get_number_of_exception_regions(reader, NULL)) {
            ADD(parent, "Exceptions", XXFV_VIEW_TABLE, P_EXCEPTIONS, 0, none);
        }
    }
    if (!state->fat && img->end < img->size) {
        xxfv_range overlay = img_range(img, img->end, img->size - img->end, XXFV_NO_ADDRESS);
        node = add(document, parent, "Overlay", XXFV_VIEW_FIELDS, P_OVERLAY, KEY(image, 0, 0), overlay);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        ADD(node, "Hex", XXFV_VIEW_HEX, P_HEX, 0, overlay);
    }
#undef ADD
    return XXFV_OK;
}

static xxfv_status macho_build(xxfv_document *document, void *opaque, size_t parent)
{
    macho_state *state = (macho_state *)opaque;
    uint32_t i;
    size_t node, archs;
    if (!state->fat) return state->image_count ? build_image(document, state, 0, parent) : XXFV_OK;
    if (add(document, parent, "Fat header", XXFV_VIEW_FIELDS, P_FAT_HEADER, 0, xxfv_range_make(0, 8, XXFV_NO_ADDRESS)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    archs = add(document, parent, "Architectures", XXFV_VIEW_TABLE, P_ARCHS, 0, xxfv_range_make(8, (int64_t)state->arch_count * (state->fat64 ? 32 : 20), XXFV_NO_ADDRESS));
    if (archs == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if (state->arch_count < state->nfat) xxfv_node_set_flags(document, archs, XXFV_NODE_WARNING);
    for (i = 0; i < state->arch_count; ++i) {
        const march *a = &state->archs[i];
        char title[48];
        int64_t size = xxfv_document_size(document);
        xxfv_range range;
        snprintf(title, sizeof(title), "%s", arch_short(a->cputype, a->cpusubtype));
        if (a->offset < (uint64_t)size) range = xxfv_range_make((int64_t)a->offset, a->size > (uint64_t)size - a->offset ? size - (int64_t)a->offset : (int64_t)a->size, XXFV_NO_ADDRESS);
        else range = xxfv_range_make(XXFV_NO_OFFSET, 0, XXFV_NO_ADDRESS);
        if (a->image < 0) {
            node = add(document, archs, title, XXFV_VIEW_HEX, P_ARCH_RAW, i, range);
            if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
            xxfv_node_set_flags(document, node, XXFV_NODE_WARNING);
            continue;
        }
        node = add(document, archs, title, XXFV_VIEW_FIELDS, P_ARCH, KEY(a->image, 0, i), range);
        if (node == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (build_image(document, state, (size_t)a->image, node) != XXFV_OK) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status macho_expand(xxfv_document *document, void *opaque, size_t node)
{
    const xxfv_node *n = xxfv_node_get(document, node);
    if (n->tag == P_COMMANDS) return expand_commands(document, (macho_state *)opaque, node);
    return XXFV_OK;
}

/* ------------------------------------------------------------------ fill */

static mimage *node_image(macho_state *state, const xxfv_node *node)
{
    size_t image = KEY_IMAGE(node->index);
    return image < state->image_count ? &state->images[image] : NULL;
}

static xxfv_status fill_struct(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    uint32_t id = KEY_ID(node->index);
    int64_t offset = img->base + (int64_t)KEY_ITEM(node->index);
    size_t index = image_struct_at(document, img, offset, id);
    if (index == SIZE_MAX && id) index = image_struct_at(document, img, offset, 0);
    if (index != SIZE_MAX) {
        xxfv_status status = img->reader ? slice_struct_fill(document, img, index, content) : xxfv_struct_fill(document, index, content);
        if (status == XXFV_OK && content->view == XXFV_VIEW_HEX && !xxfv_range_has_bytes(&content->range)) content->range = node->range;
        return status;
    }
    content->view = XXFV_VIEW_HEX;
    content->range = node->range;
    xxfv_content_set_note(content, "DataStructs has no structure at offset 0x%llX%s%s", (unsigned long long)offset, xxfv_struct_error(document)[0] ? ": " : "",
                          xxfv_struct_error(document));
    return XXFV_OK;
}

static size_t row(xxfv_content *content, const char *const *cells, xxfv_range range)
{
    return xxfv_content_row(content, cells, range);
}

static xxfv_status fill_commands(xxfv_document *document, mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Offset", "cmd", "Name", "cmdsize", "Detail"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 6, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < img->command_count; ++i) {
        const mcommand *c = &img->commands[i];
        char number[16], offset[24], cmd[16], size[16], detail[64];
        const char *cells[6];
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(img->base + c->offset));
        snprintf(cmd, sizeof(cmd), "0x%08X", (unsigned)c->cmd);
        snprintf(size, sizeof(size), "0x%X", (unsigned)c->size);
        command_detail(document, img, c, detail, sizeof(detail));
        cells[0] = number;
        cells[1] = offset;
        cells[2] = cmd;
        cells[3] = command_name(c->cmd);
        cells[4] = size;
        cells[5] = detail;
        if (row(content, cells, img_range(img, c->offset, c->size, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (img->commands_cut) xxfv_content_set_note(content, "%u of %u load commands readable", (unsigned)img->command_count, (unsigned)img->ncmds);
    return XXFV_OK;
}

static xxfv_status fill_segments(mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"segname", "vmaddr", "vmsize", "fileoff", "filesize", "maxprot", "initprot", "nsects", "flags"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < img->segment_count; ++i) {
        const msegment *s = &img->segments[i];
        char va[24], vs[24], fo[24], fs[24], mp[8], ip[8], ns[16], fl[16];
        const char *cells[9];
        snprintf(va, sizeof(va), "0x%llX", (unsigned long long)s->vmaddr);
        snprintf(vs, sizeof(vs), "0x%llX", (unsigned long long)s->vmsize);
        snprintf(fo, sizeof(fo), "0x%llX", (unsigned long long)s->fileoff);
        snprintf(fs, sizeof(fs), "0x%llX", (unsigned long long)s->filesize);
        protection_text(s->maxprot, mp);
        protection_text(s->initprot, ip);
        snprintf(ns, sizeof(ns), "%u", (unsigned)s->nsects);
        snprintf(fl, sizeof(fl), "0x%X", (unsigned)s->flags);
        cells[0] = s->name;
        cells[1] = va;
        cells[2] = vs;
        cells[3] = fo;
        cells[4] = fs;
        cells[5] = mp;
        cells[6] = ip;
        cells[7] = ns;
        cells[8] = fl;
        if (row(content, cells, s->filesize ? img_range(img, (int64_t)s->fileoff, (int64_t)s->filesize, s->vmaddr) : xxfv_range_make(XXFV_NO_OFFSET, 0, s->vmaddr)) ==
            SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_sections(mimage *img, uint32_t first, uint32_t count, xxfv_content *content)
{
    static const char *const titles[] = {"sectname", "segname", "addr", "size", "offset", "align", "reloff/nreloc", "flags", "Type"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    for (i = first; i < first + count && i < img->section_count; ++i) {
        const msection *s = &img->sections[i];
        char addr[24], size[24], offset[16], align[16], rel[32], flags[16];
        const char *cells[9];
        snprintf(addr, sizeof(addr), "0x%llX", (unsigned long long)s->addr);
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)s->size);
        snprintf(offset, sizeof(offset), "0x%X", (unsigned)s->offset);
        snprintf(align, sizeof(align), "2^%u", (unsigned)s->align);
        snprintf(rel, sizeof(rel), "0x%X/%u", (unsigned)s->reloff, (unsigned)s->nreloc);
        snprintf(flags, sizeof(flags), "0x%08X", (unsigned)s->flags);
        cells[0] = s->sectname;
        cells[1] = s->segname;
        cells[2] = addr;
        cells[3] = size;
        cells[4] = offset;
        cells[5] = align;
        cells[6] = rel;
        cells[7] = flags;
        cells[8] = section_type_name(s->flags);
        if (row(content, cells, section_range(img, s)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_libraries(xxfv_document *document, mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"Command", "Name", "Timestamp", "Current version", "Compatibility version"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < img->command_count; ++i) {
        const mcommand *c = &img->commands[i];
        uint8_t b[24], name[1024];
        char text[1024], stamp[16], current[24], compat[24];
        const char *cells[5];
        uint32_t name_offset;
        size_t length;
        if (c->cmd != XX_MACHO_LOAD_DYLIB && c->cmd != XX_MACHO_LOAD_ID_DYLIB && c->cmd != XX_MACHO_LOAD_WEAK_DYLIB && c->cmd != XX_MACHO_LOAD_REEXPORT_DYLIB &&
            c->cmd != XX_MACHO_LOAD_LAZY_DYLIB && c->cmd != XX_MACHO_LOAD_UPWARD_DYLIB)
            continue;
        if (c->size < 24 || !img_read(document, img, c->offset, b, 24)) continue;
        name_offset = get32(b + 8, img->big);
        text[0] = 0;
        if (name_offset >= 24 && name_offset < c->size) {
            length = c->size - name_offset < sizeof(name) - 1 ? c->size - name_offset : sizeof(name) - 1;
            if (img_read(document, img, c->offset + name_offset, name, length)) {
                name[length] = 0;
                copy_name(text, name, strlen((const char *)name));
            }
        }
        snprintf(stamp, sizeof(stamp), "%u", (unsigned)get32(b + 12, img->big));
        version_text(get32(b + 16, img->big), current, sizeof(current));
        version_text(get32(b + 20, img->big), compat, sizeof(compat));
        cells[0] = command_name(c->cmd);
        cells[1] = text;
        cells[2] = stamp;
        cells[3] = current;
        cells[4] = compat;
        if (row(content, cells, img_range(img, c->offset, c->size, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

/* Rebase and bind opcode streams (dyld info). */
static xxfv_status fill_opcodes(xxfv_document *document, mimage *img, const xxfv_node *node, int bind, int lazy, xxfv_content *content)
{
    static const char *const titles[] = {"Offset", "Opcode", "Immediate", "Operand", "Segment", "Address", "Symbol", "Library"};
    static const char *const rebase_names[16] = {"REBASE_OPCODE_DONE",
                                                 "REBASE_OPCODE_SET_TYPE_IMM",
                                                 "REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB",
                                                 "REBASE_OPCODE_ADD_ADDR_ULEB",
                                                 "REBASE_OPCODE_ADD_ADDR_IMM_SCALED",
                                                 "REBASE_OPCODE_DO_REBASE_IMM_TIMES",
                                                 "REBASE_OPCODE_DO_REBASE_ULEB_TIMES",
                                                 "REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB",
                                                 "REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB",
                                                 "?", "?", "?", "?", "?", "?", "?"};
    static const char *const bind_names[16] = {"BIND_OPCODE_DONE",
                                               "BIND_OPCODE_SET_DYLIB_ORDINAL_IMM",
                                               "BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB",
                                               "BIND_OPCODE_SET_DYLIB_SPECIAL_IMM",
                                               "BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM",
                                               "BIND_OPCODE_SET_TYPE_IMM",
                                               "BIND_OPCODE_SET_ADDEND_SLEB",
                                               "BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB",
                                               "BIND_OPCODE_ADD_ADDR_ULEB",
                                               "BIND_OPCODE_DO_BIND",
                                               "BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB",
                                               "BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED",
                                               "BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB",
                                               "BIND_OPCODE_THREADED",
                                               "?",
                                               "?"};
    size_t size = 0, position = 0, rows = 0;
    int cut = 0, truncated = 0;
    int64_t rel = node->range.offset - img->base;
    uint8_t *data;
    uint32_t segment = 0;
    uint64_t seg_offset = 0, pointer = img->is64 ? 8 : 4;
    int64_t ordinal = 0;
    char symbol[256] = "";
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0) return XXFV_OK;
    data = img_payload(document, img, rel, (uint64_t)node->range.size, &size, &cut);
    if (!data) return XXFV_OK;
    while (position < size && rows < MACHO_ROW_LIMIT) {
        size_t start = position;
        uint8_t byte = data[position++], opcode = byte & 0xF0, imm = byte & 0x0F;
        char at[24], immediate[16], operand[64] = "", seg[24] = "", address[24] = "", library[16] = "";
        const char *cells[8];
        int action = 0, done = 0;
        uint64_t a = 0, b = 0;
        int64_t s = 0;
        int ok = 1;
        snprintf(at, sizeof(at), "0x%llX", (unsigned long long)(node->range.offset + (int64_t)start));
        snprintf(immediate, sizeof(immediate), "0x%X", (unsigned)imm);
        if (!bind) {
            switch (opcode) {
                case 0x00: done = 1; break;
                case 0x10: break;
                case 0x20:
                    segment = imm;
                    ok = read_uleb(data, size, &position, &seg_offset);
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)seg_offset);
                    break;
                case 0x30:
                    ok = read_uleb(data, size, &position, &a);
                    seg_offset += a;
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)a);
                    break;
                case 0x40: seg_offset += (uint64_t)imm * pointer; break;
                case 0x50: action = 1; break;
                case 0x60:
                    ok = read_uleb(data, size, &position, &a);
                    action = 1;
                    snprintf(operand, sizeof(operand), "%llu times", (unsigned long long)a);
                    break;
                case 0x70:
                    ok = read_uleb(data, size, &position, &a);
                    action = 1;
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)a);
                    break;
                case 0x80:
                    ok = read_uleb(data, size, &position, &a) && read_uleb(data, size, &position, &b);
                    action = 1;
                    snprintf(operand, sizeof(operand), "%llu times, skip 0x%llX", (unsigned long long)a, (unsigned long long)b);
                    break;
                default: ok = 0; break;
            }
        } else {
            switch (opcode) {
                case 0x00: done = !lazy; break;
                case 0x10: ordinal = imm; break;
                case 0x20:
                    ok = read_uleb(data, size, &position, &a);
                    ordinal = (int64_t)a;
                    snprintf(operand, sizeof(operand), "%llu", (unsigned long long)a);
                    break;
                case 0x30: ordinal = imm ? (int64_t)(int8_t)(0xF0 | imm) : 0; break;
                case 0x40: {
                    size_t n = 0;
                    while (position < size && data[position] && n + 1 < sizeof(symbol)) symbol[n++] = (char)data[position++];
                    symbol[n] = 0;
                    while (position < size && data[position]) ++position;
                    if (position < size) ++position;
                    else ok = 0;
                    snprintf(operand, sizeof(operand), "%.60s", symbol);
                    break;
                }
                case 0x50: break;
                case 0x60:
                    ok = read_sleb(data, size, &position, &s);
                    snprintf(operand, sizeof(operand), "%lld", (long long)s);
                    break;
                case 0x70:
                    segment = imm;
                    ok = read_uleb(data, size, &position, &seg_offset);
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)seg_offset);
                    break;
                case 0x80:
                    ok = read_uleb(data, size, &position, &a);
                    seg_offset += a;
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)a);
                    break;
                case 0x90: action = 1; break;
                case 0xA0:
                    ok = read_uleb(data, size, &position, &a);
                    action = 1;
                    snprintf(operand, sizeof(operand), "0x%llX", (unsigned long long)a);
                    break;
                case 0xB0: action = 1; break;
                case 0xC0:
                    ok = read_uleb(data, size, &position, &a) && read_uleb(data, size, &position, &b);
                    action = 1;
                    snprintf(operand, sizeof(operand), "%llu times, skip 0x%llX", (unsigned long long)a, (unsigned long long)b);
                    break;
                case 0xD0:
                    if (imm == 0) {
                        ok = read_uleb(data, size, &position, &a);
                        snprintf(operand, sizeof(operand), "ordinal table size %llu", (unsigned long long)a);
                    }
                    break;
                default: ok = 0; break;
            }
        }
        if (action) {
            if (segment < img->segment_count) {
                snprintf(seg, sizeof(seg), "%s", img->segments[segment].name);
                snprintf(address, sizeof(address), "0x%llX", (unsigned long long)(img->segments[segment].vmaddr + seg_offset));
            } else snprintf(seg, sizeof(seg), "#%u", (unsigned)segment);
            if (bind) snprintf(library, sizeof(library), "%lld", (long long)ordinal);
        }
        cells[0] = at;
        cells[1] = (bind ? bind_names : rebase_names)[opcode >> 4];
        cells[2] = immediate;
        cells[3] = operand;
        cells[4] = seg;
        cells[5] = address;
        cells[6] = bind && action ? symbol : "";
        cells[7] = library;
        if (row(content, cells, xxfv_range_make(node->range.offset + (int64_t)start, (int64_t)(position - start), XXFV_NO_ADDRESS)) == SIZE_MAX) {
            free(data);
            return XXFV_NO_MEMORY;
        }
        ++rows;
        /* the address advances after the action */
        if (action) {
            if (!bind) {
                if (opcode == 0x50) seg_offset += (uint64_t)imm * pointer;
                else if (opcode == 0x60) seg_offset += a * pointer;
                else if (opcode == 0x70) seg_offset += a + pointer;
                else if (opcode == 0x80) seg_offset += a * (b + pointer);
            } else {
                if (opcode == 0x90) seg_offset += pointer;
                else if (opcode == 0xA0) seg_offset += a + pointer;
                else if (opcode == 0xB0) seg_offset += (uint64_t)imm * pointer + pointer;
                else if (opcode == 0xC0) seg_offset += a * (b + pointer);
            }
        }
        if (!ok) {
            truncated = 1;
            break;
        }
        if (done) break;
    }
    if (rows >= MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u opcodes", MACHO_ROW_LIMIT);
    else if (truncated) xxfv_content_set_note(content, "the opcode stream is damaged at row %zu", rows);
    else if (cut) xxfv_content_set_note(content, "the stream is cut at the end of the file");
    free(data);
    return XXFV_OK;
}

/* The export trie: one row per terminal. */
static xxfv_status fill_export_trie(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Name", "Flags", "Kind", "Address", "Other", "Terminal offset"};
    size_t size = 0, visited = 0, rows = 0;
    int cut = 0, damaged = 0;
    uint8_t *data;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 6, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0) return XXFV_OK;
    data = img_payload(document, img, node->range.offset - img->base, (uint64_t)node->range.size, &size, &cut);
    if (!data) return XXFV_OK;
    /* depth-first with an explicit stack of pending nodes and their names */
    {
        typedef struct pending {
            size_t node;
            size_t length;
            char label[512];
        } pending;
        pending *work = (pending *)malloc(1024 * sizeof(pending));
        size_t top = 0;
        if (!work) {
            free(data);
            return XXFV_NO_MEMORY;
        }
        work[top].node = 0;
        work[top].length = 0;
        work[top].label[0] = 0;
        ++top;
        while (top && rows < MACHO_ROW_LIMIT && visited < 200000u) {
            pending current = work[--top];
            size_t position = current.node, terminal_start;
            uint64_t terminal_size;
            uint8_t children;
            unsigned c;
            ++visited;
            if (position >= size || !read_uleb(data, size, &position, &terminal_size) || terminal_size > size - position) {
                damaged = 1;
                continue;
            }
            terminal_start = position;
            if (terminal_size) {
                uint64_t flags = 0, value = 0, other = 0;
                char flag_text[16], address[24] = "", other_text[300] = "", offset[24];
                const char *kind;
                const char *cells[6];
                size_t p = terminal_start, end = terminal_start + (size_t)terminal_size;
                if (!read_uleb(data, end, &p, &flags)) damaged = 1;
                if (flags & 0x08) { /* reexport */
                    (void)read_uleb(data, end, &p, &value);
                    snprintf(other_text, sizeof(other_text), "reexport of library %llu %.256s", (unsigned long long)value, p < end ? (const char *)data + p : "");
                    other_text[sizeof(other_text) - 1] = 0;
                } else {
                    (void)read_uleb(data, end, &p, &value);
                    snprintf(address, sizeof(address), "0x%llX", (unsigned long long)(img_text_base(img) + value));
                    if ((flags & 0x10) && read_uleb(data, end, &p, &other)) snprintf(other_text, sizeof(other_text), "resolver 0x%llX", (unsigned long long)(img_text_base(img) + other));
                }
                kind = (flags & 3) == 0 ? "regular" : (flags & 3) == 1 ? "thread local" : (flags & 3) == 2 ? "absolute" : "?";
                snprintf(flag_text, sizeof(flag_text), "0x%llX", (unsigned long long)flags);
                snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(node->range.offset + (int64_t)current.node));
                cells[0] = current.label;
                cells[1] = flag_text;
                cells[2] = (flags & 4) ? "weak" : kind;
                cells[3] = address;
                cells[4] = other_text;
                cells[5] = offset;
                if (row(content, cells, xxfv_range_make(node->range.offset + (int64_t)terminal_start, (int64_t)terminal_size, XXFV_NO_ADDRESS)) == SIZE_MAX) {
                    free(work);
                    free(data);
                    return XXFV_NO_MEMORY;
                }
                ++rows;
            }
            position = terminal_start + (size_t)terminal_size;
            if (position >= size) continue;
            children = data[position++];
            for (c = 0; c < children; ++c) {
                size_t start = position, length;
                uint64_t child;
                while (position < size && data[position]) ++position;
                if (position >= size) {
                    damaged = 1;
                    break;
                }
                length = position - start;
                ++position;
                if (!read_uleb(data, size, &position, &child) || child >= size || child == 0) {
                    damaged = 1;
                    break;
                }
                if (top >= 1024 || current.length + length >= sizeof(work[0].label)) {
                    damaged = 1;
                    continue;
                }
                work[top].node = (size_t)child;
                memcpy(work[top].label, current.label, current.length);
                memcpy(work[top].label + current.length, data + start, length);
                work[top].length = current.length + length;
                work[top].label[work[top].length] = 0;
                ++top;
            }
        }
        free(work);
    }
    if (rows >= MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u exports", MACHO_ROW_LIMIT);
    else if (damaged) xxfv_content_set_note(content, "the trie is damaged; %zu exports read", rows);
    else if (cut) xxfv_content_set_note(content, "the trie is cut at the end of the file");
    free(data);
    return XXFV_OK;
}

static void nlist_type_text(uint8_t type, char *out, size_t size)
{
    if (type & 0xE0) {
        snprintf(out, size, "STAB 0x%02X", (unsigned)type);
        return;
    }
    snprintf(out, size, "%s%s%s",
             (type & 0x0E) == 0x0   ? "UNDF"
             : (type & 0x0E) == 0x2 ? "ABS"
             : (type & 0x0E) == 0xE ? "SECT"
             : (type & 0x0E) == 0xC ? "PBUD"
             : (type & 0x0E) == 0xA ? "INDR"
                                    : "?",
             (type & 0x01) ? " EXT" : "", (type & 0x10) ? " PEXT" : "");
}

static xxfv_status fill_symbols(xxfv_document *document, mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"#", "n_strx", "n_type", "Type", "n_sect", "n_desc", "n_value", "Name", "Demangled"};
    uint32_t i, entry = img->is64 ? 16u : 12u, shown;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    load_symbols(document, img);
    shown = img->symbol_count > MACHO_ROW_LIMIT ? MACHO_ROW_LIMIT : img->symbol_count;
    for (i = 0; i < shown; ++i) {
        const msymbol *s = &img->symbols[i];
        char number[16], strx[16], type[8], type_text[32], sect[8], desc[8], value[24];
        const char *name = string_at(document, img, s->strx);
        char *demangled = xxfv_demangle(name);
        const char *cells[9];
        size_t r;
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(strx, sizeof(strx), "0x%X", (unsigned)s->strx);
        snprintf(type, sizeof(type), "0x%02X", (unsigned)s->type);
        nlist_type_text(s->type, type_text, sizeof(type_text));
        snprintf(sect, sizeof(sect), "%u", (unsigned)s->sect);
        snprintf(desc, sizeof(desc), "0x%04X", (unsigned)s->desc);
        snprintf(value, sizeof(value), "0x%llX", (unsigned long long)s->value);
        cells[0] = number;
        cells[1] = strx;
        cells[2] = type;
        cells[3] = type_text;
        cells[4] = sect;
        cells[5] = desc;
        cells[6] = value;
        cells[7] = name;
        cells[8] = demangled ? demangled : "";
        r = row(content, cells, img_range(img, (int64_t)img->symoff + (int64_t)i * entry, entry, XXFV_NO_ADDRESS));
        free(demangled);
        if (r == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (img->symbol_count < img->nsyms) xxfv_content_set_note(content, "%u of %u entries readable%s", (unsigned)img->symbol_count, (unsigned)img->nsyms,
                                                              shown < img->symbol_count ? "; first rows shown" : "");
    else if (shown < img->symbol_count) xxfv_content_set_note(content, "first %u of %u entries", (unsigned)shown, (unsigned)img->symbol_count);
    return XXFV_OK;
}

static xxfv_status fill_string_table(xxfv_document *document, mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"Index", "Offset", "Length", "String"};
    uint32_t position = 0, rows = 0;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    load_strtab(document, img);
    if (!img->strtab) return XXFV_OK;
    while (position < img->strtab_size && rows < MACHO_ROW_LIMIT) {
        const char *text = img->strtab + position;
        size_t length = strlen(text);
        char index[16], offset[24], len[16];
        const char *cells[4];
        if (length) {
            snprintf(index, sizeof(index), "0x%X", (unsigned)position);
            snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(img->base + img->stroff + position));
            snprintf(len, sizeof(len), "%zu", length);
            cells[0] = index;
            cells[1] = offset;
            cells[2] = len;
            cells[3] = text;
            if (row(content, cells, img_range(img, (int64_t)img->stroff + position, (int64_t)length + 1, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
            ++rows;
        }
        position += (uint32_t)length + 1;
    }
    if (rows >= MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u strings", MACHO_ROW_LIMIT);
    else if (img->strtab_size < img->strsize) xxfv_content_set_note(content, "%u of %u bytes readable", (unsigned)img->strtab_size, (unsigned)img->strsize);
    return XXFV_OK;
}

/* A table of 32-bit words (indirect symbols, external references). */
static xxfv_status fill_words(xxfv_document *document, mimage *img, const xxfv_node *node, int indirect, xxfv_content *content)
{
    static const char *const indirect_titles[] = {"#", "Offset", "Value", "Name", "Section"};
    static const char *const reference_titles[] = {"#", "Offset", "isym", "flags", "Name"};
    uint32_t count, i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, indirect ? indirect_titles : reference_titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0) return XXFV_OK;
    count = (uint32_t)(node->range.size / 4);
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint32_t value;
        int64_t rel = node->range.offset - img->base + (int64_t)i * 4;
        char number[16], offset[24], v[16], extra[32] = "", section[40] = "";
        const char *cells[5];
        if (!img_u32(document, img, rel, &value)) break;
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(img->base + rel));
        if (indirect) {
            uint32_t k;
            snprintf(v, sizeof(v), "0x%X", (unsigned)value);
            for (k = 0; k < img->section_count; ++k) {
                const msection *s = &img->sections[k];
                uint32_t type = s->flags & 0xFF, stride = type == 8 ? s->reserved2 : (img->is64 ? 8u : 4u), entries;
                if (type != 6 && type != 7 && type != 8 && type != 16 && type != 20) continue;
                entries = stride ? (uint32_t)(s->size / stride) : 0;
                if (i >= s->reserved1 && i - s->reserved1 < entries) {
                    snprintf(section, sizeof(section), "%s,%s", s->segname, s->sectname);
                    break;
                }
            }
            cells[2] = v;
            cells[3] = value == 0x80000000u ? "INDIRECT_SYMBOL_LOCAL" : value == 0x40000000u ? "INDIRECT_SYMBOL_ABS" : value == 0xC0000000u ? "LOCAL|ABS"
                                                                                                                                           : symbol_name(document, img, value);
            cells[4] = section;
        } else {
            uint32_t isym = img->big ? value >> 8 : value & 0xFFFFFF, flags = img->big ? value & 0xFF : value >> 24;
            snprintf(v, sizeof(v), "%u", (unsigned)isym);
            snprintf(extra, sizeof(extra), "0x%X", (unsigned)flags);
            cells[2] = v;
            cells[3] = extra;
            cells[4] = symbol_name(document, img, isym);
        }
        cells[0] = number;
        cells[1] = offset;
        if (row(content, cells, img_range(img, rel, 4, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (count > MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u of %u entries", MACHO_ROW_LIMIT, (unsigned)count);
    return XXFV_OK;
}

static xxfv_status fill_relocations(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "r_address", "Symbol/section", "pcrel", "length", "extern", "type", "Scattered", "Name"};
    uint32_t count, i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0) return XXFV_OK;
    count = (uint32_t)(node->range.size / 8);
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint8_t b[8];
        uint32_t address, info, symbolnum, pcrel, length, external, type;
        int scattered;
        int64_t rel = node->range.offset - img->base + (int64_t)i * 8;
        char number[16], a[16], sym[16], p[4], l[4], e[4], t[8], value[24] = "";
        const char *cells[9];
        const char *name = "";
        if (!img_read(document, img, rel, b, 8)) break;
        address = get32(b, img->big);
        info = get32(b + 4, img->big);
        scattered = (address & 0x80000000u) && img->cputype != 0x01000007 && img->cputype != 0x0100000C;
        if (scattered) {
            pcrel = (address >> 30) & 1;
            length = (address >> 28) & 3;
            type = (address >> 24) & 15;
            snprintf(a, sizeof(a), "0x%X", (unsigned)(address & 0xFFFFFF));
            snprintf(value, sizeof(value), "value 0x%X", (unsigned)info);
            snprintf(sym, sizeof(sym), "-");
            external = 0;
        } else {
            if (img->big) {
                symbolnum = info >> 8;
                pcrel = (info >> 7) & 1;
                length = (info >> 5) & 3;
                external = (info >> 4) & 1;
                type = info & 15;
            } else {
                symbolnum = info & 0xFFFFFF;
                pcrel = (info >> 24) & 1;
                length = (info >> 25) & 3;
                external = (info >> 27) & 1;
                type = info >> 28;
            }
            snprintf(a, sizeof(a), "0x%X", (unsigned)address);
            snprintf(sym, sizeof(sym), "%u", (unsigned)symbolnum);
            if (external) name = symbol_name(document, img, symbolnum);
            else if (symbolnum >= 1 && symbolnum <= img->section_count) {
                snprintf(value, sizeof(value), "%.10s,%.10s", img->sections[symbolnum - 1].segname, img->sections[symbolnum - 1].sectname);
                name = value;
            }
        }
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(p, sizeof(p), "%u", (unsigned)pcrel);
        snprintf(l, sizeof(l), "%u", (unsigned)length);
        snprintf(e, sizeof(e), "%u", (unsigned)external);
        snprintf(t, sizeof(t), "%u", (unsigned)type);
        cells[0] = number;
        cells[1] = a;
        cells[2] = sym;
        cells[3] = p;
        cells[4] = l;
        cells[5] = e;
        cells[6] = t;
        cells[7] = scattered ? value : "";
        cells[8] = scattered ? "" : name;
        if (row(content, cells, img_range(img, rel, 8, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (count > MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u of %u relocations", MACHO_ROW_LIMIT, (unsigned)count);
    return XXFV_OK;
}

static xxfv_status fill_toc(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "symbol_index", "module_index", "Name"};
    uint32_t count = node->range.offset < 0 ? 0 : (uint32_t)(node->range.size / 8), i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint32_t symbol, module;
        int64_t rel = node->range.offset - img->base + (int64_t)i * 8;
        char number[16], s[16], m[16];
        const char *cells[4];
        if (!img_u32(document, img, rel, &symbol) || !img_u32(document, img, rel + 4, &module)) break;
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(s, sizeof(s), "%u", (unsigned)symbol);
        snprintf(m, sizeof(m), "%u", (unsigned)module);
        cells[0] = number;
        cells[1] = s;
        cells[2] = m;
        cells[3] = symbol_name(document, img, symbol);
        if (row(content, cells, img_range(img, rel, 8, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_modules(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Name", "iextdefsym", "nextdefsym", "irefsym", "nrefsym", "ilocalsym", "nlocalsym", "iextrel/nextrel"};
    uint32_t entry = img->is64 ? 56u : 52u, count = node->range.offset < 0 ? 0 : (uint32_t)(node->range.size / entry), i, k;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint8_t b[40];
        uint32_t v[10];
        int64_t rel = node->range.offset - img->base + (int64_t)i * entry;
        char cell[8][24];
        const char *cells[9];
        if (!img_read(document, img, rel, b, 40)) break;
        for (k = 0; k < 10; ++k) v[k] = get32(b + k * 4, img->big);
        snprintf(cell[0], sizeof(cell[0]), "%u", (unsigned)i);
        for (k = 1; k < 7; ++k) snprintf(cell[k], sizeof(cell[k]), "%u", (unsigned)v[k]);
        snprintf(cell[7], sizeof(cell[7]), "%u/%u", (unsigned)v[7], (unsigned)v[8]);
        cells[0] = cell[0];
        cells[1] = string_at(document, img, v[0]);
        for (k = 1; k < 7; ++k) cells[k + 1] = cell[k];
        cells[8] = cell[7];
        if (row(content, cells, img_range(img, rel, entry, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_functions(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Offset", "Address", "Name", "Demangled"};
    size_t size = 0, position = 0;
    int cut = 0, damaged = 0;
    uint32_t rows = 0;
    uint64_t address = img_text_base(img);
    uint8_t *data;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0) return XXFV_OK;
    data = img_payload(document, img, node->range.offset - img->base, (uint64_t)node->range.size, &size, &cut);
    if (!data) return XXFV_OK;
    while (position < size && rows < MACHO_ROW_LIMIT) {
        uint64_t delta;
        int64_t rel;
        char number[16], offset[24] = "", va[24];
        const char *name, *cells[5];
        char *demangled;
        size_t r;
        if (!data[position]) break; /* the zero padding at the end */
        if (!read_uleb(data, size, &position, &delta)) {
            damaged = 1;
            break;
        }
        address += delta;
        rel = img_offset(img, address);
        snprintf(number, sizeof(number), "%u", (unsigned)rows);
        if (rel >= 0) snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(img->base + rel));
        snprintf(va, sizeof(va), "0x%llX", (unsigned long long)address);
        name = symbol_at_address(document, img, address);
        demangled = xxfv_demangle(name);
        cells[0] = number;
        cells[1] = offset;
        cells[2] = va;
        cells[3] = name;
        cells[4] = demangled ? demangled : "";
        r = row(content, cells, rel >= 0 ? img_range(img, rel, 1, address) : xxfv_range_make(XXFV_NO_OFFSET, 0, address));
        free(demangled);
        if (r == SIZE_MAX) {
            free(data);
            return XXFV_NO_MEMORY;
        }
        ++rows;
    }
    if (rows >= MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u functions", MACHO_ROW_LIMIT);
    else if (damaged) xxfv_content_set_note(content, "the function starts are damaged after %u entries", (unsigned)rows);
    free(data);
    return XXFV_OK;
}

static xxfv_status fill_data_in_code(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Offset", "Length", "Kind", "Address"};
    uint32_t count = node->range.offset < 0 ? 0 : (uint32_t)(node->range.size / 8), i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 5, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint8_t b[8];
        uint32_t offset;
        uint16_t length, kind;
        int64_t rel = node->range.offset - img->base + (int64_t)i * 8;
        uint64_t address;
        char number[16], o[16], l[16], k[40], a[24] = "";
        const char *cells[5];
        if (!img_read(document, img, rel, b, 8)) break;
        offset = get32(b, img->big);
        length = get16(b + 4, img->big);
        kind = get16(b + 6, img->big);
        address = img_address(img, offset);
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(o, sizeof(o), "0x%X", (unsigned)offset);
        snprintf(l, sizeof(l), "%u", (unsigned)length);
        snprintf(k, sizeof(k), "%u %s", (unsigned)kind,
                 kind == 1   ? "DATA"
                 : kind == 2 ? "JUMP_TABLE8"
                 : kind == 3 ? "JUMP_TABLE16"
                 : kind == 4 ? "JUMP_TABLE32"
                 : kind == 5 ? "ABS_JUMP_TABLE32"
                             : "");
        if (address != XXFV_NO_ADDRESS) snprintf(a, sizeof(a), "0x%llX", (unsigned long long)address);
        cells[0] = number;
        cells[1] = o;
        cells[2] = l;
        cells[3] = k;
        cells[4] = a;
        if (row(content, cells, img_range(img, offset, length, address)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_code_signature(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Slot", "Offset", "Magic", "Length", "Kind", "Detail"};
    uint8_t b[12];
    uint32_t count, i, total;
    int64_t base = node->range.offset - img->base;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 7, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0 || !img_read(document, img, base, b, 12)) return XXFV_OK;
    if (get32(b, 1) != 0xFADE0CC0u) {
        xxfv_content_set_note(content, "not an embedded signature superblob (magic 0x%08X)", (unsigned)get32(b, 1));
        return XXFV_OK;
    }
    count = get32(b + 8, 1);
    total = (uint32_t)node->range.size;
    for (i = 0; i < count && i < 64; ++i) {
        uint8_t e[8], h[64];
        uint32_t type, offset, magic = 0, length = 0;
        char number[16], slot[48], off[24], mg[16], len[16], detail[160] = "";
        const char *kind, *cells[7];
        if (!img_read(document, img, base + 12 + (int64_t)i * 8, e, 8)) break;
        type = get32(e, 1);
        offset = get32(e + 4, 1);
        memset(h, 0, sizeof(h));
        if (offset < total && img_read(document, img, base + offset, h, 8)) {
            magic = get32(h, 1);
            length = get32(h + 4, 1);
        }
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(slot, sizeof(slot), "0x%X %s", (unsigned)type,
                 type == 0            ? "CodeDirectory"
                 : type == 1          ? "Info"
                 : type == 2          ? "Requirements"
                 : type == 3          ? "ResourceDir"
                 : type == 4          ? "Application"
                 : type == 5          ? "Entitlements"
                 : type == 7          ? "DER entitlements"
                 : type == 0x10000    ? "CMS signature"
                 : type >= 0x1000 && type < 0x1005 ? "Alternate CodeDirectory"
                                      : "");
        snprintf(off, sizeof(off), "0x%llX", (unsigned long long)(node->range.offset + offset));
        snprintf(mg, sizeof(mg), "0x%08X", (unsigned)magic);
        snprintf(len, sizeof(len), "0x%X", (unsigned)length);
        kind = magic == 0xFADE0C02u ? "CodeDirectory" : magic == 0xFADE0C01u ? "Requirements" : magic == 0xFADE7171u ? "Entitlements" : magic == 0xFADE7172u ? "DER entitlements"
                                   : magic == 0xFADE0B01u ? "CMS"
                                                          : "?";
        if (magic == 0xFADE0C02u && img_read(document, img, base + offset, h, 44)) {
            uint32_t ident = get32(h + 20, 1), slots = get32(h + 28, 1);
            uint8_t id[96];
            char identifier[100] = "";
            if (ident < length && ident >= 44) {
                size_t n = length - ident < sizeof(id) - 1 ? length - ident : sizeof(id) - 1;
                if (img_read(document, img, base + offset + ident, id, n)) {
                    id[n] = 0;
                    copy_name(identifier, id, strlen((const char *)id));
                }
            }
            snprintf(detail, sizeof(detail), "version 0x%X, %u code slots, hash size %u type %u, page 2^%u, id %s", (unsigned)get32(h + 8, 1), (unsigned)slots,
                     (unsigned)h[36], (unsigned)h[37], (unsigned)h[39], identifier);
        }
        cells[0] = number;
        cells[1] = slot;
        cells[2] = off;
        cells[3] = mg;
        cells[4] = len;
        cells[5] = kind;
        cells[6] = detail;
        if (row(content, cells, offset < total ? img_range(img, base + offset, length && length <= total - offset ? length : total - offset, XXFV_NO_ADDRESS)
                                              : xxfv_range_none()) == SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    return XXFV_OK;
}

static xxfv_status fill_blob_text(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    size_t size = 0, i;
    int cut = 0;
    uint8_t *data;
    content->view = XXFV_VIEW_TEXT;
    if (node->range.offset < 0 || node->range.size <= 8) return xxfv_content_set_text(content, "") ? XXFV_OK : XXFV_NO_MEMORY;
    data = img_payload(document, img, node->range.offset - img->base + 8, (uint64_t)node->range.size - 8, &size, &cut);
    if (!data) return xxfv_content_set_text(content, "") ? XXFV_OK : XXFV_NO_MEMORY;
    for (i = 0; i < size; ++i)
        if (data[i] < 0x09 || (data[i] >= 0x0E && data[i] < 0x20) || data[i] >= 0x7F) data[i] = '?';
    if (!xxfv_content_set_text(content, (const char *)data)) {
        free(data);
        return XXFV_NO_MEMORY;
    }
    free(data);
    return XXFV_OK;
}

static xxfv_status fill_chained_imports(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Offset", "Raw", "Library ordinal", "Weak", "Name offset", "Addend", "Name"};
    uint8_t h[28];
    int64_t base = node->range.offset - img->base;
    uint32_t imports_offset, count, format, symbols_offset, symbols_format, entry, i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    if (node->range.offset < 0 || !img_read(document, img, base, h, 28)) return XXFV_OK;
    imports_offset = get32(h + 8, img->big);
    symbols_offset = get32(h + 12, img->big);
    count = get32(h + 16, img->big);
    format = get32(h + 20, img->big);
    symbols_format = get32(h + 24, img->big);
    entry = format == 1 ? 4u : format == 2 ? 8u : format == 3 ? 16u : 0u;
    if (!entry) {
        xxfv_content_set_note(content, "unknown imports format %u", (unsigned)format);
        return XXFV_OK;
    }
    for (i = 0; i < count && i < MACHO_ROW_LIMIT; ++i) {
        uint8_t b[16];
        int64_t rel = base + imports_offset + (int64_t)i * entry;
        uint64_t raw;
        uint32_t ordinal, weak, name_offset;
        int64_t addend = 0;
        char number[16], off[24], r[24], o[16], w[4], n[16], a[24] = "", name[256] = "";
        const char *cells[8];
        if ((uint64_t)imports_offset + (uint64_t)(i + 1) * entry > (uint64_t)node->range.size || !img_read(document, img, rel, b, entry)) break;
        if (format == 3) {
            raw = get64(b, img->big);
            ordinal = (uint32_t)(raw & 0xFFFF);
            weak = (uint32_t)((raw >> 16) & 1);
            name_offset = (uint32_t)(raw >> 32);
            addend = (int64_t)get64(b + 8, img->big);
        } else {
            raw = get32(b, img->big);
            ordinal = (uint32_t)(raw & 0xFF);
            weak = (uint32_t)((raw >> 8) & 1);
            name_offset = (uint32_t)(raw >> 9);
            if (format == 2) addend = (int32_t)get32(b + 4, img->big);
        }
        if (!symbols_format && (uint64_t)symbols_offset + name_offset < (uint64_t)node->range.size) {
            uint8_t text[256];
            size_t length = (size_t)((uint64_t)node->range.size - symbols_offset - name_offset);
            if (length > sizeof(text) - 1) length = sizeof(text) - 1;
            if (img_read(document, img, base + symbols_offset + name_offset, text, length)) {
                text[length] = 0;
                copy_name(name, text, strlen((const char *)text));
            }
        }
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(off, sizeof(off), "0x%llX", (unsigned long long)(img->base + rel));
        snprintf(r, sizeof(r), "0x%llX", (unsigned long long)raw);
        snprintf(o, sizeof(o), "%d", format == 3 ? (int)(int16_t)ordinal : (int)(int8_t)ordinal);
        snprintf(w, sizeof(w), "%u", (unsigned)weak);
        snprintf(n, sizeof(n), "0x%X", (unsigned)name_offset);
        if (format != 1) snprintf(a, sizeof(a), "%lld", (long long)addend);
        cells[0] = number;
        cells[1] = off;
        cells[2] = r;
        cells[3] = o;
        cells[4] = w;
        cells[5] = n;
        cells[6] = a;
        cells[7] = name;
        if (row(content, cells, img_range(img, rel, entry, XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (symbols_format) xxfv_content_set_note(content, "the symbol pool is compressed (format %u); names not shown", (unsigned)symbols_format);
    return XXFV_OK;
}

static xxfv_status fill_exceptions(xxfv_document *document, macho_state *state, mimage *img, xxfv_content *content)
{
    static const char *const titles[] = {"Source", "From", "To", "Handler", "Filter", "Type filter", "Kind", "Catch all"};
    Abstractformat *reader = img->reader ? xx_macho_to_format(img->reader) : (state->fat ? NULL : xxfv_document_reader(document));
    xx_macho_exception_state *it;
    const xx_macho_exception_region *r;
    size_t rows = 0;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 8, titles)) return XXFV_NO_MEMORY;
    if (!reader) return XXFV_OK;
    it = xx_macho_create_exception_regions_reading(reader, NULL);
    if (!it) return XXFV_OK;
    for (r = xx_macho_get_current_exception_region(reader, it); r && rows < MACHO_ROW_LIMIT; r = xx_macho_get_current_exception_region(reader, it)) {
        char c[6][24], tf[24];
        const char *cells[8];
        int64_t rel = img_offset(img, r->from);
        snprintf(c[0], sizeof(c[0]), "0x%llX", (unsigned long long)r->source);
        snprintf(c[1], sizeof(c[1]), "0x%llX", (unsigned long long)r->from);
        snprintf(c[2], sizeof(c[2]), "0x%llX", (unsigned long long)r->to);
        snprintf(c[3], sizeof(c[3]), "0x%llX", (unsigned long long)r->handler);
        snprintf(c[4], sizeof(c[4]), "0x%llX", (unsigned long long)r->filter);
        snprintf(tf, sizeof(tf), "%lld", (long long)r->type_filter);
        cells[0] = c[0];
        cells[1] = c[1];
        cells[2] = c[2];
        cells[3] = c[3];
        cells[4] = c[4];
        cells[5] = tf;
        cells[6] = r->kind == XX_MACHO_EXCEPTION_CATCH ? "catch" : r->kind == XX_MACHO_EXCEPTION_CLEANUP ? "cleanup" : r->kind == XX_MACHO_EXCEPTION_FILTER ? "filter" : "unspecified";
        cells[7] = r->catch_all ? "yes" : "no";
        if (row(content, cells, rel >= 0 && r->to > r->from ? img_range(img, rel, (int64_t)(r->to - r->from), r->from) : xxfv_range_make(XXFV_NO_OFFSET, 0, r->from)) ==
            SIZE_MAX) {
            xx_macho_free_exception_regions_reading(reader, it);
            return XXFV_NO_MEMORY;
        }
        ++rows;
        if (!xx_macho_exception_region_move_to_next(reader, it, NULL)) break;
    }
    xx_macho_free_exception_regions_reading(reader, it);
    if (rows >= MACHO_ROW_LIMIT) xxfv_content_set_note(content, "first %u regions", MACHO_ROW_LIMIT);
    return XXFV_OK;
}

static xxfv_status fill_disasm_table(xxfv_document *document, mimage *img, const xxfv_node *node, xxfv_content *content)
{
    static const char *const titles[] = {"Address", "Offset", "Bytes", "Instruction"};
    xxfv_instruction *list = NULL;
    size_t count = 0, i, mode = img_mode(img);
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 4, titles)) return XXFV_NO_MEMORY;
    if (mode == SIZE_MAX || !xxfv_range_has_bytes(&node->range)) return XXFV_OK;
    if (xxfv_disassemble(document, mode, node->range.offset, node->range.size, MACHO_DISASM_LIMIT, &list, &count) != XXFV_OK) {
        xxfv_content_set_note(content, "%s code cannot be disassembled here", xxfv_disasm_mode_name(mode));
        return XXFV_OK;
    }
    for (i = 0; i < count; ++i) {
        char address[24], offset[24];
        const char *cells[4];
        uint64_t va = node->range.address != XXFV_NO_ADDRESS ? node->range.address + (uint64_t)(list[i].offset - node->range.offset) : XXFV_NO_ADDRESS;
        snprintf(address, sizeof(address), "0x%llX", (unsigned long long)va);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)list[i].offset);
        cells[0] = address;
        cells[1] = offset;
        cells[2] = list[i].bytes;
        cells[3] = list[i].text;
        if (row(content, cells, xxfv_range_make(list[i].offset, list[i].size, va)) == SIZE_MAX) {
            free(list);
            return XXFV_NO_MEMORY;
        }
    }
    if (count == MACHO_DISASM_LIMIT) xxfv_content_set_note(content, "first %u instructions (%s)", MACHO_DISASM_LIMIT, xxfv_disasm_mode_name(mode));
    else xxfv_content_set_note(content, "%s", xxfv_disasm_mode_name(mode));
    free(list);
    return XXFV_OK;
}

static xxfv_status fill_fat_header(macho_state *state, xxfv_content *content)
{
    xxfv_range none = xxfv_range_none();
    xxfv_content_field(content, "magic", state->fat64 ? "FAT_MAGIC_64" : "FAT_MAGIC", xxfv_range_make(0, 4, XXFV_NO_ADDRESS), "0x%08X",
                       state->fat64 ? 0xCAFEBABFu : 0xCAFEBABEu);
    xxfv_content_field(content, "nfat_arch", NULL, xxfv_range_make(4, 4, XXFV_NO_ADDRESS), "%u", (unsigned)state->nfat);
    xxfv_content_field(content, "Byte order", NULL, none, "%s", state->fat_le ? "little-endian (swapped)" : "big-endian");
    xxfv_content_field(content, "Mach-O slices", NULL, none, "%zu", state->image_count);
    return XXFV_OK;
}

static xxfv_status fill_archs(xxfv_document *document, macho_state *state, xxfv_content *content)
{
    static const char *const titles[] = {"#", "Architecture", "cputype", "CPU", "cpusubtype", "offset", "size", "align", "Status"};
    uint32_t i;
    if (!xxfv_content_columns(content, XXFV_VIEW_TABLE, 9, titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < state->arch_count; ++i) {
        const march *a = &state->archs[i];
        char number[16], cpu[16], sub[16], off[24], size[24], align[16];
        const char *cells[9];
        int64_t file = xxfv_document_size(document);
        snprintf(number, sizeof(number), "%u", (unsigned)i);
        snprintf(cpu, sizeof(cpu), "0x%08X", (unsigned)a->cputype);
        snprintf(sub, sizeof(sub), "0x%08X", (unsigned)a->cpusubtype);
        snprintf(off, sizeof(off), "0x%llX", (unsigned long long)a->offset);
        snprintf(size, sizeof(size), "0x%llX", (unsigned long long)a->size);
        snprintf(align, sizeof(align), "2^%u", (unsigned)a->align);
        cells[0] = number;
        cells[1] = arch_short(a->cputype, a->cpusubtype);
        cells[2] = cpu;
        cells[3] = cpu_name(a->cputype);
        cells[4] = sub;
        cells[5] = off;
        cells[6] = size;
        cells[7] = align;
        cells[8] = a->image >= 0 ? "Mach-O" : a->offset >= (uint64_t)file || a->size > (uint64_t)file - a->offset ? "outside the file" : "not a Mach-O";
        if (row(content, cells, a->offset < (uint64_t)file ? xxfv_range_make((int64_t)a->offset, a->size > (uint64_t)file - a->offset ? file - (int64_t)a->offset : (int64_t)a->size,
                                                                            XXFV_NO_ADDRESS)
                                                          : xxfv_range_none()) == SIZE_MAX)
            return XXFV_NO_MEMORY;
    }
    if (state->arch_count < state->nfat) xxfv_content_set_note(content, "%u of %u architectures", (unsigned)state->arch_count, (unsigned)state->nfat);
    return XXFV_OK;
}

static void image_fields(mimage *img, xxfv_content *content)
{
    xxfv_range none = xxfv_range_none();
    char flags[512];
    if (!img->valid) {
        xxfv_content_field(content, "Mach-O", "damaged", none, "the Mach header cannot be read");
        return;
    }
    header_flags_text(img->flags, flags, sizeof(flags));
    xxfv_content_field(content, "Format", NULL, none, "Mach-O %s %s-endian", img->is64 ? "64-bit" : "32-bit", img->big ? "big" : "little");
    xxfv_content_field(content, "CPU", cpu_name(img->cputype), none, "0x%08X", (unsigned)img->cputype);
    xxfv_content_field(content, "CPU subtype", NULL, none, "0x%08X", (unsigned)img->cpusubtype);
    xxfv_content_field(content, "File type", file_type_name(img->filetype), none, "%u", (unsigned)img->filetype);
    xxfv_content_field(content, "Flags", flags, none, "0x%08X", (unsigned)img->flags);
    xxfv_content_field(content, "Load commands", img->commands_cut ? "damaged: fewer are readable" : NULL, none, "%u", (unsigned)img->ncmds);
    xxfv_content_field(content, "Segments", NULL, none, "%u", (unsigned)img->segment_count);
    xxfv_content_field(content, "Sections", NULL, none, "%u", (unsigned)img->section_count);
    if (img->entry != XXFV_NO_ADDRESS) xxfv_content_field(content, "Entry point", img->has_main ? "LC_MAIN" : "thread state", none, "0x%llX", (unsigned long long)img->entry);
    if (img->has_uuid) {
        const uint8_t *u = img->uuid;
        xxfv_content_field(content, "UUID", NULL, none, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                           u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    }
    if (img->build_text[0]) xxfv_content_field(content, "Build version", NULL, none, "%s", img->build_text);
    if (img->version_text[0]) xxfv_content_field(content, "Minimum version", NULL, none, "%s", img->version_text);
    if (img->source_text[0]) xxfv_content_field(content, "Source version", NULL, none, "%s", img->source_text);
    xxfv_content_field(content, "Libraries", NULL, none, "%u", (unsigned)img->library_count);
    if (img->has_symtab) xxfv_content_field(content, "Symbols", NULL, none, "%u", (unsigned)img->nsyms);
    xxfv_content_field(content, "Code signature", NULL, none, "%s", img->code_signature.present ? "yes" : "no");
}

static xxfv_status macho_fill(xxfv_document *document, void *opaque, size_t id, xxfv_content *content)
{
    macho_state *state = (macho_state *)opaque;
    const xxfv_node *node = xxfv_node_get(document, id);
    mimage *img = node_image(state, node);
    switch (node->tag) {
        case P_FAT_HEADER: return fill_fat_header(state, content);
        case P_ARCHS: return fill_archs(document, state, content);
        case P_ARCH_RAW:
            content->view = XXFV_VIEW_HEX;
            content->range = node->range;
            xxfv_content_set_note(content, "this architecture is not a Mach-O slice");
            return XXFV_OK;
        default: break;
    }
    if (!img) return XXFV_NOT_FOUND;
    switch (node->tag) {
        case P_STRUCT: return fill_struct(document, img, node, content);
        case P_DAMAGED:
            content->view = XXFV_VIEW_TEXT;
            return xxfv_content_set_text(content, "The Mach header cannot be read: the file is damaged or truncated.\n") ? XXFV_OK : XXFV_NO_MEMORY;
        case P_ARCH: image_fields(img, content); return XXFV_OK;
        case P_HEX:
            content->view = XXFV_VIEW_HEX;
            content->range = node->range;
            return XXFV_OK;
        case P_DISASM:
            content->view = XXFV_VIEW_DISASM;
            content->range = node->range;
            return XXFV_OK;
        case P_DISASM_TABLE: return fill_disasm_table(document, img, node, content);
        case P_ENTRY: return XXFV_UNSUPPORTED;
        case P_COMMANDS: return fill_commands(document, img, content);
        case P_SEGMENTS: return fill_segments(img, content);
        case P_SEGMENT: {
            uint64_t i = KEY_ITEM(node->index);
            if (i >= img->segment_count) return XXFV_NOT_FOUND;
            return fill_sections(img, img->segments[i].first_section, img->segments[i].section_count, content);
        }
        case P_SECTIONS: return fill_sections(img, 0, img->section_count, content);
        case P_SECTION_RELOCS:
        case P_EXTREL:
        case P_LOCREL: return fill_relocations(document, img, node, content);
        case P_LIBRARIES: return fill_libraries(document, img, content);
        case P_REBASE: return fill_opcodes(document, img, node, 0, 0, content);
        case P_BIND:
        case P_WEAK_BIND: return fill_opcodes(document, img, node, 1, 0, content);
        case P_LAZY_BIND: return fill_opcodes(document, img, node, 1, 1, content);
        case P_EXPORT_TRIE: return fill_export_trie(document, img, node, content);
        case P_SYMBOLS: return fill_symbols(document, img, content);
        case P_STRING_TABLE: return fill_string_table(document, img, content);
        case P_INDIRECT: return fill_words(document, img, node, 1, content);
        case P_EXTREFS: return fill_words(document, img, node, 0, content);
        case P_TOC: return fill_toc(document, img, node, content);
        case P_MODULES: return fill_modules(document, img, node, content);
        case P_FUNCTIONS: return fill_functions(document, img, node, content);
        case P_DATA_IN_CODE: return fill_data_in_code(document, img, node, content);
        case P_CODE_SIGNATURE: return fill_code_signature(document, img, node, content);
        case P_BLOB_TEXT: return fill_blob_text(document, img, node, content);
        case P_CHAINED_IMPORTS: return fill_chained_imports(document, img, node, content);
        case P_EXCEPTIONS: return fill_exceptions(document, state, img, content);
        case P_OVERLAY:
            xxfv_content_field(content, "Offset", NULL, node->range, "0x%llX", (unsigned long long)node->range.offset);
            xxfv_content_field(content, "Size", NULL, node->range, "0x%llX (%lld)", (unsigned long long)node->range.size, (long long)node->range.size);
            xxfv_content_field(content, "Entropy", NULL, node->range, "%.5f", xxfv_entropy(document, node->range.offset, node->range.size));
            return XXFV_OK;
        default: return XXFV_UNSUPPORTED;
    }
}

static void macho_overview(xxfv_document *document, void *opaque, xxfv_content *content)
{
    macho_state *state = (macho_state *)opaque;
    xxfv_range none = xxfv_range_none();
    size_t i;
    (void)document;
    if (!state) return;
    if (state->fat) {
        xxfv_content_field(content, "Format", NULL, none, "Universal (fat%s) Mach-O, %u architectures", state->fat64 ? "64" : "", (unsigned)state->nfat);
        xxfv_content_field(content, "Architectures", NULL, none, "%u", (unsigned)state->nfat);
        for (i = 0; i < state->arch_count; ++i) {
            char name[32];
            const march *a = &state->archs[i];
            snprintf(name, sizeof(name), "Slice %zu", i);
            xxfv_content_field(content, name, a->image >= 0 ? "Mach-O" : "not a Mach-O", xxfv_range_make((int64_t)a->offset, (int64_t)a->size, XXFV_NO_ADDRESS),
                               "%s offset 0x%llX size 0x%llX", arch_short(a->cputype, a->cpusubtype), (unsigned long long)a->offset, (unsigned long long)a->size);
        }
        if (state->image_count) xxfv_content_field(content, "Generic pages", NULL, none, "show slice %s", arch_short(state->images[0].cputype, state->images[0].cpusubtype));
        return;
    }
    if (state->image_count) image_fields(&state->images[0], content);
}

const xxfv_provider xxfv_provider_macho = {XXFV_PROVIDER_ABI, "macho", "Mach-O", macho_detect, macho_create_reader, macho_free_reader,
                                           macho_open,        macho_close, macho_build, macho_expand, macho_fill,     macho_overview};
