/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* xxformatviewer: the shared model of the CX*Viewer executable viewers
 * (CXPEViewer, CXELFViewer, CXMachOViewer, CXMSDOSViewer, CXNEViewer,
 * CXLEViewer, CXLXViewer).
 *
 * A document is one opened file: an xxfclib device and reader, and a tree of
 * nodes. Every node has a view kind (fields, table, text, hex range,
 * disassembly range, DataStructs structure, ...) and belongs to a provider,
 * which fills the node's content on request. Format providers (src/providers/
 * <name>/) add the pages of one format; the generic provider adds the pages
 * every file gets (overview, memory map, imports, exports, resources,
 * symbols, strings, entropy, hashes, hex, disassembly, structures).
 * docs/PROVIDERS.md tells how to write a provider.
 *
 * No UI code here: xxfv_console.h is the shared console driver, xxfv_shell.h
 * the shared GUI/TUI window. */
#ifndef XXFORMATVIEWER_H
#define XXFORMATVIEWER_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <xxfclib/formats/xx_format.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XXFORMATVIEWER_VERSION "0.1.0"

typedef enum xxfv_status {
    XXFV_OK = 0,
    XXFV_INPUT_ERROR, /* missing, unreadable or unrecognized input */
    XXFV_NO_MEMORY,
    XXFV_NOT_FOUND,   /* no such node / structure / range */
    XXFV_INVALID,     /* bad argument */
    XXFV_UNSUPPORTED  /* the node or format has no such data */
} xxfv_status;
const char *xxfv_status_name(xxfv_status status);

/* ------------------------------------------------------------------ text */

/* Growable UTF-8 text with checked allocations. */
typedef struct xxfv_text {
    char *data;
    size_t size, capacity;
    int failed; /* an allocation failed; data holds what fit */
} xxfv_text;
void xxfv_text_init(xxfv_text *text);
void xxfv_text_free(xxfv_text *text);
int xxfv_text_append(xxfv_text *text, const char *bytes, size_t size);
int xxfv_text_puts(xxfv_text *text, const char *string);
int xxfv_text_printf(xxfv_text *text, const char *format, ...);
int xxfv_text_vprintf(xxfv_text *text, const char *format, va_list args);
/* JSON string literal (quotes, escapes; invalid UTF-8 bytes as \u00NN). */
int xxfv_text_json(xxfv_text *text, const char *string);
/* Takes the buffer (never NULL unless allocation failed); text is reset. */
char *xxfv_text_take(xxfv_text *text);

/* ---------------------------------------------------------------- ranges */

#define XXFV_NO_OFFSET ((int64_t)-1)
#define XXFV_NO_ADDRESS UINT64_MAX

/* A part of the file: offset/size in the file (-1 unknown), the virtual
 * address it is mapped at (XXFV_NO_ADDRESS when not mapped). */
typedef struct xxfv_range {
    int64_t offset;
    int64_t size;
    uint64_t address;
} xxfv_range;
xxfv_range xxfv_range_none(void);
xxfv_range xxfv_range_make(int64_t offset, int64_t size, uint64_t address);
int xxfv_range_has_bytes(const xxfv_range *range);

/* ----------------------------------------------------------------- nodes */

/* What the right side of the viewer shows for a node. */
typedef enum xxfv_view {
    XXFV_VIEW_GROUP = 0,   /* a folder: content lists its children */
    XXFV_VIEW_FIELDS,      /* name / value / comment rows */
    XXFV_VIEW_TABLE,       /* any table; rows may carry a range */
    XXFV_VIEW_TEXT,        /* UTF-8 text (manifest, notes) */
    XXFV_VIEW_HEX,         /* the content range as a hex view */
    XXFV_VIEW_DISASM,      /* instructions from the content range */
    XXFV_VIEW_STRUCT,      /* one DataStructs structure: nine-column field table */
    XXFV_VIEW_IMPORTS,     /* table; the GUI uses the imports widget */
    XXFV_VIEW_EXPORTS,     /* table; the GUI uses the exports widget */
    XXFV_VIEW_RESOURCES,   /* table; the GUI uses the resources widget */
    XXFV_VIEW_SYMBOLS,     /* table; the GUI uses the symbols widget */
    XXFV_VIEW_STRINGS,     /* table; the GUI uses the strings widget */
    XXFV_VIEW_ENTROPY,     /* table; the GUI uses the entropy widget */
    XXFV_VIEW_HASHES,      /* table; the GUI uses the hash widget */
    XXFV_VIEW_MEMORY_MAP,  /* table; the GUI uses the memory map widget */
    XXFV_VIEW_COUNT
} xxfv_view;
const char *xxfv_view_name(xxfv_view view);

/* Node flags. */
#define XXFV_NODE_LAZY 0x0001u     /* children are added by provider->expand on demand */
#define XXFV_NODE_EXPANDED 0x0002u /* expand ran */
#define XXFV_NODE_WARNING 0x0004u  /* the page reports a problem (colored in the tree) */
#define XXFV_NODE_ERROR 0x0008u    /* the page could not be read */

#define XXFV_NO_NODE ((size_t)-1)
#define XXFV_ROOT ((size_t)0) /* the invisible root; its children are the top pages */

typedef struct xxfv_provider xxfv_provider;
typedef struct xxfv_document xxfv_document;

typedef struct xxfv_node {
    size_t id, parent;
    size_t first_child, last_child, next_sibling, child_count;
    char *title;                  /* unique among its siblings; '/' replaced by '|' */
    xxfv_view view;
    const xxfv_provider *provider;
    uint32_t tag;                 /* provider page kind */
    uint64_t index;               /* provider item index */
    xxfv_range range;             /* the bytes the page shows (extract, Go to hex) */
    unsigned flags;
} xxfv_node;

/* -------------------------------------------------------------- contents */

/* The filled content of a node. FIELDS uses the columns Field/Value/Comment;
 * STRUCT the nine DataStructs columns (see XXFV_STRUCT_COLUMNS); other
 * tables choose their own. Every row may carry a range (navigation, extract).
 * HEX and DISASM show `range`; text views `text`. `note` is a one-line remark
 * shown with the content (e.g. "first 10000 of 34567 rows"). */
typedef struct xxfv_content {
    xxfv_view view;
    size_t columns;
    char **titles;               /* columns */
    size_t rows, row_capacity;
    char **cells;                /* rows * columns, never NULL cells once added */
    xxfv_range *row_ranges;      /* rows */
    uint32_t *row_properties;    /* rows; STRUCT: xx_data_struct_record_property_t */
    char *text;                  /* TEXT */
    xxfv_range range;            /* HEX, DISASM (address = start address) */
    char *note;
    int failed;                  /* an allocation failed */
} xxfv_content;

#define XXFV_STRUCT_COLUMNS 9 /* Name Type RelOffset Offset Size Role Raw Value Comment */
#define XXFV_FIELDS_COLUMNS 3 /* Field Value Comment */

void xxfv_content_init(xxfv_content *content);
void xxfv_content_free(xxfv_content *content);
/* Sets the view and its column titles (copies them). */
int xxfv_content_columns(xxfv_content *content, xxfv_view view, size_t columns, const char *const *titles);
/* Adds a row of `columns` cells (NULL cells become ""); returns its index or SIZE_MAX. */
size_t xxfv_content_row(xxfv_content *content, const char *const *cells, xxfv_range range);
/* FIELDS helpers: a field row with a printf value (comment may be NULL). */
size_t xxfv_content_field(xxfv_content *content, const char *name, const char *comment, xxfv_range range, const char *value_format, ...);
int xxfv_content_set_text(xxfv_content *content, const char *text);
int xxfv_content_set_note(xxfv_content *content, const char *format, ...);
const char *xxfv_content_cell(const xxfv_content *content, size_t row, size_t column);

/* ------------------------------------------------------------- providers */

#define XXFV_PROVIDER_ABI 1

/* A provider: one format (pe, elf, ...) or the generic pages. Every callback
 * but detect is optional. State is the provider's private document state
 * (xxfv_document_provider_state). See docs/PROVIDERS.md. */
struct xxfv_provider {
    uint32_t abi;          /* XXFV_PROVIDER_ABI */
    const char *name;      /* short id: "pe", "elf", ... ("generic" is reserved) */
    const char *title;     /* "PE", "ELF", ... */
    /* 0: not this format; higher wins (100 = certain). Reads the device only. */
    int (*detect)(xxfv_document *document);
    /* Optional own xxfclib reader for the document (NULL: the generic reader
     * for the detected file type). handle_base_info is called by the caller. */
    Abstractformat *(*create_reader)(xxfv_document *document);
    void (*free_reader)(Abstractformat *reader);
    /* Opens the provider's state after the reader is created. */
    xxfv_status (*open)(xxfv_document *document, void **state);
    void (*close)(void *state);
    /* Adds the provider's pages below `parent` (the root). */
    xxfv_status (*build_tree)(xxfv_document *document, void *state, size_t parent);
    /* Adds the children of a XXFV_NODE_LAZY node. */
    xxfv_status (*expand)(xxfv_document *document, void *state, size_t node);
    /* Fills a node's content. */
    xxfv_status (*fill)(xxfv_document *document, void *state, size_t node, xxfv_content *content);
    /* Adds provider rows to the Overview page (format, entry point, ...). */
    void (*overview)(xxfv_document *document, void *state, xxfv_content *content);
};

/* The registry: the format providers of src/providers/providers.inc, in that
 * order, then the generic provider. */
size_t xxfv_provider_count(void);
const xxfv_provider *xxfv_provider_at(size_t index);
const xxfv_provider *xxfv_provider_find(const char *name);
const xxfv_provider *xxfv_provider_generic(void);

/* ------------------------------------------------------------- documents */

typedef struct xxfv_open_options {
    /* Provider of the program ("pe" for CXPEViewer); NULL: best detected. */
    const char *primary;
    /* Strings page: minimum length (0: 5) and record cap (0: 50000). */
    unsigned string_minimum;
    size_t string_limit;
} xxfv_open_options;

/* Registers the xxdatastructs script host (once per process; harmless twice). */
void xxfv_initialize(void);
void xxfv_shutdown(void);

xxfv_status xxfv_document_open(const char *path, const xxfv_open_options *options, xxfv_document **out, char *error, size_t error_size);
void xxfv_document_close(xxfv_document *document);

const char *xxfv_document_path(const xxfv_document *document);
xx_io_device *xxfv_document_device(const xxfv_document *document);
int64_t xxfv_document_size(const xxfv_document *document);
xx_file_type_t xxfv_document_file_type(const xxfv_document *document);
const char *xxfv_document_type_name(const xxfv_document *document);
/* The reader (NULL when xxfclib has none for the file type). */
Abstractformat *xxfv_document_reader(const xxfv_document *document);
/* The format provider that won detection (NULL: generic pages only). */
const xxfv_provider *xxfv_document_format_provider(const xxfv_document *document);
/* 1 when the format provider is the requested primary one (or none was asked). */
int xxfv_document_is_primary(const xxfv_document *document);
/* "not a PE file (detected as ELF64); generic pages only", or "". */
const char *xxfv_document_primary_note(const xxfv_document *document);
void *xxfv_document_provider_state(const xxfv_document *document, const xxfv_provider *provider);

/* Architecture for disassembly (provider may set it in open). */
xx_arch_t xxfv_document_arch(const xxfv_document *document);
void xxfv_document_set_arch(xxfv_document *document, xx_arch_t arch);
/* Entry point address (XXFV_NO_ADDRESS when none). */
uint64_t xxfv_document_entry(const xxfv_document *document);
void xxfv_document_set_entry(xxfv_document *document, uint64_t address);
/* The reader's memory map (NULL without one). */
const xx_memory_map *xxfv_document_memory_map(xxfv_document *document);
int64_t xxfv_document_address_to_offset(xxfv_document *document, uint64_t address);
uint64_t xxfv_document_offset_to_address(xxfv_document *document, int64_t offset);

/* Nodes. Node pointers stay valid until the next node is added (expand). */
size_t xxfv_node_count(const xxfv_document *document);
const xxfv_node *xxfv_node_get(const xxfv_document *document, size_t id);
/* Children (lazy nodes are expanded first). */
size_t xxfv_node_children(xxfv_document *document, size_t id);
size_t xxfv_node_child(xxfv_document *document, size_t id, size_t index);
int xxfv_node_has_children(const xxfv_document *document, size_t id);
xxfv_status xxfv_node_expand(xxfv_document *document, size_t id);
/* "Sections/.text/Header" (titles joined by '/'). */
char *xxfv_node_path(const xxfv_document *document, size_t id);
/* Node by path (case-insensitive titles; "#N" = node id N); XXFV_NO_NODE. */
size_t xxfv_node_find(xxfv_document *document, const char *path);
/* Fills the node's content (the caller frees it). */
xxfv_status xxfv_node_fill(xxfv_document *document, size_t id, xxfv_content *content);
/* Writes the node's range (or one row range) to path. */
xxfv_status xxfv_node_extract(xxfv_document *document, size_t id, const char *path, char *error, size_t error_size);

/* Provider side: adds a node below parent; returns its id or XXFV_NO_NODE. */
size_t xxfv_node_add(xxfv_document *document, size_t parent, const char *title, xxfv_view view, const xxfv_provider *provider, uint32_t tag, uint64_t index,
                     xxfv_range range);
void xxfv_node_set_flags(xxfv_document *document, size_t id, unsigned flags);

/* ------------------------------------------------------- shared helpers */

/* Bytes of the file; 0 on a short read. */
int xxfv_read(xxfv_document *document, int64_t offset, void *buffer, size_t size);
/* Writes `size` bytes from offset to path. */
xxfv_status xxfv_write_range(xxfv_document *document, int64_t offset, int64_t size, const char *path, char *error, size_t error_size);
/* Hex dump lines "OFFSET  HH HH ...  ascii" (at most limit bytes). */
xxfv_status xxfv_hex_dump(xxfv_document *document, int64_t offset, int64_t size, int64_t limit, xxfv_text *out);

/* Disassembly of the file bytes [offset, offset + size): at most `limit`
 * instructions. One record per instruction; strings are owned. */
typedef struct xxfv_instruction {
    int64_t offset;
    uint64_t address;
    unsigned size;
    char bytes[64];
    char text[160];
} xxfv_instruction;
/* Modes for an arch: names usable in xxfv_disassemble (x86-16, x86-32, x86-64,
 * arm32, thumb, arm64). The mode of the document's arch is returned by
 * xxfv_disasm_default_mode. Unsupported architectures return mode_count;
 * xxfv_disassemble reports XXFV_UNSUPPORTED for that sentinel. */
size_t xxfv_disasm_mode_count(void);
const char *xxfv_disasm_mode_name(size_t mode);
size_t xxfv_disasm_default_mode(const xxfv_document *document);
xxfv_status xxfv_disassemble(xxfv_document *document, size_t mode, int64_t offset, int64_t size, size_t limit, xxfv_instruction **out, size_t *count);

/* DataStructs: the structures xxdatastructs reports for the document's
 * reader, tables expanded into single entries (loaded once). */
typedef struct xxfv_struct {
    xx_data_struct data;  /* count 1 once expanded */
    const char *name;     /* the structure name (owned by the document) */
    size_t occurrence;    /* index among structures of the same name */
} xxfv_struct;
size_t xxfv_struct_count(xxfv_document *document);
const xxfv_struct *xxfv_struct_at(xxfv_document *document, size_t index);
/* The n-th structure with this DataStructs id (or name when id is 0). */
size_t xxfv_struct_find(xxfv_document *document, uint32_t id, const char *name, size_t occurrence);
/* Nine-column STRUCT content of one structure (raw-data: hex rows). */
xxfv_status xxfv_struct_fill(xxfv_document *document, size_t index, xxfv_content *content);
/* Last DataStructs error ("" none). */
const char *xxfv_struct_error(xxfv_document *document);

/* Generic records (cached on first use; counts capped by the widget limits). */
typedef struct xxfv_records {
    xx_import_record *imports;
    size_t import_count;
    xx_export_record *exports;
    size_t export_count;
    xx_resource_record *resources;
    size_t resource_count;
    xx_symbol_record *symbols;
    size_t symbol_count;
} xxfv_records;
/* kind: XXFV_VIEW_IMPORTS / EXPORTS / RESOURCES / SYMBOLS. */
const xxfv_records *xxfv_document_records(xxfv_document *document, xxfv_view kind);
uint64_t xxfv_document_record_total(xxfv_document *document, xxfv_view kind);

typedef struct xxfv_string {
    uint64_t offset, byte_size, characters;
    const char *encoding; /* "A", "U8", "U", "UB" */
    char *text;
} xxfv_string;
xxfv_status xxfv_document_strings(xxfv_document *document, const xxfv_string **strings, size_t *count, uint64_t *total);

/* Demangled form of a symbol name, or NULL when it is not mangled. free(). */
char *xxfv_demangle(const char *name);

/* Hash rows: algorithm and lowercase hex value of the whole file. */
typedef struct xxfv_hash {
    const char *algorithm;
    char value[129];
} xxfv_hash;
xxfv_status xxfv_document_hashes(xxfv_document *document, const xxfv_hash **hashes, size_t *count);

/* Entropy of [offset, offset + size) (0..8). */
double xxfv_entropy(xxfv_document *document, int64_t offset, int64_t size);

/* Number parsing: decimal or 0x-hex; 1 on success. */
int xxfv_parse_u64(const char *text, uint64_t *value);

/* ----------------------------------------------------------------- apps */

/* A CX*Viewer program: thin, it names itself and its primary provider. */
typedef struct xxfv_app {
    const char *name;        /* "CXPEViewer" */
    const char *program;     /* console program name "cxpeviewer" */
    const char *version;
    const char *description; /* one line: "PE (Windows executable) viewer" */
    const char *primary;     /* provider name: "pe" */
    const char *about;       /* extra About lines (may be NULL) */
} xxfv_app;

#ifdef __cplusplus
}
#endif
#endif
