/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The shared GUI/TUI window (see xxfv_shell.h). One xxfv_document; the tree
 * is a lazy xxwidgets tree source over the document's nodes (tree id = node
 * id + 1). The right side shows the selected page: a table (recreated when
 * the column titles change, xxwidgets tables have fixed columns), the
 * DataStructs structure table, a code view (text, hex dumps and disassembly
 * in a narrow terminal) or one of the xxwidgets components: the hex browser
 * (hex pages), the disassembly browser (disassembly pages), the memory map
 * view and the entropy view. Components are created for their page and
 * destroyed when another page is shown; they need at least 96x20 cells, a
 * smaller right side falls back to the code view or a table. Actions run from a pending queue after the event callback
 * returns, because widgets cannot be destroyed inside a callback. */
#include "xxformatviewer/xxfv_shell.h"
#include "xxformatviewer/xxfv_console.h"

#include <xxwidgets/xxwidgets_codeview.h>
#include <xxwidgets/xxwidgets_data_struct_table.h>
#include <xxwidgets/xxwidgets_disasm.h>
#include <xxwidgets/xxwidgets_entropy.h>
#include <xxwidgets/xxwidgets_forms.h>
#include <xxwidgets/xxwidgets_hexview_browser.h>
#include <xxwidgets/xxwidgets_memory_map.h>
#include <xxwidgets/xxwidgets_recent_files.h>

#include <xxfclib/formats/xx_memory_map.h>

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define UI_MIN_WIDTH 90
#define UI_MIN_HEIGHT 24
#define UI_TREE_TEXT 256
#define UI_HEX_MIN_WIDTH 96
#define UI_HEX_MIN_HEIGHT 20
#define UI_HEX_TEXT_LIMIT 65536
#define UI_DISASM_LIMIT 2000
#define UI_DISASM_PAGE 256 /* instructions per disassembly browser page */
#define UI_ENTROPY_SAMPLES 256
#define UI_ENTROPY_REGIONS 1024
#define UI_RECENT_LIMIT 16
#define UI_FIND_PAGES 5000

enum {
    ACT_NONE = 0,
    ACT_OPEN = 1,
    ACT_RECENT,
    ACT_LOAD,
    ACT_RELOAD,
    ACT_SAVE,
    ACT_QUIT,
    ACT_COPY,
    ACT_FIND,
    ACT_FIND_NEXT,
    ACT_GO_HEX,
    ACT_GO_DISASM,
    ACT_PAGE,
    ACT_ABOUT,
    ACT_SELECT,
    ACT_ROW
};

typedef enum shown_kind { SHOW_NONE = 0, SHOW_TABLE, SHOW_STRUCT, SHOW_CODE, SHOW_HEX, SHOW_DISASM, SHOW_MEMORY_MAP, SHOW_ENTROPY, SHOW_COUNT } shown_kind;

/* The disassembly browser's loader state: one page of instructions; the
 * records point into `list` until the next load. */
typedef struct ui_disasm_state {
    xxfv_document *document;
    xxfv_instruction *list;
    xxwidgets_disasm_record records[UI_DISASM_PAGE];
    const char *modes[16];
    char db_bytes[4], db_text[16];
} ui_disasm_state;

typedef struct ui_state {
    const xxfv_app *info;
    xxwidgets_app *app;
    xxwidgets_backend backend;
    xxwidgets_widget *window, *path, *open, *recent_button, *load, *tree, *splitter, *title, *status;
    xxwidgets_widget *go_hex, *go_disasm, *page, *save, *copy, *find, *find_next;
    xxwidgets_widget *table, *struct_table, *code;
    xxwidgets_hexview_browser *hex;
    xxwidgets_disasm_browser *disasm;
    xxwidgets_memory_map *memory_map;
    xxwidgets_entropy *entropy;
    ui_disasm_state disasm_state;
    char **table_titles;
    size_t table_columns;
    xxwidgets_recent_files *recent;
    xxfv_document *document;
    xxfv_content content;      /* the shown page */
    int has_content;
    size_t node;               /* shown page, XXFV_NO_NODE none */
    shown_kind shown;
    xxfv_range shown_range;    /* HEX/CODE: what the right side shows */
    int running, pending, smoke, left;
    char *pending_path;
    char *item_text;
    size_t item_capacity;
} ui_state;

/* ---------------------------------------------------------------- helpers */

static void set_status(ui_state *ui, const char *format, ...)
{
    char text[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    if (ui->status) (void)xxwidgets_widget_set_text(ui->status, text);
}

static char *copy_string(const char *text)
{
    size_t size = strlen(text) + 1;
    char *copy = (char *)malloc(size);
    if (copy) memcpy(copy, text, size);
    return copy;
}

static char *control_text(xxwidgets_widget *widget)
{
    size_t size = 0;
    xxwidgets_status result = xxwidgets_widget_get_text(widget, NULL, 0, &size);
    char *text;
    if (result != XXWIDGETS_OK && result != XXWIDGETS_BUFFER_TOO_SMALL) return NULL;
    text = (char *)malloc(size ? size : 1);
    if (text && xxwidgets_widget_get_text(widget, text, size ? size : 1, NULL) != XXWIDGETS_OK) {
        free(text);
        text = NULL;
    }
    return text;
}

static int contains_text(const char *haystack, const char *needle)
{
    size_t n = strlen(needle), i, j;
    if (!haystack) return 0;
    for (i = 0; haystack[i]; ++i) {
        for (j = 0; j < n && haystack[i + j] && tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j]); ++j) {
        }
        if (j == n) return 1;
    }
    return 0;
}

/* ----------------------------------------------------------- recent files */

static int recent_path(const ui_state *ui, char *out, size_t size)
{
#ifdef _WIN32
    const char *base = getenv("APPDATA");
    if (!base || !*base) return 0;
    return snprintf(out, size, "%s\\%s\\recent.txt", base, ui->info->name) < (int)size;
#else
    const char *base = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    if (base && *base) return snprintf(out, size, "%s/%s/recent.txt", base, ui->info->name) < (int)size;
    if (!home || !*home) return 0;
    return snprintf(out, size, "%s/.config/%s/recent.txt", home, ui->info->name) < (int)size;
#endif
}

static FILE *open_utf8(const char *path, const char *mode)
{
#ifdef _WIN32
    wchar_t wide[4096], wmode[8];
    size_t i;
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, 4096)) return NULL;
    for (i = 0; mode[i] && i < 7; ++i) wmode[i] = (wchar_t)mode[i];
    wmode[i] = 0;
    return _wfopen(wide, wmode);
#else
    return fopen(path, mode);
#endif
}

static void recent_load(ui_state *ui)
{
    char path[4096], line[4096];
    const char *paths[UI_RECENT_LIMIT];
    char *copies[UI_RECENT_LIMIT];
    size_t count = 0, i;
    FILE *in;
    if (ui->smoke || !recent_path(ui, path, sizeof(path)) || !(in = open_utf8(path, "rb"))) return;
    while (count < UI_RECENT_LIMIT && fgets(line, sizeof(line), in)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (!n || !(copies[count] = copy_string(line))) continue;
        paths[count] = copies[count];
        ++count;
    }
    fclose(in);
    /* the file lists the most recent first; set_all keeps that order */
    (void)xxwidgets_recent_files_set_all(ui->recent, paths, count);
    for (i = 0; i < count; ++i) free(copies[i]);
}

static void recent_save(ui_state *ui)
{
    char path[4096];
    size_t i, n;
    FILE *out;
    if (ui->smoke || !recent_path(ui, path, sizeof(path))) return;
    {
        /* the program's folder */
        char folder[4096];
        char *slash;
        snprintf(folder, sizeof(folder), "%s", path);
        slash = strrchr(folder, '\\');
        if (!slash) slash = strrchr(folder, '/');
        if (slash) {
            *slash = 0;
#ifdef _WIN32
            {
                wchar_t wide[4096];
                if (MultiByteToWideChar(CP_UTF8, 0, folder, -1, wide, 4096)) (void)CreateDirectoryW(wide, NULL);
            }
#else
            (void)mkdir(folder, 0700);
#endif
        }
    }
    if (!(out = open_utf8(path, "wb"))) return;
    n = xxwidgets_recent_files_count(ui->recent);
    for (i = 0; i < n; ++i) fprintf(out, "%s\n", xxwidgets_recent_files_get(ui->recent, i));
    fclose(out);
}

/* ------------------------------------------------------------------- tree */

static int ensure_items(ui_state *ui, size_t capacity)
{
    char *grown;
    if (capacity <= ui->item_capacity) return 1;
    grown = (char *)realloc(ui->item_text, capacity * UI_TREE_TEXT);
    if (!grown) return 0;
    ui->item_text = grown;
    ui->item_capacity = capacity;
    return 1;
}

static const xxwidgets_tree_color k_plain = {UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX};
static const xxwidgets_tree_color k_warning = {0xB05A00u, UINT32_MAX, 0xFFB347u, UINT32_MAX};
static const xxwidgets_tree_color k_error = {0xC00000u, UINT32_MAX, 0xFF6B6Bu, UINT32_MAX};

static size_t tree_children(void *user, uint64_t parent, size_t offset, xxwidgets_tree_item *items, size_t capacity, size_t *total)
{
    ui_state *ui = (ui_state *)user;
    size_t id = parent ? (size_t)(parent - 1) : XXFV_ROOT, count, written = 0, child;
    *total = 0;
    if (!ui->document || id >= xxfv_node_count(ui->document)) return 0;
    if (!ensure_items(ui, capacity ? capacity : 1)) return SIZE_MAX;
    count = xxfv_node_children(ui->document, id);
    *total = count;
    child = xxfv_node_child(ui->document, id, offset);
    while (child != XXFV_NO_NODE && written < capacity) {
        const xxfv_node *node = xxfv_node_get(ui->document, child);
        char *text = ui->item_text + written * UI_TREE_TEXT;
        snprintf(text, UI_TREE_TEXT, "%s", node->title);
        items[written].id = (uint64_t)child + 1;
        items[written].text = text;
        items[written].has_children = xxfv_node_has_children(ui->document, child);
        items[written].color = (node->flags & XXFV_NODE_ERROR) ? k_error : (node->flags & XXFV_NODE_WARNING) ? k_warning : k_plain;
        ++written;
        child = node->next_sibling;
    }
    return written;
}

/* Selects a node in the tree (its ancestors expanded). */
static void select_tree_node(ui_state *ui, size_t id)
{
    uint64_t path[128];
    size_t chain[128], depth = 0, count = 0;
    while (id != XXFV_ROOT && id != XXFV_NO_NODE && depth < 128) {
        chain[depth++] = id;
        id = xxfv_node_get(ui->document, id)->parent;
    }
    while (depth) path[count++] = (uint64_t)chain[--depth] + 1;
    if (count) (void)xxwidgets_treeview_source_select(ui->tree, path, count);
}

/* ------------------------------------------------------------- right side */

static void layout(ui_state *ui);

static void destroy_hex(ui_state *ui)
{
    if (ui->hex) (void)xxwidgets_hexview_browser_destroy(ui->hex);
    ui->hex = NULL;
}

static void destroy_disasm(ui_state *ui)
{
    if (ui->disasm) (void)xxwidgets_disasm_browser_destroy(ui->disasm);
    ui->disasm = NULL;
    free(ui->disasm_state.list);
    ui->disasm_state.list = NULL;
}

static void destroy_memory_map(ui_state *ui)
{
    if (ui->memory_map) (void)xxwidgets_memory_map_destroy(ui->memory_map);
    ui->memory_map = NULL;
}

static void destroy_entropy(ui_state *ui)
{
    if (ui->entropy) (void)xxwidgets_entropy_destroy(ui->entropy);
    ui->entropy = NULL;
}

static void destroy_components(ui_state *ui)
{
    destroy_hex(ui);
    destroy_disasm(ui);
    destroy_memory_map(ui);
    destroy_entropy(ui);
}

static void show_only(ui_state *ui, shown_kind kind)
{
    if (kind != SHOW_HEX) destroy_hex(ui);
    if (kind != SHOW_DISASM) destroy_disasm(ui);
    if (kind != SHOW_MEMORY_MAP) destroy_memory_map(ui);
    if (kind != SHOW_ENTROPY) destroy_entropy(ui);
    if (ui->table) (void)xxwidgets_widget_set_visible(ui->table, kind == SHOW_TABLE);
    if (ui->struct_table) (void)xxwidgets_widget_set_visible(ui->struct_table, kind == SHOW_STRUCT);
    if (ui->code) (void)xxwidgets_widget_set_visible(ui->code, kind == SHOW_CODE);
    ui->shown = kind;
}

static void free_table_titles(ui_state *ui)
{
    size_t i;
    for (i = 0; i < ui->table_columns; ++i) free(ui->table_titles[i]);
    free(ui->table_titles);
    ui->table_titles = NULL;
    ui->table_columns = 0;
}

/* The table with these titles (recreated when they differ). */
static int ensure_table(ui_state *ui, const xxfv_content *content)
{
    size_t i;
    int same = ui->table && ui->table_columns == content->columns;
    for (i = 0; same && i < content->columns; ++i) same = !strcmp(ui->table_titles[i], content->titles[i]);
    if (same) return 1;
    if (ui->table) (void)xxwidgets_widget_destroy(ui->table);
    ui->table = NULL;
    free_table_titles(ui);
    if (!content->columns || content->columns > XXWIDGETS_TABLE_MAX_COLUMNS) return 0;
    ui->table_titles = (char **)calloc(content->columns, sizeof(char *));
    if (!ui->table_titles) return 0;
    ui->table_columns = content->columns;
    for (i = 0; i < content->columns; ++i)
        if (!(ui->table_titles[i] = copy_string(content->titles[i]))) return 0;
    if (xxwidgets_table_create(ui->window, (xxwidgets_rect){1, 1, 20, 5}, (const char *const *)content->titles, content->columns, &ui->table) != XXWIDGETS_OK) {
        ui->table = NULL;
        return 0;
    }
    layout(ui);
    return 1;
}

static int show_table(ui_state *ui, const xxfv_content *content)
{
    xxwidgets_status status;
    if (!ensure_table(ui, content)) {
        set_status(ui, "Cannot create a table of %zu columns", content->columns);
        return 0;
    }
    status = xxwidgets_table_set_rows(ui->table, (const char *const *)content->cells, content->rows);
    if (status != XXWIDGETS_OK) {
        set_status(ui, "Cannot show the table: %s", xxwidgets_status_string(status));
        return 0;
    }
    show_only(ui, SHOW_TABLE);
    return 1;
}

static int64_t parse_hex_cell(const char *text)
{
    uint64_t value;
    return xxfv_parse_u64(text, &value) ? (int64_t)value : -1;
}

static int show_struct(ui_state *ui, const xxfv_content *content)
{
    xxwidgets_data_struct_field *fields;
    size_t row;
    xxwidgets_status status;
    if (!ui->struct_table) return show_table(ui, content);
    fields = (xxwidgets_data_struct_field *)calloc(content->rows ? content->rows : 1, sizeof(*fields));
    if (!fields) return 0;
    for (row = 0; row < content->rows; ++row) {
        fields[row].name = xxfv_content_cell(content, row, 0);
        fields[row].type = xxfv_content_cell(content, row, 1);
        fields[row].relative_offset = parse_hex_cell(xxfv_content_cell(content, row, 2));
        fields[row].file_offset = content->row_ranges[row].offset;
        fields[row].size = content->row_ranges[row].size;
        fields[row].property = content->row_properties[row];
        fields[row].raw = xxfv_content_cell(content, row, 6);
        fields[row].value = xxfv_content_cell(content, row, 7);
        fields[row].comment = xxfv_content_cell(content, row, 8);
    }
    status = content->rows ? xxwidgets_data_struct_table_set_fields(ui->struct_table, fields, content->rows) : xxwidgets_data_struct_table_clear(ui->struct_table);
    free(fields);
    if (status != XXWIDGETS_OK) return show_table(ui, content);
    show_only(ui, SHOW_STRUCT);
    return 1;
}

static int show_code(ui_state *ui, const char *text)
{
    xxwidgets_status status = xxwidgets_codeview_set_text(ui->code, text ? text : "");
    if (status != XXWIDGETS_OK) {
        (void)xxwidgets_codeview_set_text(ui->code, "The text cannot be shown here (over 8 MiB or not valid UTF-8); use Save.\n");
        set_status(ui, "Text view: %s", xxwidgets_status_string(status));
    }
    show_only(ui, SHOW_CODE);
    return status == XXWIDGETS_OK;
}

/* Right-pane bounds (also used for the hex browser). */
static xxwidgets_rect view_rect(ui_state *ui)
{
    xxwidgets_rect b, r;
    int x;
    if (xxwidgets_widget_get_rect(ui->window, &b) != XXWIDGETS_OK) b = (xxwidgets_rect){0, 0, 150, 44};
    if (b.width < UI_MIN_WIDTH) b.width = UI_MIN_WIDTH;
    if (b.height < UI_MIN_HEIGHT) b.height = UI_MIN_HEIGHT;
    x = ui->left + 2;
    r.x = x;
    r.y = 5;
    r.width = b.width - 1 - x;
    r.height = b.height - 5 - 2;
    return r;
}

static int show_hex(ui_state *ui, xxfv_range range)
{
    xxwidgets_rect r = view_rect(ui);
    ui->shown_range = range;
    if (!xxfv_range_has_bytes(&range)) {
        show_code(ui, "(no bytes in the file)\n");
        return 1;
    }
    if (r.width >= UI_HEX_MIN_WIDTH && r.height >= UI_HEX_MIN_HEIGHT) {
        if (!ui->hex && xxwidgets_hexview_browser_create(ui->window, r, &ui->hex) != XXWIDGETS_OK) ui->hex = NULL;
        if (ui->hex && xxwidgets_hexview_browser_set_device(ui->hex, xxfv_document_path(ui->document), xxfv_document_device(ui->document)) == XXWIDGETS_OK &&
            xxwidgets_hexview_browser_select(ui->hex, (uint64_t)range.offset, (uint64_t)range.size) == XXWIDGETS_OK) {
            show_only(ui, SHOW_HEX);
            return 1;
        }
        destroy_hex(ui);
    }
    {
        /* narrow terminal: a hex dump in the code view */
        xxfv_text text;
        int ok;
        xxfv_text_init(&text);
        if (range.size > UI_HEX_TEXT_LIMIT) xxfv_text_printf(&text, "; first %d of %lld bytes (Save writes them all)\n", UI_HEX_TEXT_LIMIT, (long long)range.size);
        (void)xxfv_hex_dump(ui->document, range.offset, range.size, UI_HEX_TEXT_LIMIT, &text);
        ok = show_code(ui, text.data ? text.data : "");
        xxfv_text_free(&text);
        return ok;
    }
}

static int component_fits(ui_state *ui)
{
    xxwidgets_rect r = view_rect(ui);
    return r.width >= UI_HEX_MIN_WIDTH && r.height >= UI_HEX_MIN_HEIGHT;
}

/* Disassembly as text: a narrow terminal, or when the browser cannot be made. */
static int show_disasm_text(ui_state *ui, xxfv_range range, size_t mode)
{
    xxfv_instruction *list = NULL;
    size_t count = 0, i;
    xxfv_text text;
    int ok;
    if (xxfv_disassemble(ui->document, mode, range.offset, range.size, UI_DISASM_LIMIT, &list, &count) != XXFV_OK)
        return show_code(ui, "(disassembly is not available for this architecture)\n");
    xxfv_text_init(&text);
    xxfv_text_printf(&text, "; %s, offset 0x%llX\n", xxfv_disasm_mode_name(mode), (unsigned long long)range.offset);
    for (i = 0; i < count; ++i)
        xxfv_text_printf(&text, "%016llX  %-24s %s\n", (unsigned long long)(list[i].address != XXFV_NO_ADDRESS ? list[i].address : (uint64_t)list[i].offset), list[i].bytes,
                         list[i].text);
    if (count == UI_DISASM_LIMIT) xxfv_text_printf(&text, "; first %d instructions\n", UI_DISASM_LIMIT);
    free(list);
    ok = show_code(ui, text.data ? text.data : "");
    xxfv_text_free(&text);
    return ok;
}

static xxwidgets_status disasm_load(void *user, uint64_t offset, size_t mode, xxwidgets_disasm_page *page)
{
    ui_disasm_state *state = (ui_disasm_state *)user;
    int64_t size = xxfv_document_size(state->document);
    size_t count = 0, i;
    const char *name = xxfv_disasm_mode_name(mode);
    free(state->list);
    state->list = NULL;
    memset(page, 0, sizeof(*page));
    page->file_size = size > 0 ? (uint64_t)size : 0;
    page->offset = offset;
    page->next_offset = offset;
    page->records = state->records;
    if (size <= 0 || offset >= (uint64_t)size) return XXWIDGETS_OK;
    if (xxfv_disassemble(state->document, mode, (int64_t)offset, size - (int64_t)offset, UI_DISASM_PAGE, &state->list, &count) != XXFV_OK) count = 0;
    for (i = 0; i < count; ++i) {
        state->records[i].offset = (uint64_t)state->list[i].offset;
        state->records[i].address = state->list[i].address;
        state->records[i].size = state->list[i].size;
        state->records[i].bytes = state->list[i].bytes;
        state->records[i].instruction = state->list[i].text;
        state->records[i].comment = "";
    }
    if (!count) {
        /* bytes that do not decode: one data byte, so the browser can step on */
        unsigned char byte = 0;
        (void)xxfv_read(state->document, (int64_t)offset, &byte, 1);
        snprintf(state->db_bytes, sizeof(state->db_bytes), "%02X", byte);
        snprintf(state->db_text, sizeof(state->db_text), "db 0x%02X", byte);
        state->records[0].offset = offset;
        state->records[0].address = xxfv_document_offset_to_address(state->document, (int64_t)offset);
        state->records[0].size = 1;
        state->records[0].bytes = state->db_bytes;
        state->records[0].instruction = state->db_text;
        state->records[0].comment = "";
        page->count = 1;
        page->next_offset = offset + 1;
        page->arm = name && (!strncmp(name, "arm", 3) || !strcmp(name, "thumb"));
        return XXWIDGETS_OK;
    }
    page->count = count;
    page->next_offset = (uint64_t)(state->list[count - 1].offset + state->list[count - 1].size);
    page->arm = name && (!strncmp(name, "arm", 3) || !strcmp(name, "thumb"));
    return XXWIDGETS_OK;
}

static int show_disasm(ui_state *ui, xxfv_range range)
{
    size_t mode = xxfv_disasm_default_mode(ui->document), modes = xxfv_disasm_mode_count(), i;
    ui->shown_range = range;
    if (!xxfv_range_has_bytes(&range)) return show_code(ui, "(no bytes in the file)\n");
    if (mode >= modes) return show_code(ui, "(disassembly is not available for this architecture)\n");
    if (component_fits(ui) && modes <= 16) {
        char offset[32];
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)range.offset);
        if (!ui->disasm) {
            xxwidgets_disasm_source source;
            ui->disasm_state.document = ui->document;
            for (i = 0; i < modes; ++i) ui->disasm_state.modes[i] = xxfv_disasm_mode_name(i);
            memset(&source, 0, sizeof(source));
            source.path = xxfv_document_path(ui->document);
            source.description = xxfv_document_type_name(ui->document);
            source.file_size = (uint64_t)xxfv_document_size(ui->document);
            source.initial_offset = (uint64_t)range.offset;
            source.mode_names = ui->disasm_state.modes;
            source.mode_count = modes;
            source.initial_mode = mode;
            source.load = disasm_load;
            source.user = &ui->disasm_state;
            if (xxwidgets_disasm_browser_create(ui->window, view_rect(ui), &source, &ui->disasm) != XXWIDGETS_OK) ui->disasm = NULL;
        } else if (xxwidgets_disasm_browser_go_to(ui->disasm, offset) != XXWIDGETS_OK) {
            destroy_disasm(ui);
        }
        if (ui->disasm) {
            show_only(ui, SHOW_DISASM);
            return 1;
        }
    }
    return show_disasm_text(ui, range, mode);
}

static const char *arch_label(xx_arch_t arch)
{
    switch (arch) {
        case XX_ARCH_X86: return "x86";
        case XX_ARCH_X86_64: return "AMD64";
        case XX_ARCH_ARM: return "ARM";
        case XX_ARCH_ARM64: return "ARM64";
        default: return NULL;
    }
}

/* The memory map view over the document's memory map (the Type column of
 * the page content names the record kinds). */
static int show_memory_map(ui_state *ui, const xxfv_content *content)
{
    const xx_memory_map *map = xxfv_document_memory_map(ui->document);
    xxwidgets_memory_map_record *records;
    xxwidgets_memory_map_data data;
    size_t i, count;
    int ok = 0;
    if (!map || !map->record_count || !component_fits(ui) || content->rows != map->record_count) return show_table(ui, content);
    count = map->record_count < XXWIDGETS_MEMORY_MAP_MAX_RECORDS ? map->record_count : XXWIDGETS_MEMORY_MAP_MAX_RECORDS;
    records = (xxwidgets_memory_map_record *)calloc(count, sizeof(*records));
    if (!records) return show_table(ui, content);
    for (i = 0; i < count; ++i) {
        const xx_memory_record *r = &map->records[i];
        records[i].offset = r->is_virtual ? -1 : r->offset;
        records[i].address = r->address == XX_INVALID_ADDRESS ? XXWIDGETS_MEMORY_MAP_INVALID_ADDRESS : r->address;
        records[i].size = r->size > 0 ? (uint64_t)r->size : 0;
        records[i].name = r->name;
        records[i].type = xxfv_content_cell(content, i, 1);
        records[i].flags = (r->is_virtual ? XXWIDGETS_MEMORY_MAP_VIRTUAL : 0u) | (r->is_invisible ? XXWIDGETS_MEMORY_MAP_INVISIBLE : 0u);
    }
    memset(&data, 0, sizeof(data));
    data.path = xxfv_document_path(ui->document);
    data.format = xxfv_document_type_name(ui->document);
    data.file_size = (uint64_t)xxfv_document_size(ui->document);
    data.module_address = map->module_address;
    data.entry_point_address = xxfv_document_entry(ui->document) != XXFV_NO_ADDRESS ? xxfv_document_entry(ui->document) : XXWIDGETS_MEMORY_MAP_INVALID_ADDRESS;
    data.records = records;
    data.count = count;
    data.endianness = map->endian == XX_ENDIAN_BIG ? "BE" : "LE";
    data.architecture = arch_label(map->arch);
    if (!ui->memory_map && xxwidgets_memory_map_create(ui->window, view_rect(ui), &ui->memory_map) != XXWIDGETS_OK) ui->memory_map = NULL;
    if (ui->memory_map && xxwidgets_memory_map_set_data_device(ui->memory_map, &data, xxfv_document_device(ui->document)) == XXWIDGETS_OK) {
        show_only(ui, SHOW_MEMORY_MAP);
        ok = 1;
    } else {
        destroy_memory_map(ui);
    }
    free(records); /* the view copies the rows */
    return ok ? 1 : show_table(ui, content);
}

/* The entropy view from precomputed statistics: the regions are the page's
 * rows (row 0 is the whole file), the curve UI_ENTROPY_SAMPLES blocks, the
 * byte histogram one pass over the file. */
int xxfv_entropy_blocks(xxfv_document *document, double *values, size_t count);
static int show_entropy(ui_state *ui, const xxfv_content *content)
{
    int64_t size = xxfv_document_size(ui->document), offset, block;
    uint64_t *counts = NULL;
    double *values = NULL, *region_entropy = NULL;
    xxwidgets_entropy_sample *samples = NULL;
    xxwidgets_entropy_region *regions = NULL;
    unsigned char *buffer = NULL;
    xxwidgets_entropy_statistics stats;
    size_t i, region_count = 0, sample_count = 0;
    int ok = 0;
    if (size <= 0 || !component_fits(ui)) return show_table(ui, content);
    counts = (uint64_t *)calloc(256, sizeof(*counts));
    values = (double *)calloc(UI_ENTROPY_SAMPLES, sizeof(*values));
    samples = (xxwidgets_entropy_sample *)calloc(UI_ENTROPY_SAMPLES, sizeof(*samples));
    regions = (xxwidgets_entropy_region *)calloc(UI_ENTROPY_REGIONS, sizeof(*regions));
    region_entropy = (double *)calloc(UI_ENTROPY_REGIONS, sizeof(*region_entropy));
    buffer = (unsigned char *)malloc(65536);
    if (!counts || !values || !samples || !regions || !region_entropy || !buffer) goto done;
    for (offset = 0; offset < size; offset += 65536) {
        size_t n = (size_t)(size - offset < 65536 ? size - offset : 65536), k;
        if (!xxfv_read(ui->document, offset, buffer, n)) goto done;
        for (k = 0; k < n; ++k) counts[buffer[k]]++;
    }
    block = (size + UI_ENTROPY_SAMPLES - 1) / UI_ENTROPY_SAMPLES;
    if (block <= 0) block = 1;
    if (xxfv_entropy_blocks(ui->document, values, UI_ENTROPY_SAMPLES)) {
        for (i = 0; i < UI_ENTROPY_SAMPLES && (int64_t)i * block < size; ++i) {
            samples[sample_count].offset = (uint64_t)((int64_t)i * block);
            samples[sample_count].size = (uint64_t)(block < size - (int64_t)i * block ? block : size - (int64_t)i * block);
            samples[sample_count].entropy = values[i];
            sample_count++;
        }
    }
    for (i = 1; i < content->rows && region_count < UI_ENTROPY_REGIONS; ++i) {
        const xxfv_range *r = &content->row_ranges[i];
        if (r->offset < 0 || r->size <= 0 || r->offset >= size) continue;
        regions[region_count].offset = (uint64_t)r->offset;
        regions[region_count].size = (uint64_t)(r->size < size - r->offset ? r->size : size - r->offset);
        regions[region_count].name = xxfv_content_cell(content, i, 0);
        region_entropy[region_count] = atof(xxfv_content_cell(content, i, 3));
        region_count++;
    }
    memset(&stats, 0, sizeof(stats));
    stats.size = (uint64_t)size;
    stats.file_type = xxfv_document_type_name(ui->document);
    stats.total = 0.0; /* the view checks it against the histogram */
    for (i = 0; i < 256; ++i)
        if (counts[i]) {
            double p = (double)counts[i] / (double)size;
            stats.total -= p * log2(p);
        }
    stats.counts = counts;
    stats.regions = regions;
    stats.region_entropy = region_entropy;
    stats.region_count = region_count;
    stats.samples = samples;
    stats.sample_count = sample_count;
    if (!ui->entropy && xxwidgets_entropy_create(ui->window, view_rect(ui), &ui->entropy) != XXWIDGETS_OK) ui->entropy = NULL;
    if (ui->entropy && xxwidgets_entropy_set_statistics(ui->entropy, &stats) == XXWIDGETS_OK) {
        show_only(ui, SHOW_ENTROPY);
        ok = 1;
    } else {
        destroy_entropy(ui);
    }
done:
    free(counts);
    free(values);
    free(samples);
    free(regions);
    free(region_entropy);
    free(buffer);
    return ok ? 1 : show_table(ui, content);
}

static void set_title(ui_state *ui, const char *extra)
{
    char *path = ui->node != XXFV_NO_NODE ? xxfv_node_path(ui->document, ui->node) : NULL;
    char text[1024];
    snprintf(text, sizeof(text), "%s%s%s%s%s", path ? path : "", ui->has_content && ui->content.note ? "  -  " : "", ui->has_content && ui->content.note ? ui->content.note : "",
             extra ? "  -  " : "", extra ? extra : "");
    (void)xxwidgets_widget_set_text(ui->title, text);
    free(path);
}

/* Shows a node; returns 1 when the widgets took its content. */
static int show_node(ui_state *ui, size_t id)
{
    xxfv_status status;
    int ok = 0;
    if (!ui->document) return 0;
    if (ui->has_content) xxfv_content_free(&ui->content);
    ui->has_content = 0;
    ui->node = id;
    status = xxfv_node_fill(ui->document, id, &ui->content);
    if (status != XXFV_OK) {
        char text[256];
        snprintf(text, sizeof(text), "This page cannot be read: %s\n", xxfv_status_name(status));
        xxfv_content_free(&ui->content);
        set_title(ui, NULL);
        (void)show_code(ui, text);
        set_status(ui, "%s", text);
        return 0;
    }
    ui->has_content = 1;
    set_title(ui, NULL);
    switch (ui->content.view) {
        case XXFV_VIEW_TEXT: ok = show_code(ui, ui->content.text ? ui->content.text : ""); break;
        case XXFV_VIEW_HEX: ok = show_hex(ui, ui->content.range); break;
        case XXFV_VIEW_DISASM: ok = show_disasm(ui, ui->content.range); break;
        case XXFV_VIEW_STRUCT: ok = show_struct(ui, &ui->content); break;
        case XXFV_VIEW_MEMORY_MAP: ok = show_memory_map(ui, &ui->content); break;
        case XXFV_VIEW_ENTROPY: ok = show_entropy(ui, &ui->content); break;
        default: ok = show_table(ui, &ui->content); break;
    }
    if (ok && !ui->smoke) {
        const xxfv_node *node = xxfv_node_get(ui->document, id);
        if (ui->content.columns) set_status(ui, "%s: %zu rows", node->title, ui->content.rows);
        else if (xxfv_range_has_bytes(&ui->content.range))
            set_status(ui, "%s: offset 0x%llX, 0x%llX bytes", node->title, (unsigned long long)ui->content.range.offset, (unsigned long long)ui->content.range.size);
        else set_status(ui, "%s", node->title);
    }
    return ok;
}

/* Range of the selected row (tables and structures), or the page's. */
static xxfv_range selected_range(ui_state *ui, int *row_out)
{
    int row = -1;
    *row_out = -1;
    if (!ui->has_content) return xxfv_range_none();
    if (ui->shown == SHOW_TABLE && ui->table) (void)xxwidgets_widget_get_value(ui->table, &row);
    else if (ui->shown == SHOW_STRUCT && ui->struct_table) {
        size_t index = SIZE_MAX;
        if (xxwidgets_data_struct_table_get_selection(ui->struct_table, &index, NULL) == XXWIDGETS_OK && index < ui->content.rows) row = (int)index;
    } else if (ui->shown == SHOW_MEMORY_MAP && ui->memory_map) {
        /* the view may hide rows: map the selected record back by its fields */
        xxwidgets_widget *table = xxwidgets_memory_map_control(ui->memory_map, XXWIDGETS_MEMORY_MAP_TABLE);
        xxwidgets_memory_map_record record;
        size_t index = SIZE_MAX, i;
        if (table && xxwidgets_memory_map_table_get_selection(table, &index, &record) == XXWIDGETS_OK && index != SIZE_MAX)
            for (i = 0; i < ui->content.rows && row < 0; ++i)
                if (ui->content.row_ranges[i].offset == (record.flags & XXWIDGETS_MEMORY_MAP_VIRTUAL ? -1 : record.offset) &&
                    (uint64_t)ui->content.row_ranges[i].size == record.size && !strcmp(xxfv_content_cell(&ui->content, i, 0), record.name ? record.name : ""))
                    row = (int)i;
    }
    if (row >= 0 && (size_t)row < ui->content.rows) {
        xxfv_range range = ui->content.row_ranges[row];
        *row_out = row;
        if (range.offset < 0 && range.address != XXFV_NO_ADDRESS) range.offset = xxfv_document_address_to_offset(ui->document, range.address);
        return range;
    }
    if (ui->shown == SHOW_HEX || ui->shown == SHOW_CODE || ui->shown == SHOW_DISASM) return ui->shown_range.offset >= 0 ? ui->shown_range : ui->content.range;
    return ui->content.range.offset >= 0 ? ui->content.range : xxfv_node_get(ui->document, ui->node)->range;
}

static void go_hex(ui_state *ui)
{
    int row;
    xxfv_range range = selected_range(ui, &row);
    if (range.offset < 0) {
        set_status(ui, "The selection has no bytes in the file.");
        return;
    }
    if (range.size <= 0) range.size = xxfv_document_size(ui->document) - range.offset < 256 ? xxfv_document_size(ui->document) - range.offset : 256;
    (void)show_hex(ui, range);
    set_title(ui, row >= 0 ? "hex of the selected row" : "hex");
    set_status(ui, "Hex at offset 0x%llX, 0x%llX bytes", (unsigned long long)range.offset, (unsigned long long)range.size);
}

static void go_disasm(ui_state *ui)
{
    int row;
    xxfv_range range = selected_range(ui, &row);
    if (range.offset < 0) {
        set_status(ui, "The selection has no bytes in the file.");
        return;
    }
    if (range.size <= 0 || range.size > 0x10000) range.size = 0x400;
    if (range.size > xxfv_document_size(ui->document) - range.offset) range.size = xxfv_document_size(ui->document) - range.offset;
    (void)show_disasm(ui, range);
    set_title(ui, "disassembly");
}

/* ------------------------------------------------------------- documents */

static void close_document(ui_state *ui)
{
    destroy_components(ui);
    if (ui->tree) (void)xxwidgets_treeview_set_source(ui->tree, NULL);
    if (ui->has_content) xxfv_content_free(&ui->content);
    ui->has_content = 0;
    ui->node = XXFV_NO_NODE;
    xxfv_document_close(ui->document);
    ui->document = NULL;
    if (ui->code) (void)xxwidgets_codeview_set_text(ui->code, "");
    show_only(ui, SHOW_CODE);
}

static int open_document(ui_state *ui, const char *path)
{
    char error[1024];
    xxfv_document *document = NULL;
    xxfv_open_options options;
    xxwidgets_tree_source source;
    char *copy;
    if (!path || !*path) {
        set_status(ui, "Enter a path or choose Open.");
        return 0;
    }
    memset(&options, 0, sizeof(options));
    options.primary = ui->info->primary;
    if (xxfv_document_open(path, &options, &document, error, sizeof(error)) != XXFV_OK) {
        set_status(ui, "%s", error[0] ? error : "Cannot open the file");
        return 0;
    }
    copy = copy_string(path); /* path may be the box's own text */
    close_document(ui);
    ui->document = document;
    if (copy) {
        (void)xxwidgets_widget_set_text(ui->path, copy);
        if (ui->recent) {
            (void)xxwidgets_recent_files_add(ui->recent, copy);
            recent_save(ui);
        }
        free(copy);
    }
    memset(&source, 0, sizeof(source));
    source.children = tree_children;
    source.user = ui;
    if (xxwidgets_treeview_set_source(ui->tree, &source) != XXWIDGETS_OK) {
        set_status(ui, "Cannot fill the tree");
        return 0;
    }
    (void)show_node(ui, xxfv_node_child(document, XXFV_ROOT, 0));
    if (!xxfv_document_is_primary(document)) set_status(ui, "%s", xxfv_document_primary_note(document));
    else set_status(ui, "%s: %s, %lld bytes, %zu pages", xxfv_document_path(document), xxfv_document_type_name(document), (long long)xxfv_document_size(document),
                    xxfv_node_children(document, XXFV_ROOT));
    return 1;
}

/* --------------------------------------------------------------- actions */

static char *choose_path(ui_state *ui, xxwidgets_file_dialog_mode mode, const char *title, const char *initial)
{
    if (xxwidgets_file_dialog_available(ui->app)) {
        char *path = NULL;
        int accepted = 0;
        xxwidgets_status result = xxwidgets_file_dialog(ui->window, mode, title, initial, &path, &accepted);
        if (result != XXWIDGETS_OK) set_status(ui, "%s", xxwidgets_status_string(result));
        if (!accepted) {
            free(path);
            path = NULL;
        }
        return path;
    }
    {
        char path[4096];
        xxwidgets_form_field fields[1];
        int accepted = 0;
        snprintf(path, sizeof(path), "%s", initial ? initial : "");
        fields[0].label = "File path";
        fields[0].value = path;
        fields[0].capacity = sizeof(path);
        fields[0].checkbox = 0;
        fields[0].checked = 0;
        if (xxwidgets_form_dialog(ui->window, title, fields, 1, &accepted) != XXWIDGETS_OK || !accepted || !*path) return NULL;
        return copy_string(path);
    }
}

static void choose_recent(ui_state *ui)
{
    char path[4096];
    xxwidgets_recent_files_outcome outcome = XXWIDGETS_RECENT_FILES_CANCELLED;
    if (!ui->recent) return;
    if (xxwidgets_recent_files_dialog(ui->window, ui->recent, path, sizeof(path), &outcome) != XXWIDGETS_OK) return;
    if (outcome == XXWIDGETS_RECENT_FILES_CLEARED) recent_save(ui);
    else if (outcome == XXWIDGETS_RECENT_FILES_CHOSEN) (void)open_document(ui, path);
}

/* Save: the selected row's bytes, else the page's. */
static void save_bytes(ui_state *ui)
{
    int row;
    xxfv_range range;
    char *path, error[512], initial[256];
    const xxfv_node *node;
    if (!ui->document || ui->node == XXFV_NO_NODE) {
        set_status(ui, "Open a file first.");
        return;
    }
    range = selected_range(ui, &row);
    if (!xxfv_range_has_bytes(&range)) range = xxfv_node_get(ui->document, ui->node)->range;
    if (!xxfv_range_has_bytes(&range)) {
        set_status(ui, "This page has no bytes to save.");
        return;
    }
    node = xxfv_node_get(ui->document, ui->node);
    {
        size_t i;
        snprintf(initial, sizeof(initial), "%s_%llX.bin", node->title, (unsigned long long)range.offset);
        for (i = 0; initial[i]; ++i)
            if (strchr("\\/:*?\"<>| ", initial[i])) initial[i] = '_';
    }
    path = choose_path(ui, XXWIDGETS_FILE_DIALOG_SAVE, "Save bytes as", initial);
    if (!path) return;
    if (xxfv_write_range(ui->document, range.offset, range.size, path, error, sizeof(error)) == XXFV_OK)
        set_status(ui, "Saved 0x%llX bytes from offset 0x%llX to %s", (unsigned long long)range.size, (unsigned long long)range.offset, path);
    else set_status(ui, "%s", error);
    free(path);
}

static char *content_text(const xxfv_content *content)
{
    xxfv_text text;
    size_t row, column;
    xxfv_text_init(&text);
    for (column = 0; column < content->columns; ++column) xxfv_text_printf(&text, "%s%s", column ? "\t" : "", content->titles[column]);
    if (content->columns) xxfv_text_puts(&text, "\n");
    for (row = 0; row < content->rows; ++row) {
        for (column = 0; column < content->columns; ++column) xxfv_text_printf(&text, "%s%s", column ? "\t" : "", xxfv_content_cell(content, row, column));
        xxfv_text_puts(&text, "\n");
    }
    if (text.failed) {
        xxfv_text_free(&text);
        return NULL;
    }
    return xxfv_text_take(&text);
}

static void copy_view(ui_state *ui)
{
    xxwidgets_status status;
    if (ui->shown == SHOW_CODE) {
        size_t offset = 0, length = 0;
        const char *all = xxwidgets_codeview_text(ui->code);
        if (xxwidgets_codeview_get_selection(ui->code, &offset, &length) == XXWIDGETS_OK && length) status = xxwidgets_codeview_copy(ui->code);
        else status = xxwidgets_clipboard_set_text(ui->window, all ? all : "");
    } else if ((ui->shown == SHOW_TABLE || ui->shown == SHOW_STRUCT) && ui->has_content) {
        char *text = content_text(&ui->content);
        if (!text) {
            set_status(ui, "Nothing to copy.");
            return;
        }
        status = xxwidgets_clipboard_set_text(ui->window, text);
        free(text);
    } else if ((ui->shown == SHOW_MEMORY_MAP || ui->shown == SHOW_ENTROPY) && ui->has_content) {
        char *text = content_text(&ui->content);
        if (!text) {
            set_status(ui, "Nothing to copy.");
            return;
        }
        status = xxwidgets_clipboard_set_text(ui->window, text);
        free(text);
    } else {
        set_status(ui, "Use the view's Copy buttons.");
        return;
    }
    if (status == XXWIDGETS_OK) set_status(ui, "Copied.");
    else set_status(ui, "Cannot copy: %s", xxwidgets_status_string(status));
}

/* Next match in the shown view, else the next page whose title matches.
 * Returns 1 when something was found. */
static int find_next(ui_state *ui)
{
    char *needle = control_text(ui->find);
    int found = 0;
    if (!needle || !*needle) {
        free(needle);
        set_status(ui, "Type the text to find, then Find (F3).");
        if (!ui->smoke) (void)xxwidgets_widget_focus(ui->find);
        return 0;
    }
    if (ui->shown == SHOW_CODE) {
        if (xxwidgets_codeview_find(ui->code, needle, 0, 0) == XXWIDGETS_OK) {
            set_status(ui, "Found \"%s\" at line %zu.", needle, xxwidgets_codeview_current_line(ui->code));
            found = 1;
        }
    } else if ((ui->shown == SHOW_TABLE || ui->shown == SHOW_STRUCT) && ui->has_content && ui->content.rows) {
        int current = -1;
        size_t start, step;
        if (ui->shown == SHOW_TABLE) (void)xxwidgets_widget_get_value(ui->table, &current);
        else {
            size_t index = SIZE_MAX;
            if (xxwidgets_data_struct_table_get_selection(ui->struct_table, &index, NULL) == XXWIDGETS_OK && index != SIZE_MAX) current = (int)index;
        }
        start = current >= 0 ? (size_t)current + 1 : 0;
        for (step = 0; step < ui->content.rows && !found; ++step) {
            size_t row = (start + step) % ui->content.rows, column;
            for (column = 0; column < ui->content.columns && !found; ++column) {
                if (!contains_text(xxfv_content_cell(&ui->content, row, column), needle)) continue;
                (void)xxwidgets_widget_set_value(ui->shown == SHOW_TABLE ? ui->table : ui->struct_table, (int)row);
                set_status(ui, "Found \"%s\" at row %zu.", needle, row + 1);
                found = 1;
            }
        }
    }
    if (!found && ui->document) {
        /* page titles after the current page */
        size_t count = xxfv_node_count(ui->document), start = ui->node == XXFV_NO_NODE ? 1 : ui->node + 1, step;
        for (step = 0; step + 1 < count && !found; ++step) {
            size_t id = 1 + (start - 1 + step) % (count - 1);
            if (!contains_text(xxfv_node_get(ui->document, id)->title, needle)) continue;
            select_tree_node(ui, id);
            (void)show_node(ui, id);
            set_status(ui, "Found page \"%s\".", xxfv_node_get(ui->document, id)->title);
            found = 1;
        }
    }
    if (!found && ui->document) {
        /* the contents of the following pages (hex and disassembly pages
         * are not searched; at most UI_FIND_PAGES pages) */
        size_t count = xxfv_node_count(ui->document), start = ui->node == XXFV_NO_NODE ? 1 : ui->node + 1, step;
        for (step = 0; step + 1 < count && step < UI_FIND_PAGES && !found; ++step) {
            size_t id = 1 + (start - 1 + step) % (count - 1), row = SIZE_MAX;
            xxfv_content content;
            int match = 0;
            if (id == ui->node) continue;
            if (xxfv_node_fill(ui->document, id, &content) == XXFV_OK) {
                if (content.view == XXFV_VIEW_TEXT) match = contains_text(content.text, needle);
                else if (content.view != XXFV_VIEW_HEX && content.view != XXFV_VIEW_DISASM) {
                    size_t r, c;
                    for (r = 0; r < content.rows && !match; ++r)
                        for (c = 0; c < content.columns && !match; ++c)
                            if (contains_text(xxfv_content_cell(&content, r, c), needle)) {
                                match = 1;
                                row = r;
                            }
                }
            }
            xxfv_content_free(&content);
            if (!match) continue;
            select_tree_node(ui, id);
            (void)show_node(ui, id);
            if (row != SIZE_MAX) {
                if (ui->shown == SHOW_TABLE) (void)xxwidgets_widget_set_value(ui->table, (int)row);
                else if (ui->shown == SHOW_STRUCT) (void)xxwidgets_widget_set_value(ui->struct_table, (int)row);
            } else if (ui->shown == SHOW_CODE)
                (void)xxwidgets_codeview_find(ui->code, needle, 0, 0);
            set_status(ui, "Found \"%s\" on page \"%s\".", needle, xxfv_node_get(ui->document, id)->title);
            found = 1;
        }
    }
    if (!found) set_status(ui, "\"%s\" not found.", needle);
    free(needle);
    return found;
}

static void about(ui_state *ui)
{
    char text[2048];
    snprintf(text, sizeof(text),
             "%s %s\n%s\n\n%s%s"
             "Built on xxformatviewer %s, xxfclib, xxdatastructs, xxdemangle, cdisasm and xxwidgets.\n"
             "MIT license.",
             ui->info->name, ui->info->version, ui->info->description, ui->info->about ? ui->info->about : "", ui->info->about ? "\n\n" : "", XXFORMATVIEWER_VERSION);
    (void)xxwidgets_text_dialog(ui->window, ui->info->name, text);
}

/* ---------------------------------------------------------------- layout */

static void layout(ui_state *ui)
{
    xxwidgets_rect b, r;
    int right, x, height;
    if (!ui->window || xxwidgets_widget_get_rect(ui->window, &b) != XXWIDGETS_OK) return;
    if (b.width < UI_MIN_WIDTH) b.width = UI_MIN_WIDTH;
    if (b.height < UI_MIN_HEIGHT) b.height = UI_MIN_HEIGHT;
    if (ui->left < 16) ui->left = 16;
    if (ui->left > b.width - 60) ui->left = b.width - 60;
    right = b.width - 1;
    (void)xxwidgets_widget_set_rect(ui->path, (xxwidgets_rect){1, 0, b.width - 36, 1});
    (void)xxwidgets_widget_set_rect(ui->open, (xxwidgets_rect){b.width - 34, 0, 10, 1});
    (void)xxwidgets_widget_set_rect(ui->recent_button, (xxwidgets_rect){b.width - 23, 0, 11, 1});
    (void)xxwidgets_widget_set_rect(ui->load, (xxwidgets_rect){b.width - 11, 0, 10, 1});
    x = ui->left + 2;
    (void)xxwidgets_widget_set_rect(ui->go_hex, (xxwidgets_rect){x, 2, 7, 1});
    (void)xxwidgets_widget_set_rect(ui->go_disasm, (xxwidgets_rect){x + 8, 2, 10, 1});
    (void)xxwidgets_widget_set_rect(ui->page, (xxwidgets_rect){x + 19, 2, 8, 1});
    (void)xxwidgets_widget_set_rect(ui->save, (xxwidgets_rect){x + 28, 2, 8, 1});
    (void)xxwidgets_widget_set_rect(ui->copy, (xxwidgets_rect){x + 37, 2, 8, 1});
    {
        int find_x = x + 46, find_w = right - 8 - find_x;
        if (find_w < 6) find_w = 6;
        (void)xxwidgets_widget_set_rect(ui->find, (xxwidgets_rect){find_x, 2, find_w, 1});
        (void)xxwidgets_widget_set_rect(ui->find_next, (xxwidgets_rect){right - 7, 2, 7, 1});
    }
    (void)xxwidgets_widget_set_rect(ui->title, (xxwidgets_rect){x, 3, right - x, 1});
    height = b.height - 2 - 2;
    (void)xxwidgets_widget_set_rect(ui->tree, (xxwidgets_rect){1, 2, ui->left, height});
    (void)xxwidgets_widget_set_rect(ui->splitter, (xxwidgets_rect){ui->left + 1, 2, 1, height});
    r = view_rect(ui);
    if (ui->table) (void)xxwidgets_widget_set_rect(ui->table, r);
    if (ui->struct_table) (void)xxwidgets_widget_set_rect(ui->struct_table, r);
    if (ui->code) (void)xxwidgets_widget_set_rect(ui->code, r);
    if (ui->hex || ui->disasm || ui->memory_map || ui->entropy) {
        if (r.width >= UI_HEX_MIN_WIDTH && r.height >= UI_HEX_MIN_HEIGHT) {
            if (ui->hex) (void)xxwidgets_hexview_browser_set_rect(ui->hex, r);
            if (ui->disasm) (void)xxwidgets_disasm_browser_set_rect(ui->disasm, r);
            if (ui->memory_map) (void)xxwidgets_memory_map_set_rect(ui->memory_map, r);
            if (ui->entropy) (void)xxwidgets_entropy_set_rect(ui->entropy, r);
        } else {
            ui->pending = ACT_PAGE; /* too small now: rebuild the page */
        }
    }
    (void)xxwidgets_widget_set_rect(ui->status, (xxwidgets_rect){1, b.height - 1, b.width - 2, 1});
}

#ifdef _WIN32
/* The Windows terminal backend needs console handles, even when its window is
 * hidden for a smoke run. Keep CRT stdout/stderr on the caller's capture pipes;
 * only the Win32 standard handles used by the backend are redirected. */
typedef struct smoke_console {
    HANDLE input, output, saved_input, saved_output;
    int allocated;
} smoke_console;

static void smoke_console_end(smoke_console *console)
{
    if (console->input && console->input != INVALID_HANDLE_VALUE) {
        SetStdHandle(STD_INPUT_HANDLE, console->saved_input);
        CloseHandle(console->input);
    }
    if (console->output && console->output != INVALID_HANDLE_VALUE) {
        SetStdHandle(STD_OUTPUT_HANDLE, console->saved_output);
        CloseHandle(console->output);
    }
    if (console->allocated) FreeConsole();
    memset(console, 0, sizeof(*console));
}

static int smoke_console_begin(smoke_console *console)
{
    DWORD input_mode, output_mode;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE), output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetConsoleMode(input, &input_mode) && GetConsoleMode(output, &output_mode)) return 1;
    console->saved_input = input;
    console->saved_output = output;
    if (!GetConsoleWindow()) {
        if (!AllocConsole()) return 0;
        console->allocated = 1;
        ShowWindow(GetConsoleWindow(), SW_HIDE);
    }
    console->input = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    console->output = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (console->input == INVALID_HANDLE_VALUE || console->output == INVALID_HANDLE_VALUE ||
        !SetStdHandle(STD_INPUT_HANDLE, console->input) || !SetStdHandle(STD_OUTPUT_HANDLE, console->output)) {
        smoke_console_end(console);
        return 0;
    }
    return 1;
}
#endif

static void terminal_size(int *columns, int *rows)
{
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info;
    HANDLE console = CreateFileW(L"CONOUT$", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (console != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(console, &info)) {
        *columns = info.srWindow.Right - info.srWindow.Left + 1;
        *rows = info.srWindow.Bottom - info.srWindow.Top + 1;
    }
    if (console != INVALID_HANDLE_VALUE) CloseHandle(console);
#else
    struct winsize size;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col && size.ws_row) {
        *columns = size.ws_col;
        *rows = size.ws_row;
    }
#endif
}

static void terminal_resize(ui_state *ui)
{
    int columns = 120, rows = 36;
    xxwidgets_rect current;
    terminal_size(&columns, &rows);
    if (columns < UI_MIN_WIDTH + 2 || rows < UI_MIN_HEIGHT + 2) return;
    if (xxwidgets_widget_get_rect(ui->window, &current) == XXWIDGETS_OK && (current.width != columns - 2 || current.height != rows - 2)) {
        (void)xxwidgets_widget_set_rect(ui->window, (xxwidgets_rect){0, 0, columns - 2, rows - 2});
        layout(ui);
    }
}

/* ---------------------------------------------------------------- events */

static void on_event(xxwidgets_app *app, const xxwidgets_event *e, void *user)
{
    ui_state *ui = (ui_state *)user;
    (void)app;
    if (ui->hex) (void)xxwidgets_hexview_browser_handle_event(ui->hex, e);
    if (ui->disasm) (void)xxwidgets_disasm_browser_handle_event(ui->disasm, e);
    if (ui->memory_map) (void)xxwidgets_memory_map_handle_event(ui->memory_map, e);
    if (ui->entropy) (void)xxwidgets_entropy_handle_event(ui->entropy, e);
    if (e->type == XXWIDGETS_EVENT_CLOSE && e->widget == ui->window) {
        ui->running = 0;
        return;
    }
    if (e->type == XXWIDGETS_EVENT_RESIZE && e->widget == ui->window) {
        layout(ui);
        return;
    }
    if (e->type == XXWIDGETS_EVENT_DRAG && e->widget == ui->splitter) {
        ui->left = e->x - 1;
        layout(ui);
        return;
    }
    if (e->type == XXWIDGETS_EVENT_SHORTCUT) {
        ui->pending = e->value;
        return;
    }
    if (e->type == XXWIDGETS_EVENT_DROP_FILES && e->path_count && e->paths && e->paths[0]) {
        char *path = copy_string(e->paths[0]);
        if (path) {
            free(ui->pending_path);
            ui->pending_path = path;
            ui->pending = ACT_LOAD;
        }
        return;
    }
    if (e->type == XXWIDGETS_EVENT_SELECT && e->widget == ui->tree) {
        ui->pending = ACT_SELECT;
        return;
    }
    if (e->type == XXWIDGETS_EVENT_ACTIVATE) {
        if (e->widget == ui->path) ui->pending = ACT_LOAD;
        else if (e->widget == ui->find) ui->pending = ACT_FIND_NEXT;
        else if (e->widget == ui->tree) ui->pending = ACT_SELECT;
        else if (e->widget == ui->table || e->widget == ui->struct_table) ui->pending = ACT_ROW;
        return;
    }
    if (e->type == XXWIDGETS_EVENT_CLICK) {
        if (e->widget == ui->open) ui->pending = ACT_OPEN;
        else if (e->widget == ui->recent_button) ui->pending = ACT_RECENT;
        else if (e->widget == ui->load) ui->pending = ACT_LOAD;
        else if (e->widget == ui->find_next) ui->pending = ACT_FIND_NEXT;
        else if (e->widget == ui->copy) ui->pending = ACT_COPY;
        else if (e->widget == ui->save) ui->pending = ACT_SAVE;
        else if (e->widget == ui->go_hex) ui->pending = ACT_GO_HEX;
        else if (e->widget == ui->go_disasm) ui->pending = ACT_GO_DISASM;
        else if (e->widget == ui->page) ui->pending = ACT_PAGE;
    }
}

static void select_from_tree(ui_state *ui)
{
    uint64_t id = 0;
    if (!ui->document || xxwidgets_treeview_source_selection(ui->tree, &id) != XXWIDGETS_OK || !id) return;
    if ((size_t)(id - 1) == ui->node && ui->shown != SHOW_NONE) return;
    (void)show_node(ui, (size_t)(id - 1));
}

/* Enter on a row: a row of a folder opens that page; other rows go to hex. */
static void activate_row(ui_state *ui)
{
    int row = -1;
    if (!ui->has_content || ui->shown != SHOW_TABLE) {
        go_hex(ui);
        return;
    }
    (void)xxwidgets_widget_get_value(ui->table, &row);
    if (ui->content.view == XXFV_VIEW_GROUP && row >= 0) {
        size_t child = xxfv_node_child(ui->document, ui->node, (size_t)row);
        if (child != XXFV_NO_NODE) {
            select_tree_node(ui, child);
            (void)show_node(ui, child);
            return;
        }
    }
    go_hex(ui);
}

static void run_pending(ui_state *ui)
{
    int act = ui->pending;
    ui->pending = ACT_NONE;
    switch (act) {
        case ACT_OPEN: {
            char *path = choose_path(ui, XXWIDGETS_FILE_DIALOG_OPEN, "Open file", ui->document ? xxfv_document_path(ui->document) : NULL);
            if (path) {
                (void)open_document(ui, path);
                free(path);
            }
            break;
        }
        case ACT_RECENT: choose_recent(ui); break;
        case ACT_LOAD: {
            char *path = ui->pending_path ? ui->pending_path : control_text(ui->path);
            ui->pending_path = NULL;
            if (path) (void)open_document(ui, path);
            free(path);
            break;
        }
        case ACT_RELOAD:
            if (ui->document) {
                char *path = copy_string(xxfv_document_path(ui->document));
                if (path) {
                    (void)open_document(ui, path);
                    free(path);
                }
            }
            break;
        case ACT_SAVE: save_bytes(ui); break;
        case ACT_QUIT: ui->running = 0; break;
        case ACT_COPY: copy_view(ui); break;
        case ACT_FIND: (void)xxwidgets_widget_focus(ui->find); break;
        case ACT_FIND_NEXT: (void)find_next(ui); break;
        case ACT_GO_HEX: go_hex(ui); break;
        case ACT_GO_DISASM: go_disasm(ui); break;
        case ACT_PAGE:
            if (ui->node != XXFV_NO_NODE) (void)show_node(ui, ui->node);
            break;
        case ACT_ABOUT: about(ui); break;
        case ACT_SELECT: select_from_tree(ui); break;
        case ACT_ROW: activate_row(ui); break;
        default: break;
    }
}

static int create_ui(ui_state *ui, int columns, int rows)
{
    xxwidgets_config config;
    static const xxwidgets_shortcut shortcuts[] = {{"Ctrl+O", ACT_OPEN},      {"Ctrl+R", ACT_RECENT},     {"F5", ACT_RELOAD},     {"Ctrl+S", ACT_SAVE},
                                                   {"Ctrl+Q", ACT_QUIT},      {"Ctrl+Shift+C", ACT_COPY}, {"Ctrl+F", ACT_FIND},   {"F3", ACT_FIND_NEXT},
                                                   {"Ctrl+H", ACT_GO_HEX},    {"Ctrl+D", ACT_GO_DISASM},  {"Ctrl+P", ACT_PAGE},   {"F1", ACT_ABOUT}};
    static const xxwidgets_menu_item menu[] = {
        {"File", "Open...\tCtrl+O", ACT_OPEN, 1},
        {"File", "Recent files...\tCtrl+R", ACT_RECENT, 1},
        {"File", "Reload\tF5", ACT_RELOAD, 1},
        {"File", NULL, 0, 0},
        {"File", "Save bytes as...\tCtrl+S", ACT_SAVE, 1},
        {"File", NULL, 0, 0},
        {"File", "Quit\tCtrl+Q", ACT_QUIT, 1},
        {"Edit", "Copy view\tCtrl+Shift+C", ACT_COPY, 1},
        {"Edit", "Find\tCtrl+F", ACT_FIND, 1},
        {"Edit", "Find next\tF3", ACT_FIND_NEXT, 1},
        {"View", "Hex of the selection\tCtrl+H", ACT_GO_HEX, 1},
        {"View", "Disassemble the selection\tCtrl+D", ACT_GO_DISASM, 1},
        {"View", "Back to the page\tCtrl+P", ACT_PAGE, 1},
        {"Help", "About\tF1", ACT_ABOUT, 1},
    };
    xxwidgets_rect rect = {0, 0, columns, rows};
#define MAKE(var, kind, text)                                                                                              \
    if (xxwidgets_widget_create(ui->app, ui->window, kind, text, (xxwidgets_rect){1, 1, 8, 1}, &ui->var) != XXWIDGETS_OK) \
    return 0
    memset(&config, 0, sizeof(config));
    config.backend = ui->backend;
    config.on_event = on_event;
    config.user_data = ui;
    if (xxwidgets_app_create(&config, &ui->app) != XXWIDGETS_OK) return 0;
    if (ui->smoke) xxwidgets_app_set_create_hidden(ui->app, 1);
    if (xxwidgets_widget_create(ui->app, NULL, XXWIDGETS_WINDOW, ui->info->name, rect, &ui->window) != XXWIDGETS_OK) return 0;
    (void)xxwidgets_window_set_minimum_size(ui->window, UI_MIN_WIDTH, UI_MIN_HEIGHT);
    MAKE(path, XXWIDGETS_EDIT, "");
    MAKE(open, XXWIDGETS_BUTTON, "Open...");
    MAKE(recent_button, XXWIDGETS_BUTTON, "Recent...");
    MAKE(load, XXWIDGETS_BUTTON, "Load");
    MAKE(tree, XXWIDGETS_TREEVIEW, "");
    MAKE(splitter, XXWIDGETS_SPLITTER, "");
    MAKE(go_hex, XXWIDGETS_BUTTON, "Hex");
    MAKE(go_disasm, XXWIDGETS_BUTTON, "Disasm");
    MAKE(page, XXWIDGETS_BUTTON, "Page");
    MAKE(save, XXWIDGETS_BUTTON, "Save");
    MAKE(copy, XXWIDGETS_BUTTON, "Copy");
    MAKE(find, XXWIDGETS_EDIT, "");
    MAKE(find_next, XXWIDGETS_BUTTON, "Find");
    MAKE(title, XXWIDGETS_LABEL, "");
    if (!xxwidgets_app_supports_kind(ui->app, XXWIDGETS_CODEVIEW)) {
        fprintf(stderr, "this xxwidgets backend has no code view\n");
        return 0;
    }
    MAKE(code, XXWIDGETS_CODEVIEW, "");
    if (xxwidgets_app_supports_kind(ui->app, XXWIDGETS_DATA_STRUCT_TABLE)) {
        MAKE(struct_table, XXWIDGETS_DATA_STRUCT_TABLE, "");
    }
#undef MAKE
    (void)xxwidgets_codeview_set_line_numbers(ui->code, 0);
    if (xxwidgets_widget_create(ui->app, ui->window, XXWIDGETS_LABEL, "", (xxwidgets_rect){1, rows - 1, columns - 2, 1}, &ui->status) != XXWIDGETS_OK) return 0;
    (void)xxwidgets_window_set_shortcuts(ui->window, shortcuts, sizeof(shortcuts) / sizeof(shortcuts[0]));
    if (ui->backend != XXWIDGETS_BACKEND_TUI) {
        (void)xxwidgets_window_set_menu(ui->window, menu, sizeof(menu) / sizeof(menu[0]));
        (void)xxwidgets_window_set_accept_file_drops(ui->window, 1);
    }
    if (xxwidgets_recent_files_create(UI_RECENT_LIMIT, &ui->recent) != XXWIDGETS_OK) ui->recent = NULL;
    else recent_load(ui);
    ui->left = ui->backend == XXWIDGETS_BACKEND_TUI ? columns / 4 : columns / 4 + 4;
    show_only(ui, SHOW_CODE);
    layout(ui);
    set_status(ui, "Open a file (Ctrl+O), drop one on the window, or type a path and press Enter.");
    return 1;
}

static void print_help(const xxfv_app *app, const char *name)
{
    printf("%s %s - %s\n"
           "Usage: %s [OPTIONS] [FILE]\n"
           "  --smoke-test        open FILE in a hidden window, show every page, print a summary, exit\n"
           "  --smoke-limit N     with --smoke-test: at most N pages\n"
           "  --smoke-find TEXT   with --smoke-test: Find TEXT from the first page\n"
           "  --version, --help\n"
           "Keys: Ctrl+O open, Ctrl+R recent files, F5 reload, Ctrl+S save bytes, Ctrl+Shift+C copy,\n"
           "      Ctrl+F find, F3 next, Ctrl+H hex of the selection, Ctrl+D disassemble it,\n"
           "      Ctrl+P back to the page, F1 about, Ctrl+Q quit.\n",
           app->name, app->version, app->description, name);
}

/* ------------------------------------------------------------ smoke test */

static size_t shown_rows(ui_state *ui)
{
    switch (ui->shown) {
        case SHOW_TABLE: return xxwidgets_table_row_count(ui->table);
        case SHOW_STRUCT: return xxwidgets_data_struct_table_count(ui->struct_table);
        case SHOW_CODE: return xxwidgets_codeview_line_count(ui->code);
        case SHOW_HEX: return 1;
        case SHOW_DISASM: return xxwidgets_disasm_browser_count(ui->disasm);
        case SHOW_MEMORY_MAP: {
            xxwidgets_widget *table = xxwidgets_memory_map_control(ui->memory_map, XXWIDGETS_MEMORY_MAP_TABLE);
            return table ? xxwidgets_memory_map_table_count(table) : 0;
        }
        case SHOW_ENTROPY: return xxwidgets_entropy_region_count(ui->entropy);
        default: return 0;
    }
}

static int smoke_test(ui_state *ui, const char *file, size_t limit, const char *find_text)
{
    size_t id, visited = 0, errors = 0, rows = 0, kinds[SHOW_COUNT] = {0};
    int polls;
    if (!open_document(ui, file)) {
        fprintf(stderr, "smoke: cannot open %s\n", file);
        return 1;
    }
    /* node ids grow while lazy pages expand; visiting in id order reaches all */
    for (id = 1; id < xxfv_node_count(ui->document) && (!limit || visited < limit); ++id) {
        size_t expected;
        (void)xxfv_node_children(ui->document, id); /* expand lazy pages */
        if (!show_node(ui, id)) {
            ++errors;
            ++visited;
            continue;
        }
        expected = ui->has_content ? ui->content.rows : 0;
        if ((ui->shown == SHOW_TABLE || ui->shown == SHOW_STRUCT) && shown_rows(ui) != expected) {
            char *path = xxfv_node_path(ui->document, id);
            fprintf(stderr, "smoke: %s: the view has %zu rows for %zu\n", path ? path : "?", shown_rows(ui), expected);
            free(path);
            return 1;
        }
        /* components: the memory map may hide invisible records; the entropy
         * view shows the regions after the whole-file row */
        if (ui->shown == SHOW_MEMORY_MAP && (shown_rows(ui) > expected || (expected && !shown_rows(ui)))) {
            char *path = xxfv_node_path(ui->document, id);
            fprintf(stderr, "smoke: %s: the memory map shows %zu records for %zu\n", path ? path : "?", shown_rows(ui), expected);
            free(path);
            return 1;
        }
        if (ui->shown == SHOW_ENTROPY && expected && shown_rows(ui) > expected - 1) {
            char *path = xxfv_node_path(ui->document, id);
            fprintf(stderr, "smoke: %s: the entropy view has %zu regions for %zu rows\n", path ? path : "?", shown_rows(ui), expected);
            free(path);
            return 1;
        }
        if (ui->shown == SHOW_DISASM && ui->content.view == XXFV_VIEW_DISASM && xxfv_range_has_bytes(&ui->content.range)) {
            xxwidgets_disasm_record first;
            if (xxwidgets_disasm_browser_count(ui->disasm) &&
                (xxwidgets_disasm_browser_get_record(ui->disasm, 0, &first) != XXWIDGETS_OK || first.offset != (uint64_t)ui->content.range.offset)) {
                char *path = xxfv_node_path(ui->document, id);
                fprintf(stderr, "smoke: %s: the disassembly does not start at 0x%llX\n", path ? path : "?", (unsigned long long)ui->content.range.offset);
                free(path);
                return 1;
            }
        }
        rows += shown_rows(ui);
        ++kinds[ui->shown];
        ++visited;
        if (!(visited % 256)) (void)xxwidgets_app_poll(ui->app, 0);
    }
    /* the tree follows a deep page */
    if (xxfv_node_count(ui->document) > 1) {
        size_t last = xxfv_node_count(ui->document) - 1;
        uint64_t selected = 0;
        if (limit && last > limit) last = limit;
        select_tree_node(ui, last);
        if (xxwidgets_treeview_source_selection(ui->tree, &selected) != XXWIDGETS_OK || selected != (uint64_t)last + 1) {
            char *path = xxfv_node_path(ui->document, last);
            fprintf(stderr, "smoke: the tree did not select %s\n", path ? path : "?");
            free(path);
            return 1;
        }
    }
    (void)show_node(ui, xxfv_node_child(ui->document, XXFV_ROOT, 0));
    go_hex(ui);
    go_disasm(ui);
    if (find_text) {
        int found;
        (void)show_node(ui, xxfv_node_child(ui->document, XXFV_ROOT, 0));
        (void)xxwidgets_widget_set_text(ui->find, find_text);
        found = find_next(ui);
        {
            char *path = ui->node != XXFV_NO_NODE ? xxfv_node_path(ui->document, ui->node) : NULL;
            printf("smoke-find: %s -> %s\n", find_text, found ? (path ? path : "?") : "not found");
            free(path);
        }
        if (!found) return 1;
    }
    for (polls = 0; polls < 5; ++polls)
        if (xxwidgets_app_poll(ui->app, 10) != XXWIDGETS_OK) return 1;
    printf("smoke: %s, %s, %zu pages shown (%zu nodes), tables %zu, structures %zu, text %zu, hex %zu, disasm %zu, memory map %zu, entropy %zu, rows %zu, "
           "unreadable %zu, tree %zu, primary %s\n",
           file, xxfv_document_type_name(ui->document), visited, xxfv_node_count(ui->document) - 1, kinds[SHOW_TABLE], kinds[SHOW_STRUCT], kinds[SHOW_CODE], kinds[SHOW_HEX],
           kinds[SHOW_DISASM], kinds[SHOW_MEMORY_MAP], kinds[SHOW_ENTROPY], rows, errors, xxwidgets_treeview_count(ui->tree), xxfv_document_is_primary(ui->document) ? "yes" : "no");
    return 0;
}

int xxfv_shell_run(const xxfv_app *app, int argc, char **argv, xxwidgets_backend backend)
{
    ui_state ui;
    int i, result = 0, columns = 160, rows = 46, positional = 0;
    const char *file = NULL, *find_text = NULL;
    size_t limit = 0;
#ifdef _WIN32
    smoke_console console = {0};
#endif
    char name[128];
    snprintf(name, sizeof(name), "%s-%s", app->program, backend == XXWIDGETS_BACKEND_TUI ? "tui" : "gui");
    memset(&ui, 0, sizeof(ui));
    ui.info = app;
    ui.node = XXFV_NO_NODE;
    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!positional && !strcmp(arg, "--")) positional = 1;
        else if (!positional && (!strcmp(arg, "--help") || !strcmp(arg, "-h"))) {
            print_help(app, name);
            return 0;
        } else if (!positional && !strcmp(arg, "--version")) {
            printf("%s %s\n", name, app->version);
            return 0;
        } else if (!positional && !strcmp(arg, "--smoke-test")) ui.smoke = 1;
        else if (!positional && (!strcmp(arg, "--smoke-limit") || !strcmp(arg, "--smoke-find"))) {
            if (++i >= argc) {
                fprintf(stderr, "%s: %s needs a value\n", name, arg);
                return 2;
            }
            if (!strcmp(arg, "--smoke-find")) find_text = argv[i];
            else {
                uint64_t value;
                if (!xxfv_parse_u64(argv[i], &value)) {
                    fprintf(stderr, "%s: --smoke-limit needs a number\n", name);
                    return 2;
                }
                limit = (size_t)value;
            }
        } else if (!positional && arg[0] == '-' && arg[1]) {
            fprintf(stderr, "%s: unknown option %s (see --help)\n", name, arg);
            return 2;
        } else if (!file) file = arg;
        else {
            fprintf(stderr, "%s: one file at a time\n", name);
            return 2;
        }
    }
    if (ui.smoke && !file) {
        fprintf(stderr, "%s: --smoke-test needs a file\n", name);
        return 2;
    }
#ifdef _WIN32
    if (ui.smoke && backend == XXWIDGETS_BACKEND_TUI && !smoke_console_begin(&console)) {
        fprintf(stderr, "%s: cannot create the hidden terminal console\n", name);
        return 1;
    }
#endif
    if (backend == XXWIDGETS_BACKEND_TUI) {
        columns = 120;
        rows = 36;
        /* A hidden smoke console has no real size: keep 120x36 there. A smoke run
         * in a real or pseudo console (ConPTY tests) uses that console's size. */
#ifdef _WIN32
        if (!ui.smoke || !console.input) terminal_size(&columns, &rows);
#else
        terminal_size(&columns, &rows);
#endif
        if (columns < UI_MIN_WIDTH + 2 || rows < UI_MIN_HEIGHT + 2) {
            fprintf(stderr, "%s needs a terminal of at least %d columns by %d rows.\n", name, UI_MIN_WIDTH + 2, UI_MIN_HEIGHT + 2);
            return 1;
        }
        columns -= 2;
        rows -= 2;
    }
    ui.backend = backend;
    ui.running = 1;
    xxfv_initialize();
    if (!create_ui(&ui, columns, rows)) {
        fprintf(stderr, "%s: cannot create the %s interface\n", name, backend == XXWIDGETS_BACKEND_TUI ? "terminal" : "native");
        result = 1;
        goto done;
    }
    if (ui.smoke) {
        result = smoke_test(&ui, file, limit, find_text);
        goto done;
    }
    if (file) (void)open_document(&ui, file);
    (void)xxwidgets_widget_focus(ui.tree);
    while (ui.running) {
        if (backend == XXWIDGETS_BACKEND_TUI) terminal_resize(&ui);
        if (xxwidgets_app_poll(ui.app, 50) != XXWIDGETS_OK) {
            result = 1;
            break;
        }
        if (ui.hex) (void)xxwidgets_hexview_browser_process(ui.hex);
        if (ui.disasm) (void)xxwidgets_disasm_browser_process(ui.disasm);
        if (ui.memory_map) (void)xxwidgets_memory_map_process(ui.memory_map);
        while (ui.running && ui.pending != ACT_NONE) run_pending(&ui);
    }
done:
    destroy_components(&ui);
    if (ui.tree) (void)xxwidgets_treeview_set_source(ui.tree, NULL);
    if (ui.has_content) xxfv_content_free(&ui.content);
    xxfv_document_close(ui.document);
    free(ui.pending_path);
    free(ui.item_text);
    free_table_titles(&ui);
    if (ui.recent) xxwidgets_recent_files_destroy(ui.recent);
    if (ui.window) (void)xxwidgets_widget_destroy(ui.window);
    if (ui.app) (void)xxwidgets_app_destroy(ui.app);
#ifdef _WIN32
    smoke_console_end(&console);
#endif
    xxfv_shutdown();
    return result;
}
