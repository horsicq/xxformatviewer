/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The shared console driver (see xxfv_console.h). */
#include "xxformatviewer/xxfv_console.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <shellapi.h>
#endif

#define EXIT_PARTIAL 1
#define EXIT_USAGE 2
#define EXIT_INPUT 3

#define SHOW_HEX_LIMIT 65536
#define SHOW_DISASM_LIMIT 2000
/* Markdown output: rows of a table before "... N more rows", the bytes a hex
 * page shows, and the instruction cap of --all-rows. */
#define TABLE_ROW_LIMIT 2000
#define TABLE_HEX_LIMIT 4096
#define ALL_ROWS_DISASM_LIMIT 100000

typedef enum output_style { STYLE_TABLE = 0, STYLE_PLAIN } output_style;

typedef struct options {
    const char *input, *show, *hex, *disasm, *mode, *extract, *output;
    int info, list, json, all, all_rows, plain;
} options;

/* How --info / --show / --all print a page. */
typedef struct page_style {
    output_style style;
    int all_rows;
} page_style;

/* ----------------------------------------------------------- argument use */

char **xxfv_utf8_arguments(int argc, char **argv, int *out_argc)
{
#ifdef _WIN32
    int count = 0, i;
    LPWSTR *wide = CommandLineToArgvW(GetCommandLineW(), &count);
    char **result;
    if (!wide) {
        *out_argc = argc;
        return argv;
    }
    result = (char **)calloc((size_t)count + 1, sizeof(char *));
    if (!result) {
        LocalFree(wide);
        *out_argc = argc;
        return argv;
    }
    for (i = 0; i < count; ++i) {
        int size = WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, NULL, 0, NULL, NULL);
        result[i] = size > 0 ? (char *)malloc((size_t)size) : NULL;
        if (!result[i] || !WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, result[i], size, NULL, NULL)) {
            int k;
            for (k = 0; k <= i; ++k) free(result[k]);
            free(result);
            LocalFree(wide);
            *out_argc = argc;
            return argv;
        }
    }
    LocalFree(wide);
    *out_argc = count;
    return result;
#else
    *out_argc = argc;
    return argv;
#endif
}

void xxfv_free_arguments(char **arguments, char **argv)
{
    size_t i;
    if (!arguments || arguments == argv) return;
    for (i = 0; arguments[i]; ++i) free(arguments[i]);
    free(arguments);
}

/* ---------------------------------------------------------------- output */

static void write_text(const xxfv_text *text)
{
    if (text->data && text->size) fwrite(text->data, 1, text->size, stdout);
}

static void usage(const xxfv_app *app, FILE *out)
{
    fprintf(out,
            "%s %s - %s\n"
            "Usage: %s [options] FILE\n"
            "  --info                 the Overview page (default)\n"
            "  --list                 every page path\n"
            "  --show PATH            one page (PATH from --list, or #ID)\n"
            "  --all                  every page in tree order (with --json: one --show object per line)\n"
            "  --all-rows             no row cap: long tables, hex pages and disassembly in full\n"
            "  --plain                space-aligned columns instead of Markdown tables\n"
            "  --json                 JSON output\n"
            "  --hex OFFSET[:SIZE]    hex dump of file bytes (SIZE default 256)\n"
            "  --disasm ADDRESS[:SIZE]  disassembly at a virtual address or 'entry' (SIZE default 64)\n"
            "  --mode MODE            disassembly mode:",
            app->name, app->version, app->description, app->program);
    {
        size_t i;
        for (i = 0; i < xxfv_disasm_mode_count(); ++i) fprintf(out, " %s", xxfv_disasm_mode_name(i));
    }
    fprintf(out,
            "\n"
            "  --extract PATH -o FILE write the bytes of a page to FILE\n"
            "  --help, --version\n"
            "Pages print as Markdown tables (a heading line, the table, a 'Rows: N' line); tables\n"
            "longer than %d rows end with '... N more rows' unless --all-rows is given.\n"
            "Exit codes: 0 ok, 1 not a %s file or a page could not be read, 2 usage, 3 input or path not found.\n",
            TABLE_ROW_LIMIT,
            app->primary ? app->primary : "supported");
}

static void json_range(xxfv_text *out, const xxfv_range *range)
{
    xxfv_text_puts(out, "{\"offset\":");
    if (range->offset >= 0) xxfv_text_printf(out, "%lld", (long long)range->offset);
    else xxfv_text_puts(out, "null");
    xxfv_text_printf(out, ",\"size\":%lld,\"address\":", (long long)(range->size > 0 ? range->size : 0));
    if (range->address != XXFV_NO_ADDRESS) xxfv_text_printf(out, "%llu", (unsigned long long)range->address);
    else xxfv_text_puts(out, "null");
    xxfv_text_puts(out, "}");
}

/* Column-aligned text table; long cells are not cut. */
static void text_table(xxfv_text *out, const xxfv_content *content)
{
    size_t *width, row, column;
    if (!content->columns) return;
    width = (size_t *)calloc(content->columns, sizeof(size_t));
    if (!width) {
        out->failed = 1;
        return;
    }
    for (column = 0; column < content->columns; ++column) width[column] = strlen(content->titles[column]);
    for (row = 0; row < content->rows; ++row)
        for (column = 0; column < content->columns; ++column) {
            size_t n = strlen(xxfv_content_cell(content, row, column));
            if (n > 48) n = 48; /* very long cells do not widen the column */
            if (n > width[column]) width[column] = n;
        }
    for (column = 0; column < content->columns; ++column) {
        if (column + 1 < content->columns) xxfv_text_printf(out, "%-*s  ", (int)width[column], content->titles[column]);
        else xxfv_text_printf(out, "%s\n", content->titles[column]);
    }
    for (row = 0; row < content->rows; ++row)
        for (column = 0; column < content->columns; ++column) {
            if (column + 1 < content->columns) xxfv_text_printf(out, "%-*s  ", (int)width[column], xxfv_content_cell(content, row, column));
            else xxfv_text_printf(out, "%s\n", xxfv_content_cell(content, row, column));
        }
    free(width);
}

static xxfv_status disasm_text(xxfv_document *document, size_t mode, int64_t offset, int64_t size, size_t limit, int json, xxfv_text *out)
{
    xxfv_instruction *list = NULL;
    size_t count = 0, i;
    xxfv_status status = xxfv_disassemble(document, mode, offset, size, limit, &list, &count);
    if (status != XXFV_OK) return status;
    if (json) {
        xxfv_text_puts(out, "[");
        for (i = 0; i < count; ++i) {
            xxfv_text_printf(out, "%s{\"offset\":%lld,\"address\":", i ? "," : "", (long long)list[i].offset);
            if (list[i].address != XXFV_NO_ADDRESS) xxfv_text_printf(out, "%llu", (unsigned long long)list[i].address);
            else xxfv_text_puts(out, "null");
            xxfv_text_printf(out, ",\"size\":%u,\"bytes\":", list[i].size);
            xxfv_text_json(out, list[i].bytes);
            xxfv_text_puts(out, ",\"text\":");
            xxfv_text_json(out, list[i].text);
            xxfv_text_puts(out, "}");
        }
        xxfv_text_puts(out, "]");
    } else {
        for (i = 0; i < count; ++i) {
            if (list[i].address != XXFV_NO_ADDRESS) xxfv_text_printf(out, "%016llX  ", (unsigned long long)list[i].address);
            else xxfv_text_printf(out, "%016llX  ", (unsigned long long)list[i].offset);
            xxfv_text_printf(out, "%-24s %s\n", list[i].bytes, list[i].text);
        }
    }
    free(list);
    return XXFV_OK;
}

static xxfv_status hex_json(xxfv_document *document, int64_t offset, int64_t size, xxfv_text *out)
{
    uint8_t buffer[4096];
    int64_t done = 0;
    xxfv_text_printf(out, "{\"offset\":%lld,\"size\":%lld,\"hex\":\"", (long long)offset, (long long)size);
    while (done < size) {
        size_t n = (size_t)(size - done < (int64_t)sizeof(buffer) ? size - done : (int64_t)sizeof(buffer)), i;
        if (!xxfv_read(document, offset + done, buffer, n)) {
            /* a range past the end of a damaged file: keep the JSON valid */
            xxfv_text_puts(out, "\"}");
            return XXFV_INPUT_ERROR;
        }
        for (i = 0; i < n; ++i) xxfv_text_printf(out, "%02x", buffer[i]);
        done += (int64_t)n;
    }
    xxfv_text_puts(out, "\"}");
    return XXFV_OK;
}

/* -------------------------------------------------------------- markdown */

/* Length of a valid UTF-8 sequence at p (0 when invalid). */
static size_t md_utf8_length(const unsigned char *p)
{
    if (p[0] < 0x80) return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) return (p[1] & 0xC0) == 0x80 ? 2 : 0;
    if (p[0] >= 0xE0 && p[0] <= 0xEF) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80) return 0;
        if ((p[0] == 0xE0 && p[1] < 0xA0) || (p[0] == 0xED && p[1] > 0x9F)) return 0;
        return 3;
    }
    if (p[0] >= 0xF0 && p[0] <= 0xF4) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80) return 0;
        if ((p[0] == 0xF0 && p[1] < 0x90) || (p[0] == 0xF4 && p[1] > 0x8F)) return 0;
        return 4;
    }
    return 0;
}

/* One Markdown table cell: '|' as "\|", '\' as "\\", line breaks and tabs
 * as \n \r \t, other control characters and bytes that are not UTF-8 as
 * \xNN, so every row stays one valid UTF-8 line (the CXDataStructs
 * console's escaping). */
static void md_cell(xxfv_text *out, const char *text)
{
    const unsigned char *p = (const unsigned char *)(text ? text : ""), *run = p;
    while (*p) {
        unsigned char c = *p;
        char escape[8];
        size_t length = md_utf8_length(p);
        if (length && c != '|' && c != '\\' && c >= 0x20 && c != 0x7F) {
            p += length;
            continue;
        }
        xxfv_text_append(out, (const char *)run, (size_t)(p - run));
        if (c == '|') xxfv_text_puts(out, "\\|");
        else if (c == '\\') xxfv_text_puts(out, "\\\\");
        else if (c == '\n') xxfv_text_puts(out, "\\n");
        else if (c == '\r') xxfv_text_puts(out, "\\r");
        else if (c == '\t') xxfv_text_puts(out, "\\t");
        else {
            snprintf(escape, sizeof(escape), "\\x%02X", (unsigned)c);
            xxfv_text_puts(out, escape);
        }
        run = ++p;
    }
    xxfv_text_append(out, (const char *)run, (size_t)(p - run));
}

/* A decimal (optionally signed, optionally with a fraction) or 0x-hex number. */
static int md_is_number(const char *p)
{
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        if (!*p) return 0;
        for (; *p; ++p)
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F'))) return 0;
        return 1;
    }
    if (*p == '-') ++p;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') ++p;
    if (*p == '.') {
        ++p;
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') ++p;
    }
    return !*p;
}

/* Right-aligned when every non-empty cell is a number. Field/Value/Comment
 * pages keep their values left-aligned; structure pages align the relative
 * offset, file offset and size columns, as CXDataStructs does. */
static int md_numeric_column(const xxfv_content *content, size_t column)
{
    size_t row;
    int any = 0;
    if (content->view == XXFV_VIEW_FIELDS) return 0;
    if (content->view == XXFV_VIEW_STRUCT && (column < 2 || column > 4)) return 0;
    for (row = 0; row < content->rows; ++row) {
        const char *cell = xxfv_content_cell(content, row, column);
        if (!cell[0]) continue;
        if (!md_is_number(cell)) return 0;
        any = 1;
    }
    return any;
}

/* "### PATH (view; offset 0x..; size 0x..; address 0x..)": the range of the
 * content, else the page's range in the tree. */
static void md_heading(xxfv_text *out, const char *path, xxfv_view view, const xxfv_range *range)
{
    xxfv_text_printf(out, "### %s (%s", path, xxfv_view_name(view));
    if (range->offset >= 0) xxfv_text_printf(out, "; offset 0x%llX", (unsigned long long)range->offset);
    if (range->offset >= 0 && range->size > 0) xxfv_text_printf(out, "; size 0x%llX", (unsigned long long)range->size);
    if (range->address != XXFV_NO_ADDRESS) xxfv_text_printf(out, "; address 0x%llX", (unsigned long long)range->address);
    xxfv_text_puts(out, ")\n");
}

static void md_more(xxfv_text *out, const char *what, size_t more, const char *path)
{
    xxfv_text_printf(out, "... %zu more %s (use --show \"%s\" --all-rows)\n", more, what, path);
}

/* The header row, the |---|---:| row, the rows (capped unless all_rows), then
 * "... N more rows" when capped and "Rows: N" (all rows of the page). */
static void md_table(xxfv_text *out, const xxfv_content *content, const char *path, int all_rows)
{
    size_t row, column, shown = content->rows;
    if (!all_rows && shown > TABLE_ROW_LIMIT) shown = TABLE_ROW_LIMIT;
    if (!content->columns) {
        xxfv_text_puts(out, "No rows.\nRows: 0\n");
        return;
    }
    xxfv_text_puts(out, "|");
    for (column = 0; column < content->columns; ++column) {
        xxfv_text_puts(out, " ");
        md_cell(out, content->titles[column]);
        xxfv_text_puts(out, " |");
    }
    xxfv_text_puts(out, "\n|");
    for (column = 0; column < content->columns; ++column) xxfv_text_puts(out, md_numeric_column(content, column) ? "---:|" : "---|");
    xxfv_text_puts(out, "\n");
    for (row = 0; row < shown; ++row) {
        xxfv_text_puts(out, "|");
        for (column = 0; column < content->columns; ++column) {
            xxfv_text_puts(out, " ");
            md_cell(out, xxfv_content_cell(content, row, column));
            xxfv_text_puts(out, " |");
        }
        xxfv_text_puts(out, "\n");
        if (out->size > (1u << 20)) {
            write_text(out);
            out->size = 0;
            if (out->data) out->data[0] = 0;
        }
    }
    if (shown < content->rows) md_more(out, "rows", content->rows - shown, path);
    if (!content->rows) xxfv_text_puts(out, "No rows.\n");
    if (shown < content->rows) xxfv_text_printf(out, "Rows: %zu (%zu shown)\n", content->rows, shown);
    else xxfv_text_printf(out, "Rows: %zu\n", content->rows);
}

/* A hex page: | Offset | Hex | Text |, 16 bytes a row, capped. */
static xxfv_status md_hex(xxfv_document *document, const xxfv_range *range, int all_rows, xxfv_text *out)
{
    int64_t size = range->size, limit = all_rows ? SHOW_HEX_LIMIT : TABLE_HEX_LIMIT, shown, position, rows = 0;
    int64_t file_size = xxfv_document_size(document);
    int digits;
    if (range->offset < 0 || range->offset >= file_size || size <= 0) {
        xxfv_text_puts(out, "No bytes in the file.\n");
        return XXFV_OK;
    }
    if (size > file_size - range->offset) size = file_size - range->offset;
    shown = size > limit ? limit : size;
    digits = range->offset + size > 0xFFFFFFFFll ? 16 : 8;
    xxfv_text_puts(out, "| Offset | Hex | Text |\n|---:|---|---|\n");
    for (position = 0; position < shown; position += 16) {
        unsigned char bytes[16];
        char text[17];
        size_t n = (size_t)(shown - position < 16 ? shown - position : 16), i;
        if (!xxfv_read(document, range->offset + position, bytes, n)) {
            xxfv_text_printf(out, "Rows: %lld\nBytes at 0x%llX cannot be read.\n", (long long)rows, (unsigned long long)(range->offset + position));
            return XXFV_INPUT_ERROR;
        }
        xxfv_text_printf(out, "| 0x%0*llX |", digits, (unsigned long long)(range->offset + position));
        for (i = 0; i < n; ++i) xxfv_text_printf(out, " %02X", bytes[i]);
        xxfv_text_puts(out, " | ");
        for (i = 0; i < n; ++i) text[i] = bytes[i] >= 0x20 && bytes[i] < 0x7F ? (char)bytes[i] : '.';
        text[n] = 0;
        md_cell(out, text);
        xxfv_text_puts(out, " |\n");
        ++rows;
    }
    xxfv_text_printf(out, "Rows: %lld\n", (long long)rows);
    if (shown < size)
        xxfv_text_printf(out, "Bytes: %lld of %lld shown; the rest: --hex 0x%llX:0x%llX\n", (long long)shown, (long long)size,
                         (unsigned long long)(range->offset + shown), (unsigned long long)(size - shown));
    else xxfv_text_printf(out, "Bytes: %lld\n", (long long)size);
    return out->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

/* A disassembly page: | Address | Offset | Bytes | Instruction |. */
static xxfv_status md_disasm(xxfv_document *document, size_t mode, const xxfv_range *range, const char *path, int all_rows, xxfv_text *out)
{
    xxfv_instruction *list = NULL;
    size_t count = 0, i, limit = all_rows ? ALL_ROWS_DISASM_LIMIT : SHOW_DISASM_LIMIT;
    xxfv_status status;
    if (!xxfv_range_has_bytes(range)) {
        xxfv_text_puts(out, "No bytes in the file to disassemble.\n");
        return XXFV_OK;
    }
    status = xxfv_disassemble(document, mode, range->offset, range->size, limit, &list, &count);
    if (status != XXFV_OK) {
        xxfv_text_printf(out, "No instructions: %s (mode %s).\n", xxfv_status_name(status), mode < xxfv_disasm_mode_count() ? xxfv_disasm_mode_name(mode) : "none");
        return status;
    }
    xxfv_text_puts(out, "| Address | Offset | Bytes | Instruction |\n|---:|---:|---|---|\n");
    for (i = 0; i < count; ++i) {
        xxfv_text_puts(out, "| ");
        if (list[i].address != XXFV_NO_ADDRESS) xxfv_text_printf(out, "0x%llX", (unsigned long long)list[i].address);
        xxfv_text_printf(out, " | 0x%llX | ", (unsigned long long)list[i].offset);
        md_cell(out, list[i].bytes);
        xxfv_text_puts(out, " | ");
        md_cell(out, list[i].text);
        xxfv_text_puts(out, " |\n");
    }
    if (!count) xxfv_text_puts(out, "No rows.\n");
    if (count == limit && list[count - 1].offset + (int64_t)list[count - 1].size < range->offset + range->size) {
        int64_t next = list[count - 1].offset + (int64_t)list[count - 1].size;
        xxfv_text_printf(out, "... more instructions from offset 0x%llX (%lld bytes left; use --show \"%s\" --all-rows, or --disasm ADDRESS:SIZE)\n",
                         (unsigned long long)next, (long long)(range->offset + range->size - next), path);
    }
    xxfv_text_printf(out, "Rows: %zu\n", count);
    free(list);
    return out->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

/* A text page: the text in a fenced block (never empty). */
static void md_text(xxfv_text *out, const char *text)
{
    const char *fence = text && strstr(text, "```") ? "~~~~" : "```";
    if (!text || !text[0]) {
        xxfv_text_puts(out, "(empty text)\n");
        return;
    }
    xxfv_text_printf(out, "%stext\n", fence);
    xxfv_text_puts(out, text);
    if (out->size && out->data[out->size - 1] != '\n') xxfv_text_puts(out, "\n");
    xxfv_text_printf(out, "%s\n", fence);
}

/* ----------------------------------------------------------------- pages */

static int print_info(xxfv_document *document, const xxfv_app *app, int json, const page_style *style)
{
    xxfv_content content;
    xxfv_text out;
    size_t row, overview = xxfv_node_child(document, XXFV_ROOT, 0);
    xxfv_status status = xxfv_node_fill(document, overview, &content);
    xxfv_text_init(&out);
    if (json) {
        const xxfv_provider *format = xxfv_document_format_provider(document);
        xxfv_text_puts(&out, "{\"program\":");
        xxfv_text_json(&out, app->name);
        xxfv_text_puts(&out, ",\"file\":");
        xxfv_text_json(&out, xxfv_document_path(document));
        xxfv_text_printf(&out, ",\"size\":%lld,\"type\":", (long long)xxfv_document_size(document));
        xxfv_text_json(&out, xxfv_document_type_name(document));
        xxfv_text_puts(&out, ",\"provider\":");
        xxfv_text_json(&out, format ? format->name : "generic");
        xxfv_text_printf(&out, ",\"primary\":%s,\"note\":", xxfv_document_is_primary(document) ? "true" : "false");
        xxfv_text_json(&out, xxfv_document_primary_note(document));
        xxfv_text_printf(&out, ",\"pages\":%zu,\"fields\":[", xxfv_node_children(document, XXFV_ROOT));
        for (row = 0; status == XXFV_OK && row < content.rows; ++row) {
            xxfv_text_puts(&out, row ? ",{\"name\":" : "{\"name\":");
            xxfv_text_json(&out, xxfv_content_cell(&content, row, 0));
            xxfv_text_puts(&out, ",\"value\":");
            xxfv_text_json(&out, xxfv_content_cell(&content, row, 1));
            xxfv_text_puts(&out, ",\"comment\":");
            xxfv_text_json(&out, xxfv_content_cell(&content, row, 2));
            xxfv_text_puts(&out, "}");
        }
        xxfv_text_puts(&out, "]}\n");
    } else if (style->style == STYLE_TABLE) {
        char *path = xxfv_node_path(document, overview);
        const xxfv_node *node = xxfv_node_get(document, overview);
        md_heading(&out, path ? path : "Overview", status == XXFV_OK ? content.view : XXFV_VIEW_FIELDS, status == XXFV_OK && content.range.offset >= 0 ? &content.range : &node->range);
        if (status != XXFV_OK) xxfv_text_printf(&out, "Error: %s\n", xxfv_status_name(status));
        else {
            if (content.note && content.note[0]) xxfv_text_printf(&out, "Note: %s\n", content.note);
            md_table(&out, &content, path ? path : "Overview", style->all_rows);
        }
        free(path);
    } else {
        for (row = 0; status == XXFV_OK && row < content.rows; ++row) {
            const char *comment = xxfv_content_cell(&content, row, 2);
            xxfv_text_printf(&out, "%-20s %s%s%s%s\n", xxfv_content_cell(&content, row, 0), xxfv_content_cell(&content, row, 1), comment[0] ? "  (" : "", comment,
                             comment[0] ? ")" : "");
        }
    }
    write_text(&out);
    xxfv_text_free(&out);
    xxfv_content_free(&content);
    return status == XXFV_OK ? 0 : EXIT_PARTIAL;
}

static void list_node(xxfv_document *document, size_t id, int depth, int json, int *first, xxfv_text *out)
{
    size_t i, count = xxfv_node_children(document, id);
    for (i = 0; i < count; ++i) {
        size_t child = xxfv_node_child(document, id, i);
        const xxfv_node *node = xxfv_node_get(document, child);
        if (json) {
            char *path = xxfv_node_path(document, child);
            xxfv_text_printf(out, "%s{\"id\":%zu,\"path\":", *first ? "" : ",", child);
            xxfv_text_json(out, path ? path : "");
            xxfv_text_puts(out, ",\"view\":");
            xxfv_text_json(out, xxfv_view_name(node->view));
            xxfv_text_puts(out, ",\"range\":");
            json_range(out, &node->range);
            xxfv_text_printf(out, ",\"warning\":%s}", (node->flags & (XXFV_NODE_WARNING | XXFV_NODE_ERROR)) ? "true" : "false");
            free(path);
            *first = 0;
        } else {
            xxfv_text_printf(out, "%*s%s", depth * 2, "", node->title);
            if (node->range.offset >= 0 && node->range.size > 0)
                xxfv_text_printf(out, "  [0x%llX:0x%llX]", (unsigned long long)node->range.offset, (unsigned long long)node->range.size);
            if (node->flags & (XXFV_NODE_WARNING | XXFV_NODE_ERROR)) xxfv_text_puts(out, "  (!)");
            xxfv_text_puts(out, "\n");
        }
        if (out->size > (1u << 20)) {
            write_text(out);
            out->size = 0;
            if (out->data) out->data[0] = 0;
        }
        list_node(document, child, depth + 1, json, first, out);
    }
}

static int print_list(xxfv_document *document, int json)
{
    xxfv_text out;
    int first = 1;
    xxfv_text_init(&out);
    if (json) xxfv_text_puts(&out, "[");
    list_node(document, XXFV_ROOT, 0, json, &first, &out);
    if (json) xxfv_text_puts(&out, "]\n");
    write_text(&out);
    xxfv_text_free(&out);
    return 0;
}

/* One page to stdout. JSON and --plain print as they always did; the table
 * style prints a heading line, then a table, text, hex dump or disassembly. */
static int show_page(xxfv_document *document, size_t id, const char *path, size_t mode, int json, const page_style *style, int in_all)
{
    size_t row, column;
    xxfv_content content;
    xxfv_text out;
    xxfv_status status;
    int result = 0;
    status = xxfv_node_fill(document, id, &content);
    xxfv_text_init(&out);
    if (status != XXFV_OK) {
        fprintf(stderr, "error: %s: %s\n", path, xxfv_status_name(status));
        if (json && in_all) {
            /* --all --json: a page that cannot be read still has its line */
            xxfv_text_puts(&out, "{\"path\":");
            xxfv_text_json(&out, path);
            xxfv_text_puts(&out, ",\"error\":");
            xxfv_text_json(&out, xxfv_status_name(status));
            xxfv_text_puts(&out, "}\n");
        } else if (!json && style->style == STYLE_TABLE) {
            const xxfv_node *node = xxfv_node_get(document, id);
            md_heading(&out, path, node->view, &node->range);
            xxfv_text_printf(&out, "Error: %s\n", xxfv_status_name(status));
        }
        write_text(&out);
        xxfv_text_free(&out);
        xxfv_content_free(&content);
        return EXIT_PARTIAL;
    }
    if (json) {
        char *full = xxfv_node_path(document, id);
        xxfv_text_puts(&out, "{\"path\":");
        xxfv_text_json(&out, full ? full : path);
        free(full);
        xxfv_text_puts(&out, ",\"view\":");
        xxfv_text_json(&out, xxfv_view_name(content.view));
        xxfv_text_puts(&out, ",\"note\":");
        xxfv_text_json(&out, content.note ? content.note : "");
        xxfv_text_puts(&out, ",\"range\":");
        json_range(&out, &content.range);
        xxfv_text_puts(&out, ",\"columns\":[");
        for (column = 0; column < content.columns; ++column) {
            if (column) xxfv_text_puts(&out, ",");
            xxfv_text_json(&out, content.titles[column]);
        }
        xxfv_text_puts(&out, "],\"rows\":[");
        for (row = 0; row < content.rows; ++row) {
            xxfv_text_puts(&out, row ? ",[" : "[");
            for (column = 0; column < content.columns; ++column) {
                if (column) xxfv_text_puts(&out, ",");
                xxfv_text_json(&out, xxfv_content_cell(&content, row, column));
            }
            xxfv_text_puts(&out, "]");
        }
        xxfv_text_puts(&out, "]");
        if (content.view == XXFV_VIEW_TEXT) {
            xxfv_text_puts(&out, ",\"text\":");
            xxfv_text_json(&out, content.text ? content.text : "");
        } else if (content.view == XXFV_VIEW_HEX && xxfv_range_has_bytes(&content.range)) {
            xxfv_text_puts(&out, ",\"data\":");
            if (hex_json(document, content.range.offset, content.range.size > SHOW_HEX_LIMIT ? SHOW_HEX_LIMIT : content.range.size, &out) != XXFV_OK) result = EXIT_PARTIAL;
        } else if (content.view == XXFV_VIEW_DISASM && xxfv_range_has_bytes(&content.range)) {
            xxfv_status disasm;
            xxfv_text_puts(&out, ",\"instructions\":");
            disasm = disasm_text(document, mode, content.range.offset, content.range.size, SHOW_DISASM_LIMIT, 1, &out);
            if (disasm != XXFV_OK) {
                xxfv_text_puts(&out, "[]");
                /* --all: an architecture without a disassembler is not an error */
                if (!in_all || disasm != XXFV_UNSUPPORTED) result = EXIT_PARTIAL;
            }
        }
        xxfv_text_puts(&out, "}\n");
    } else if (style->style == STYLE_TABLE) {
        md_heading(&out, path, content.view, content.range.offset >= 0 ? &content.range : &xxfv_node_get(document, id)->range);
        if (content.note && content.note[0]) xxfv_text_printf(&out, "Note: %s\n", content.note);
        if (content.view == XXFV_VIEW_TEXT) md_text(&out, content.text);
        else if (content.view == XXFV_VIEW_HEX) {
            if (md_hex(document, &content.range, style->all_rows, &out) != XXFV_OK) result = EXIT_PARTIAL;
        } else if (content.view == XXFV_VIEW_DISASM) {
            xxfv_status disasm = md_disasm(document, mode, &content.range, path, style->all_rows, &out);
            if (disasm != XXFV_OK && (!in_all || disasm != XXFV_UNSUPPORTED)) result = EXIT_PARTIAL;
        } else md_table(&out, &content, path, style->all_rows);
    } else {
        if (content.note && content.note[0]) xxfv_text_printf(&out, "; %s\n", content.note);
        if (content.view == XXFV_VIEW_TEXT) {
            xxfv_text_puts(&out, content.text ? content.text : "");
            if (out.size && out.data[out.size - 1] != '\n') xxfv_text_puts(&out, "\n");
        } else if (content.view == XXFV_VIEW_HEX) {
            if (xxfv_range_has_bytes(&content.range)) {
                if (content.range.size > SHOW_HEX_LIMIT) xxfv_text_printf(&out, "; first %d of %lld bytes\n", SHOW_HEX_LIMIT, (long long)content.range.size);
                if (xxfv_hex_dump(document, content.range.offset, content.range.size, SHOW_HEX_LIMIT, &out) != XXFV_OK) result = EXIT_PARTIAL;
            }
        } else if (content.view == XXFV_VIEW_DISASM) {
            if (xxfv_range_has_bytes(&content.range)) {
                xxfv_status disasm = disasm_text(document, mode, content.range.offset, content.range.size, SHOW_DISASM_LIMIT, 0, &out);
                if (disasm != XXFV_OK && (!in_all || disasm != XXFV_UNSUPPORTED)) result = EXIT_PARTIAL;
            }
        } else text_table(&out, &content);
    }
    if (out.failed) result = EXIT_PARTIAL;
    write_text(&out);
    xxfv_text_free(&out);
    xxfv_content_free(&content);
    return result;
}

static int print_show(xxfv_document *document, const char *path, size_t mode, int json, const page_style *style)
{
    size_t id = xxfv_node_find(document, path);
    char *full;
    int result;
    if (id == XXFV_NO_NODE || id == XXFV_ROOT) {
        fprintf(stderr, "error: no page %s (see --list)\n", path);
        return EXIT_INPUT;
    }
    /* JSON and --plain keep the old output; the heading uses the full path */
    full = json || style->style == STYLE_PLAIN ? NULL : xxfv_node_path(document, id);
    result = show_page(document, id, full ? full : path, mode, json, style, 0);
    free(full);
    return result;
}

/* Every page below id in tree order (the --list order). */
static int print_all_node(xxfv_document *document, size_t id, size_t mode, int json, const page_style *style, size_t *printed)
{
    size_t i, count = xxfv_node_children(document, id);
    int result = 0;
    for (i = 0; i < count; ++i) {
        size_t child = xxfv_node_child(document, id, i);
        char *path = xxfv_node_path(document, child);
        int r;
        if (!json && *printed) fputs("\n", stdout);
        if (!json && style->style == STYLE_PLAIN) printf("== %s ==\n", path ? path : "?");
        r = show_page(document, child, path ? path : "?", mode, json, style, 1);
        fflush(stdout);
        ++*printed;
        if (r > result) result = r;
        free(path);
        r = print_all_node(document, child, mode, json, style, printed);
        if (r > result) result = r;
    }
    return result;
}

static int print_all(xxfv_document *document, size_t mode, int json, const page_style *style)
{
    size_t printed = 0;
    return print_all_node(document, XXFV_ROOT, mode, json, style, &printed);
}

/* "A[:S]" with A a number (or "entry" when allowed). */
static int parse_spec(xxfv_document *document, const char *spec, int allow_entry, uint64_t *start, uint64_t *size, uint64_t default_size)
{
    char head[64];
    const char *colon = strchr(spec, ':');
    size_t length = colon ? (size_t)(colon - spec) : strlen(spec);
    if (length >= sizeof(head)) return 0;
    memcpy(head, spec, length);
    head[length] = 0;
    if (allow_entry && !strcmp(head, "entry")) {
        *start = xxfv_document_entry(document);
        if (*start == XXFV_NO_ADDRESS) return 0;
    } else if (!xxfv_parse_u64(head, start)) return 0;
    *size = default_size;
    if (colon && (!xxfv_parse_u64(colon + 1, size) || !*size)) return 0;
    return 1;
}

int xxfv_console_main(const xxfv_app *app, int argc, char **argv)
{
    options o;
    int i, result = 0;
    xxfv_document *document = NULL;
    xxfv_open_options open_options;
    char error[512];
    size_t mode;
    page_style style;
    memset(&o, 0, sizeof(o));
#ifdef _WIN32
    (void)_setmode(_fileno(stdout), _O_BINARY);
    SetConsoleOutputCP(CP_UTF8);
#endif
    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
#define NEXT(field)                                                         \
    do {                                                                    \
        if (i + 1 >= argc) {                                                \
            fprintf(stderr, "error: %s needs a value\n", a);                \
            return EXIT_USAGE;                                              \
        }                                                                   \
        o.field = argv[++i];                                                \
    } while (0)
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage(app, stdout);
            return 0;
        } else if (!strcmp(a, "--version")) {
            printf("%s %s (xxformatviewer %s)\n", app->name, app->version, XXFORMATVIEWER_VERSION);
            return 0;
        } else if (!strcmp(a, "--info")) o.info = 1;
        else if (!strcmp(a, "--list")) o.list = 1;
        else if (!strcmp(a, "--json")) o.json = 1;
        else if (!strcmp(a, "--all")) o.all = 1;
        else if (!strcmp(a, "--all-rows")) o.all_rows = 1;
        else if (!strcmp(a, "--plain")) o.plain = 1;
        else if (!strcmp(a, "--show")) NEXT(show);
        else if (!strcmp(a, "--hex")) NEXT(hex);
        else if (!strcmp(a, "--disasm")) NEXT(disasm);
        else if (!strcmp(a, "--mode")) NEXT(mode);
        else if (!strcmp(a, "--extract")) NEXT(extract);
        else if (!strcmp(a, "-o") || !strcmp(a, "--output")) NEXT(output);
        else if (a[0] == '-' && a[1]) {
            fprintf(stderr, "error: unknown option %s\n", a);
            usage(app, stderr);
            return EXIT_USAGE;
        } else if (!o.input) o.input = a;
        else {
            fprintf(stderr, "error: more than one input file\n");
            return EXIT_USAGE;
        }
#undef NEXT
    }
    if (!o.input) {
        usage(app, stderr);
        return EXIT_USAGE;
    }
    if (o.extract && !o.output) {
        fprintf(stderr, "error: --extract needs -o FILE\n");
        return EXIT_USAGE;
    }
    if (o.output && !o.extract) {
        fprintf(stderr, "error: -o is used with --extract\n");
        return EXIT_USAGE;
    }
    if (!o.info && !o.list && !o.show && !o.all && !o.hex && !o.disasm && !o.extract) o.info = 1;
    style.style = o.plain ? STYLE_PLAIN : STYLE_TABLE;
    style.all_rows = o.all_rows;

    memset(&open_options, 0, sizeof(open_options));
    open_options.primary = app->primary;
    if (xxfv_document_open(o.input, &open_options, &document, error, sizeof(error)) != XXFV_OK) {
        fprintf(stderr, "error: %s\n", error[0] ? error : "cannot open the input");
        return EXIT_INPUT;
    }
    mode = xxfv_disasm_default_mode(document);
    if (o.mode) {
        size_t m;
        for (m = 0; m < xxfv_disasm_mode_count() && strcmp(xxfv_disasm_mode_name(m), o.mode); ++m) {
        }
        if (m == xxfv_disasm_mode_count()) {
            fprintf(stderr, "error: unknown mode %s\n", o.mode);
            xxfv_document_close(document);
            return EXIT_USAGE;
        }
        mode = m;
    }
    if (!xxfv_document_is_primary(document)) fprintf(stderr, "warning: %s\n", xxfv_document_primary_note(document));

    if (o.info && !result) result = print_info(document, app, o.json, &style);
    if (o.list && result != EXIT_INPUT) {
        int r = print_list(document, o.json);
        if (r > result) result = r;
    }
    if (o.show && result != EXIT_INPUT) {
        int r = print_show(document, o.show, mode, o.json, &style);
        if (r > result) result = r;
    }
    if (o.all && result != EXIT_INPUT) {
        int r = print_all(document, mode, o.json, &style);
        if (r > result) result = r;
    }
    if (o.hex && result != EXIT_INPUT) {
        uint64_t offset, size;
        if (!parse_spec(document, o.hex, 0, &offset, &size, 256)) {
            fprintf(stderr, "error: bad --hex %s\n", o.hex);
            result = EXIT_USAGE;
        } else if (offset >= (uint64_t)xxfv_document_size(document)) {
            fprintf(stderr, "error: offset 0x%llX is outside the file\n", (unsigned long long)offset);
            result = EXIT_INPUT;
        } else {
            xxfv_text out;
            int64_t left = xxfv_document_size(document) - (int64_t)offset;
            int64_t count = size > (uint64_t)left ? left : (int64_t)size;
            xxfv_text_init(&out);
            if (o.json) {
                if (hex_json(document, (int64_t)offset, count, &out) == XXFV_OK) xxfv_text_puts(&out, "\n");
            } else (void)xxfv_hex_dump(document, (int64_t)offset, count, 0, &out);
            write_text(&out);
            xxfv_text_free(&out);
        }
    }
    if (o.disasm && result != EXIT_INPUT && result != EXIT_USAGE) {
        uint64_t address, size;
        if (!parse_spec(document, o.disasm, 1, &address, &size, 64)) {
            fprintf(stderr, "error: bad --disasm %s\n", o.disasm);
            result = EXIT_USAGE;
        } else {
            int64_t offset = xxfv_document_address_to_offset(document, address);
            if (offset < 0) {
                fprintf(stderr, "error: address 0x%llX is not in the file\n", (unsigned long long)address);
                result = EXIT_INPUT;
            } else {
                xxfv_text out;
                xxfv_status status;
                xxfv_text_init(&out);
                status = disasm_text(document, mode, offset, (int64_t)size, SHOW_DISASM_LIMIT, o.json, &out);
                if (o.json) xxfv_text_puts(&out, "\n");
                write_text(&out);
                xxfv_text_free(&out);
                if (status != XXFV_OK) {
                    fprintf(stderr, "error: disassembly: %s\n", xxfv_status_name(status));
                    if (result < EXIT_PARTIAL) result = EXIT_PARTIAL;
                }
            }
        }
    }
    if (o.extract && result != EXIT_INPUT && result != EXIT_USAGE) {
        size_t id = xxfv_node_find(document, o.extract);
        if (id == XXFV_NO_NODE || id == XXFV_ROOT) {
            fprintf(stderr, "error: no page %s (see --list)\n", o.extract);
            result = EXIT_INPUT;
        } else {
            xxfv_status status = xxfv_node_extract(document, id, o.output, error, sizeof(error));
            if (status != XXFV_OK) {
                fprintf(stderr, "error: %s\n", error[0] ? error : xxfv_status_name(status));
                result = status == XXFV_UNSUPPORTED ? EXIT_PARTIAL : EXIT_INPUT;
            } else if (!o.json) {
                const xxfv_node *node = xxfv_node_get(document, id);
                fprintf(stderr, "wrote %lld bytes to %s\n", (long long)node->range.size, o.output);
            }
        }
    }
    if (!result && !xxfv_document_is_primary(document)) result = EXIT_PARTIAL;
    fflush(stdout);
    xxfv_document_close(document);
    xxfv_shutdown();
    return result;
}
