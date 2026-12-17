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

typedef struct options {
    const char *input, *show, *hex, *disasm, *mode, *extract, *output;
    int info, list, json;
} options;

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
            "Exit codes: 0 ok, 1 not a %s file or a page could not be read, 2 usage, 3 input or path not found.\n",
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
        if (!xxfv_read(document, offset + done, buffer, n)) return XXFV_INPUT_ERROR;
        for (i = 0; i < n; ++i) xxfv_text_printf(out, "%02x", buffer[i]);
        done += (int64_t)n;
    }
    xxfv_text_puts(out, "\"}");
    return XXFV_OK;
}

/* ----------------------------------------------------------------- pages */

static int print_info(xxfv_document *document, const xxfv_app *app, int json)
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

static int print_show(xxfv_document *document, const char *path, size_t mode, int json)
{
    size_t id = xxfv_node_find(document, path), row, column;
    xxfv_content content;
    xxfv_text out;
    xxfv_status status;
    int result = 0;
    if (id == XXFV_NO_NODE || id == XXFV_ROOT) {
        fprintf(stderr, "error: no page %s (see --list)\n", path);
        return EXIT_INPUT;
    }
    status = xxfv_node_fill(document, id, &content);
    xxfv_text_init(&out);
    if (status != XXFV_OK) {
        fprintf(stderr, "error: %s: %s\n", path, xxfv_status_name(status));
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
            xxfv_text_puts(&out, ",\"instructions\":");
            if (disasm_text(document, mode, content.range.offset, content.range.size, SHOW_DISASM_LIMIT, 1, &out) != XXFV_OK) {
                xxfv_text_puts(&out, "[]");
                result = EXIT_PARTIAL;
            }
        }
        xxfv_text_puts(&out, "}\n");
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
            if (xxfv_range_has_bytes(&content.range) && disasm_text(document, mode, content.range.offset, content.range.size, SHOW_DISASM_LIMIT, 0, &out) != XXFV_OK)
                result = EXIT_PARTIAL;
        } else text_table(&out, &content);
    }
    if (out.failed) result = EXIT_PARTIAL;
    write_text(&out);
    xxfv_text_free(&out);
    xxfv_content_free(&content);
    return result;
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
    if (!o.info && !o.list && !o.show && !o.hex && !o.disasm && !o.extract) o.info = 1;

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

    if (o.info && !result) result = print_info(document, app, o.json);
    if (o.list && result != EXIT_INPUT) {
        int r = print_list(document, o.json);
        if (r > result) result = r;
    }
    if (o.show && result != EXIT_INPUT) {
        int r = print_show(document, o.show, mode, o.json);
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
