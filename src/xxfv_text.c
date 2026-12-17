/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Text buffers, ranges and node contents. */
#include "xxfv_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *xxfv_status_name(xxfv_status status)
{
    switch (status) {
        case XXFV_OK: return "ok";
        case XXFV_INPUT_ERROR: return "input error";
        case XXFV_NO_MEMORY: return "out of memory";
        case XXFV_NOT_FOUND: return "not found";
        case XXFV_INVALID: return "invalid argument";
        case XXFV_UNSUPPORTED: return "not available";
        default: return "unknown";
    }
}

const char *xxfv_view_name(xxfv_view view)
{
    static const char *const names[XXFV_VIEW_COUNT] = {"group",   "fields",  "table",     "text",    "hex",     "disasm",  "struct",    "imports",
                                                       "exports", "resources", "symbols", "strings", "entropy", "hashes", "memory_map"};
    return (unsigned)view < XXFV_VIEW_COUNT ? names[view] : "unknown";
}

/* ------------------------------------------------------------------ text */

void xxfv_text_init(xxfv_text *text)
{
    memset(text, 0, sizeof(*text));
}

void xxfv_text_free(xxfv_text *text)
{
    free(text->data);
    memset(text, 0, sizeof(*text));
}

int xxfv_text_append(xxfv_text *text, const char *bytes, size_t size)
{
    if (text->failed) return 0;
    if (size >= SIZE_MAX - text->size - 1) {
        text->failed = 1;
        return 0;
    }
    if (text->size + size + 1 > text->capacity) {
        size_t capacity = text->capacity ? text->capacity : 256;
        char *grown;
        while (capacity < text->size + size + 1) {
            if (capacity > SIZE_MAX / 2) {
                capacity = text->size + size + 1;
                break;
            }
            capacity *= 2;
        }
        grown = (char *)realloc(text->data, capacity);
        if (!grown) {
            text->failed = 1;
            return 0;
        }
        text->data = grown;
        text->capacity = capacity;
    }
    if (size) memcpy(text->data + text->size, bytes, size);
    text->size += size;
    text->data[text->size] = 0;
    return 1;
}

int xxfv_text_puts(xxfv_text *text, const char *string)
{
    return xxfv_text_append(text, string ? string : "", string ? strlen(string) : 0);
}

int xxfv_text_vprintf(xxfv_text *text, const char *format, va_list args)
{
    char small[512];
    va_list copy;
    int length;
    va_copy(copy, args);
    length = vsnprintf(small, sizeof(small), format, copy);
    va_end(copy);
    if (length < 0) {
        text->failed = 1;
        return 0;
    }
    if ((size_t)length < sizeof(small)) return xxfv_text_append(text, small, (size_t)length);
    {
        char *big = (char *)malloc((size_t)length + 1);
        int result;
        if (!big) {
            text->failed = 1;
            return 0;
        }
        vsnprintf(big, (size_t)length + 1, format, args);
        result = xxfv_text_append(text, big, (size_t)length);
        free(big);
        return result;
    }
}

int xxfv_text_printf(xxfv_text *text, const char *format, ...)
{
    va_list args;
    int result;
    va_start(args, format);
    result = xxfv_text_vprintf(text, format, args);
    va_end(args);
    return result;
}

/* Length of a valid UTF-8 sequence at p (0 when invalid). */
static size_t utf8_length(const unsigned char *p)
{
    if (p[0] < 0x80) return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF) return (p[1] & 0xC0) == 0x80 ? 2 : 0;
    if (p[0] >= 0xE0 && p[0] <= 0xEF) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80) return 0;
        if (p[0] == 0xE0 && p[1] < 0xA0) return 0;
        if (p[0] == 0xED && p[1] > 0x9F) return 0;
        return 3;
    }
    if (p[0] >= 0xF0 && p[0] <= 0xF4) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80) return 0;
        if (p[0] == 0xF0 && p[1] < 0x90) return 0;
        if (p[0] == 0xF4 && p[1] > 0x8F) return 0;
        return 4;
    }
    return 0;
}

int xxfv_text_json(xxfv_text *text, const char *string)
{
    const unsigned char *p = (const unsigned char *)(string ? string : "");
    xxfv_text_append(text, "\"", 1);
    while (*p) {
        size_t n;
        char escape[8];
        if (*p == '"' || *p == '\\') {
            escape[0] = '\\';
            escape[1] = (char)*p;
            xxfv_text_append(text, escape, 2);
            ++p;
            continue;
        }
        if (*p < 0x20) {
            const char *named = *p == '\n' ? "\\n" : *p == '\r' ? "\\r" : *p == '\t' ? "\\t" : NULL;
            if (named) xxfv_text_puts(text, named);
            else xxfv_text_printf(text, "\\u%04x", (unsigned)*p);
            ++p;
            continue;
        }
        n = utf8_length(p);
        if (!n) {
            xxfv_text_printf(text, "\\u00%02x", (unsigned)*p);
            ++p;
            continue;
        }
        xxfv_text_append(text, (const char *)p, n);
        p += n;
    }
    return xxfv_text_append(text, "\"", 1);
}

char *xxfv_text_take(xxfv_text *text)
{
    char *data = text->data;
    if (!data) {
        data = (char *)malloc(1);
        if (data) data[0] = 0;
    }
    memset(text, 0, sizeof(*text));
    return data;
}

char *xxfv_strdup(const char *text)
{
    size_t size;
    char *copy;
    if (!text) text = "";
    size = strlen(text) + 1;
    copy = (char *)malloc(size);
    if (copy) memcpy(copy, text, size);
    return copy;
}

/* ---------------------------------------------------------------- ranges */

xxfv_range xxfv_range_none(void)
{
    xxfv_range range;
    range.offset = XXFV_NO_OFFSET;
    range.size = 0;
    range.address = XXFV_NO_ADDRESS;
    return range;
}

xxfv_range xxfv_range_make(int64_t offset, int64_t size, uint64_t address)
{
    xxfv_range range;
    range.offset = offset;
    range.size = size;
    range.address = address;
    return range;
}

int xxfv_range_has_bytes(const xxfv_range *range)
{
    return range && range->offset >= 0 && range->size > 0;
}

/* -------------------------------------------------------------- contents */

void xxfv_content_init(xxfv_content *content)
{
    memset(content, 0, sizeof(*content));
    content->range = xxfv_range_none();
}

void xxfv_content_free(xxfv_content *content)
{
    size_t i;
    if (content->titles)
        for (i = 0; i < content->columns; ++i) free(content->titles[i]);
    if (content->cells)
        for (i = 0; i < content->rows * content->columns; ++i) free(content->cells[i]);
    free(content->titles);
    free(content->cells);
    free(content->row_ranges);
    free(content->row_properties);
    free(content->text);
    free(content->note);
    xxfv_content_init(content);
}

int xxfv_content_columns(xxfv_content *content, xxfv_view view, size_t columns, const char *const *titles)
{
    size_t i;
    if (content->rows || content->titles) {
        content->failed = 1;
        return 0;
    }
    content->view = view;
    if (!columns) return 1;
    content->titles = (char **)calloc(columns, sizeof(char *));
    if (!content->titles) {
        content->failed = 1;
        return 0;
    }
    content->columns = columns;
    for (i = 0; i < columns; ++i) {
        content->titles[i] = xxfv_strdup(titles && titles[i] ? titles[i] : "");
        if (!content->titles[i]) {
            content->failed = 1;
            return 0;
        }
    }
    return 1;
}

static int content_reserve(xxfv_content *content, size_t rows)
{
    size_t capacity;
    char **cells;
    xxfv_range *ranges;
    uint32_t *properties;
    if (rows <= content->row_capacity) return 1;
    capacity = content->row_capacity ? content->row_capacity * 2 : 32;
    while (capacity < rows) capacity *= 2;
    if (!content->columns || capacity > SIZE_MAX / sizeof(char *) / content->columns) return 0;
    cells = (char **)realloc(content->cells, capacity * content->columns * sizeof(char *));
    if (!cells) return 0;
    content->cells = cells;
    ranges = (xxfv_range *)realloc(content->row_ranges, capacity * sizeof(xxfv_range));
    if (!ranges) return 0;
    content->row_ranges = ranges;
    properties = (uint32_t *)realloc(content->row_properties, capacity * sizeof(uint32_t));
    if (!properties) return 0;
    content->row_properties = properties;
    content->row_capacity = capacity;
    return 1;
}

size_t xxfv_content_row(xxfv_content *content, const char *const *cells, xxfv_range range)
{
    size_t i, row = content->rows;
    if (content->failed || !content->columns || !content_reserve(content, row + 1)) {
        content->failed = 1;
        return SIZE_MAX;
    }
    for (i = 0; i < content->columns; ++i) {
        char *copy = xxfv_strdup(cells && cells[i] ? cells[i] : "");
        if (!copy) {
            size_t k;
            for (k = 0; k < i; ++k) free(content->cells[row * content->columns + k]);
            content->failed = 1;
            return SIZE_MAX;
        }
        content->cells[row * content->columns + i] = copy;
    }
    content->row_ranges[row] = range;
    content->row_properties[row] = 0;
    content->rows = row + 1;
    return row;
}

size_t xxfv_content_field(xxfv_content *content, const char *name, const char *comment, xxfv_range range, const char *value_format, ...)
{
    xxfv_text value;
    va_list args;
    const char *cells[XXFV_FIELDS_COLUMNS];
    size_t row;
    if (!content->columns) {
        static const char *const titles[XXFV_FIELDS_COLUMNS] = {"Field", "Value", "Comment"};
        if (!xxfv_content_columns(content, XXFV_VIEW_FIELDS, XXFV_FIELDS_COLUMNS, titles)) return SIZE_MAX;
    }
    xxfv_text_init(&value);
    va_start(args, value_format);
    xxfv_text_vprintf(&value, value_format, args);
    va_end(args);
    cells[0] = name;
    cells[1] = value.data ? value.data : "";
    cells[2] = comment;
    row = value.failed ? SIZE_MAX : xxfv_content_row(content, cells, range);
    if (value.failed) content->failed = 1;
    xxfv_text_free(&value);
    return row;
}

int xxfv_content_set_text(xxfv_content *content, const char *text)
{
    char *copy = xxfv_strdup(text);
    if (!copy) {
        content->failed = 1;
        return 0;
    }
    free(content->text);
    content->text = copy;
    return 1;
}

int xxfv_content_set_note(xxfv_content *content, const char *format, ...)
{
    xxfv_text text;
    va_list args;
    xxfv_text_init(&text);
    va_start(args, format);
    xxfv_text_vprintf(&text, format, args);
    va_end(args);
    if (text.failed) {
        xxfv_text_free(&text);
        content->failed = 1;
        return 0;
    }
    free(content->note);
    content->note = xxfv_text_take(&text);
    return content->note != NULL;
}

const char *xxfv_content_cell(const xxfv_content *content, size_t row, size_t column)
{
    if (row >= content->rows || column >= content->columns) return "";
    return content->cells[row * content->columns + column];
}

int xxfv_parse_u64(const char *text, uint64_t *value)
{
    uint64_t result = 0;
    unsigned base = 10;
    if (!text) return 0;
    while (*text == ' ' || *text == '\t') ++text;
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text += 2;
    }
    if (!*text) return 0;
    for (; *text; ++text) {
        unsigned char c = (unsigned char)*text;
        unsigned digit = c >= '0' && c <= '9' ? (unsigned)(c - '0') : c >= 'a' && c <= 'f' ? (unsigned)(c - 'a' + 10) : c >= 'A' && c <= 'F' ? (unsigned)(c - 'A' + 10) : 99u;
        if (c == ' ' || c == '\t') break;
        if (digit >= base || result > (UINT64_MAX - digit) / base) return 0;
        result = result * base + digit;
    }
    while (*text == ' ' || *text == '\t') ++text;
    if (*text) return 0;
    *value = result;
    return 1;
}
