/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Shared data of a document: DataStructs structures, import/export/resource/
 * symbol records, strings, hashes, entropy, hex dumps, disassembly and
 * demangling. Every list is read once and cached in the document. */
#include "xxfv_internal.h"

#include <cdisasm/cdisasm.h>
#include <cdisasm/cdisasm_format.h>
#include <xxdemangle/xxdemangle.h>
#include <xxfclib/algo/crc/xx_crc.h>
#include <xxfclib/algo/entropy/xx_entropy.h>
#include <xxfclib/algo/md5/xx_md5.h>
#include <xxfclib/algo/sha/xx_sha.h>
#include <xxfclib/algo/sha512/xx_sha512.h>
#include <xxfclib/formats/xx_format_streams.h>
#include <xxfclib/io/xx_io.h>
#include <xxfclib/strings/xx_string.h>
#include <xxfclib/strings/xx_strings_scan.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XXFV_MAX_STRUCTS 200000u
#define XXFV_MAX_RECORDS 10000u /* the xxwidgets table widgets take at most this many */
#define XXFV_HEX_STRUCT_LIMIT 4096

/* ------------------------------------------------------------ DataStructs */

void xxfv_structs_free(xxfv_document *document)
{
    size_t i;
    for (i = 0; i < document->struct_count; ++i) free((void *)document->structs[i].name);
    free(document->structs);
    document->structs = NULL;
    document->struct_count = 0;
}

static int struct_push(xxfv_document *document, size_t *capacity, const xx_data_struct *data, const char *name)
{
    xxfv_struct *item;
    size_t i, occurrence = 0;
    if (document->struct_count >= XXFV_MAX_STRUCTS) return 0;
    if (document->struct_count == *capacity) {
        size_t grown_capacity = *capacity ? *capacity * 2 : 256;
        xxfv_struct *grown = (xxfv_struct *)realloc(document->structs, grown_capacity * sizeof(*grown));
        if (!grown) return 0;
        document->structs = grown;
        *capacity = grown_capacity;
    }
    for (i = document->struct_count; i > 0; --i)
        if (document->structs[i - 1].data.id == data->id) {
            occurrence = document->structs[i - 1].occurrence + 1;
            break;
        }
    item = &document->structs[document->struct_count];
    item->data = *data;
    item->occurrence = occurrence;
    item->name = xxfv_strdup(name);
    if (!item->name) return 0;
    ++document->struct_count;
    return 1;
}

static void structs_load(xxfv_document *document)
{
    Abstractformat *reader = document->reader;
    xx_data_struct_state *state;
    const xx_data_struct *data;
    size_t capacity = 0;
    if (document->structs_loaded) return;
    document->structs_loaded = 1;
    if (!reader) {
        snprintf(document->struct_error, sizeof(document->struct_error), "xxfclib has no reader for %s", document->type_name);
        return;
    }
    state = xx_format_create_data_structs_reading(reader, NULL);
    if (!state) {
        snprintf(document->struct_error, sizeof(document->struct_error), "no DataStructs for %s", document->type_name);
        return;
    }
    for (data = xx_format_get_current_data_struct(reader, state); data; data = xx_format_get_current_data_struct(reader, state)) {
        const char *name = data->id == XX_DATA_STRUCT_ID_RAW_DATA ? "RAW_DATA" : xx_format_data_struct_id_to_string(reader, data->id);
        int ok = 1;
        if (!name || !*name) name = "UNKNOWN";
        /* a table of fixed entries becomes one structure per entry */
        if ((data->type == XX_DATA_STRUCT_TYPE_STRUCT || data->type == XX_DATA_STRUCT_TYPE_ENTRY) && data->count > 1 && data->entry_size > 0 &&
            data->count <= XXFV_MAX_STRUCTS) {
            uint64_t n;
            for (n = 0; n < data->count && ok; ++n) {
                xx_data_struct entry = *data;
                entry.count = 1;
                entry.total_size = data->entry_size;
                entry.offset = data->offset >= 0 ? data->offset + (int64_t)n * data->entry_size : -1;
                entry.address = data->address >= 0 ? data->address + (int64_t)n * data->entry_size : -1;
                ok = struct_push(document, &capacity, &entry, name);
            }
        } else ok = struct_push(document, &capacity, data, name);
        if (!ok) {
            snprintf(document->struct_error, sizeof(document->struct_error), "DataStructs list cut at %zu structures", document->struct_count);
            break;
        }
        if (!xx_format_data_struct_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_data_structs_reading(reader, state);
}

size_t xxfv_struct_count(xxfv_document *document)
{
    if (!document) return 0;
    structs_load(document);
    return document->struct_count;
}

const xxfv_struct *xxfv_struct_at(xxfv_document *document, size_t index)
{
    return index < xxfv_struct_count(document) ? &document->structs[index] : NULL;
}

size_t xxfv_struct_find(xxfv_document *document, uint32_t id, const char *name, size_t occurrence)
{
    size_t i, count = xxfv_struct_count(document);
    for (i = 0; i < count; ++i) {
        const xxfv_struct *s = &document->structs[i];
        if ((id ? s->data.id == id : (name && !strcmp(s->name, name))) && s->occurrence == occurrence) return i;
    }
    return SIZE_MAX;
}

const char *xxfv_struct_error(xxfv_document *document)
{
    return document ? document->struct_error : "";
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

static int struct_columns(xxfv_content *content)
{
    static const char *const titles[XXFV_STRUCT_COLUMNS] = {"Name", "Type", "Relative", "Offset", "Size", "Role", "Raw", "Value", "Comment"};
    return xxfv_content_columns(content, XXFV_VIEW_STRUCT, XXFV_STRUCT_COLUMNS, titles);
}

static char *wide_utf8(const wchar_t *text)
{
    char *converted, *copy;
    if (!text) return xxfv_strdup("");
    converted = xx_str_unicode_to_utf8(text);
    if (!converted) return NULL;
    copy = xxfv_strdup(converted);
    xx_str_free_ansi(converted);
    return copy;
}

static xxfv_status struct_hex_rows(xxfv_document *document, const xx_data_struct *data, xxfv_content *content)
{
    xx_io_device *device = document->reader ? xx_format_get_data_struct_device(document->reader, NULL) : NULL;
    int64_t size = data->total_size, shown = size > XXFV_HEX_STRUCT_LIMIT ? XXFV_HEX_STRUCT_LIMIT : size, position;
    if (!device) device = document->device;
    if (data->offset < 0 || size <= 0 || !xx_io_check(device, data->offset, size)) return XXFV_OK;
    for (position = 0; position < shown; position += 16) {
        uint8_t bytes[16];
        char name[32], relative[24], offset[24], length[16], raw[16 * 3 + 1], symbols[17];
        const char *cells[XXFV_STRUCT_COLUMNS];
        size_t count = (size_t)(shown - position < 16 ? shown - position : 16), i, used = 0;
        uint64_t address = data->address >= 0 ? (uint64_t)data->address + (uint64_t)position : XXFV_NO_ADDRESS;
        if (!xx_io_read_at(device, data->offset + position, bytes, count)) break;
        for (i = 0; i < count; ++i) {
            if (i) raw[used++] = ' ';
            raw[used++] = "0123456789ABCDEF"[bytes[i] >> 4];
            raw[used++] = "0123456789ABCDEF"[bytes[i] & 15];
            symbols[i] = bytes[i] >= 0x20 && bytes[i] < 0x7F ? (char)bytes[i] : '.';
        }
        raw[used] = 0;
        symbols[count] = 0;
        snprintf(name, sizeof(name), "0x%llX", (unsigned long long)(address != XXFV_NO_ADDRESS ? address : (uint64_t)(data->offset + position)));
        snprintf(relative, sizeof(relative), "0x%llX", (unsigned long long)position);
        snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)(data->offset + position));
        snprintf(length, sizeof(length), "0x%zX", count);
        cells[0] = name;
        cells[1] = "hex";
        cells[2] = relative;
        cells[3] = offset;
        cells[4] = length;
        cells[5] = "data";
        cells[6] = raw;
        cells[7] = symbols;
        cells[8] = "";
        if (xxfv_content_row(content, cells, xxfv_range_make(data->offset + position, (int64_t)count, address)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    if (shown < size) xxfv_content_set_note(content, "first %d of %lld bytes", XXFV_HEX_STRUCT_LIMIT, (long long)size);
    return XXFV_OK;
}

xxfv_status xxfv_struct_fill(xxfv_document *document, size_t index, xxfv_content *content)
{
    const xxfv_struct *s = xxfv_struct_at(document, index);
    Abstractformat *reader = document ? document->reader : NULL;
    xx_data_struct_record_state *state;
    const xx_data_struct_record *record;
    if (!s || !reader) return XXFV_NOT_FOUND;
    if (!struct_columns(content)) return XXFV_NO_MEMORY;
    content->range = xxfv_range_make(s->data.offset, s->data.total_size, s->data.address >= 0 ? (uint64_t)s->data.address : XXFV_NO_ADDRESS);
    if (s->data.type == XX_DATA_STRUCT_TYPE_RAW_DATA) return struct_hex_rows(document, &s->data, content);
    state = xx_format_create_data_struct_records_reading(reader, &s->data, NULL);
    if (!state) {
        xxfv_content_set_note(content, "%s has no field decoder", s->name);
        return XXFV_OK;
    }
    for (record = xx_format_get_current_data_struct_record(reader, state); record; record = xx_format_get_current_data_struct_record(reader, state)) {
        char *name = wide_utf8(record->name), *type = wide_utf8(record->type), *raw = wide_utf8(record->raw_value), *value = wide_utf8(record->display_value);
        char *comment = wide_utf8(record->comment), *description = wide_utf8(record->description);
        char relative[24], offset[24] = "", size[24], role[96];
        xxfv_text full_comment;
        const char *cells[XXFV_STRUCT_COLUMNS];
        int64_t file_offset = s->data.offset >= 0 && record->offset >= 0 ? s->data.offset + record->offset : -1;
        uint64_t address = s->data.address >= 0 && record->offset >= 0 ? (uint64_t)s->data.address + (uint64_t)record->offset : XXFV_NO_ADDRESS;
        size_t row;
        xxfv_text_init(&full_comment);
        if (comment) xxfv_text_puts(&full_comment, comment);
        if (description && *description) xxfv_text_printf(&full_comment, "%s%s", full_comment.size ? "; " : "", description);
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
        cells[8] = full_comment.data ? full_comment.data : "";
        row = (name && type && raw && value && comment && description && !full_comment.failed) ? xxfv_content_row(content, cells, xxfv_range_make(file_offset, record->size, address))
                                                                                                : SIZE_MAX;
        if (row != SIZE_MAX) content->row_properties[row] = record->property;
        free(name);
        free(type);
        free(raw);
        free(value);
        free(comment);
        free(description);
        xxfv_text_free(&full_comment);
        if (row == SIZE_MAX) {
            xx_format_free_data_struct_records_reading(reader, state);
            return XXFV_NO_MEMORY;
        }
        if (!xx_format_data_struct_record_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_data_struct_records_reading(reader, state);
    return XXFV_OK;
}

/* ---------------------------------------------------------------- records */

static int kind_index(xxfv_view kind)
{
    return kind == XXFV_VIEW_IMPORTS ? 0 : kind == XXFV_VIEW_EXPORTS ? 1 : kind == XXFV_VIEW_RESOURCES ? 2 : kind == XXFV_VIEW_SYMBOLS ? 3 : -1;
}

static char *dup_or_null(const char *text)
{
    return text ? xxfv_strdup(text) : NULL;
}

void xxfv_records_free(xxfv_document *document)
{
    size_t i;
    xxfv_records *r = &document->records;
    for (i = 0; i < r->import_count; ++i) {
        free(r->imports[i].library_name);
        free(r->imports[i].name);
    }
    for (i = 0; i < r->export_count; ++i) {
        free(r->exports[i].name);
        free(r->exports[i].forwarder);
    }
    for (i = 0; i < r->resource_count; ++i) {
        free(r->resources[i].type_name);
        free(r->resources[i].name);
        free(r->resources[i].language_name);
    }
    for (i = 0; i < r->symbol_count; ++i) {
        free(r->symbols[i].name);
        free(r->symbols[i].file_name);
    }
    free(r->imports);
    free(r->exports);
    free(r->resources);
    free(r->symbols);
    memset(r, 0, sizeof(*r));
}

/* Appends one element to a growable array of element size `size`. */
static void *grow(void *array, size_t count, size_t *capacity, size_t size)
{
    if (count < *capacity) return array;
    {
        size_t next = *capacity ? *capacity * 2 : 64;
        void *grown = realloc(array, next * size);
        if (!grown) return NULL;
        *capacity = next;
        return grown;
    }
}

static void load_imports(xxfv_document *document)
{
    Abstractformat *reader = document->reader;
    xx_import_state *state = xx_format_create_imports_reading(reader, NULL);
    const xx_import_record *record;
    size_t capacity = 0;
    if (!state) return;
    for (record = xx_format_get_current_import(reader, state); record; record = xx_format_get_current_import(reader, state)) {
        ++document->record_totals[0];
        if (document->records.import_count < XXFV_MAX_RECORDS) {
            xx_import_record *grown = (xx_import_record *)grow(document->records.imports, document->records.import_count, &capacity, sizeof(*grown));
            if (!grown) break;
            document->records.imports = grown;
            grown[document->records.import_count] = *record;
            grown[document->records.import_count].library_name = dup_or_null(record->library_name);
            grown[document->records.import_count].name = dup_or_null(record->name);
            ++document->records.import_count;
        }
        if (!xx_format_import_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_imports_reading(reader, state);
}

static void load_exports(xxfv_document *document)
{
    Abstractformat *reader = document->reader;
    xx_export_state *state = xx_format_create_exports_reading(reader, NULL);
    const xx_export_record *record;
    size_t capacity = 0;
    if (!state) return;
    for (record = xx_format_get_current_export(reader, state); record; record = xx_format_get_current_export(reader, state)) {
        ++document->record_totals[1];
        if (document->records.export_count < XXFV_MAX_RECORDS) {
            xx_export_record *grown = (xx_export_record *)grow(document->records.exports, document->records.export_count, &capacity, sizeof(*grown));
            if (!grown) break;
            document->records.exports = grown;
            grown[document->records.export_count] = *record;
            grown[document->records.export_count].name = dup_or_null(record->name);
            grown[document->records.export_count].forwarder = dup_or_null(record->forwarder);
            ++document->records.export_count;
        }
        if (!xx_format_export_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_exports_reading(reader, state);
}

static void load_resources(xxfv_document *document)
{
    Abstractformat *reader = document->reader;
    xx_resource_state *state = xx_format_create_resources_reading(reader, NULL);
    const xx_resource_record *record;
    size_t capacity = 0;
    if (!state) return;
    for (record = xx_format_get_current_resource(reader, state); record; record = xx_format_get_current_resource(reader, state)) {
        ++document->record_totals[2];
        if (document->records.resource_count < XXFV_MAX_RECORDS) {
            xx_resource_record *grown = (xx_resource_record *)grow(document->records.resources, document->records.resource_count, &capacity, sizeof(*grown));
            if (!grown) break;
            document->records.resources = grown;
            grown[document->records.resource_count] = *record;
            grown[document->records.resource_count].type_name = dup_or_null(record->type_name);
            grown[document->records.resource_count].name = dup_or_null(record->name);
            grown[document->records.resource_count].language_name = dup_or_null(record->language_name);
            /* the widget refuses ranges outside the file */
            if (record->offset < 0 || record->size < 0 || record->offset > document->size || record->size > document->size - record->offset) {
                grown[document->records.resource_count].offset = -1;
                grown[document->records.resource_count].size = -1;
            }
            ++document->records.resource_count;
        }
        if (!xx_format_resource_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_resources_reading(reader, state);
}

static void load_symbols(xxfv_document *document)
{
    Abstractformat *reader = document->reader;
    xx_symbol_state *state = xx_format_create_symbols_reading(reader, NULL);
    const xx_symbol_record *record;
    size_t capacity = 0;
    if (!state) return;
    for (record = xx_format_get_current_symbol(reader, state); record; record = xx_format_get_current_symbol(reader, state)) {
        ++document->record_totals[3];
        if (document->records.symbol_count < XXFV_MAX_RECORDS) {
            xx_symbol_record *grown = (xx_symbol_record *)grow(document->records.symbols, document->records.symbol_count, &capacity, sizeof(*grown));
            if (!grown) break;
            document->records.symbols = grown;
            grown[document->records.symbol_count] = *record;
            grown[document->records.symbol_count].name = dup_or_null(record->name);
            grown[document->records.symbol_count].file_name = dup_or_null(record->file_name);
            if (record->offset > document->size) grown[document->records.symbol_count].offset = -1;
            ++document->records.symbol_count;
        }
        if (!xx_format_symbol_move_to_next(reader, state, NULL)) break;
    }
    xx_format_free_symbols_reading(reader, state);
}

const xxfv_records *xxfv_document_records(xxfv_document *document, xxfv_view kind)
{
    int index = kind_index(kind);
    if (!document || index < 0) return NULL;
    if (!document->records_loaded[index]) {
        document->records_loaded[index] = 1;
        if (document->reader) {
            if (index == 0) load_imports(document);
            else if (index == 1) load_exports(document);
            else if (index == 2) load_resources(document);
            else load_symbols(document);
            /* Count-only streams (no record cursor; e.g. NE/LE/LX today):
             * keep the reader's count so the page can say so. */
            if (!document->record_totals[index]) {
                uint64_t count = index == 0   ? xx_format_get_number_of_imports_pd(document->reader, NULL)
                                 : index == 1 ? xx_format_get_number_of_exports_pd(document->reader, NULL)
                                 : index == 2 ? xx_format_get_number_of_resources_pd(document->reader, NULL)
                                              : xx_format_get_number_of_symbols_pd(document->reader, NULL);
                document->record_totals[index] = count;
            }
        }
    }
    return &document->records;
}

uint64_t xxfv_document_record_total(xxfv_document *document, xxfv_view kind)
{
    int index = kind_index(kind);
    if (index < 0 || !xxfv_document_records(document, kind)) return 0;
    return document->record_totals[index];
}

/* ---------------------------------------------------------------- strings */

typedef struct strings_sink {
    xxfv_document *document;
    size_t capacity;
    int failed;
} strings_sink;

static bool strings_collect(const xx_strings_scan_record *record, void *user)
{
    strings_sink *sink = (strings_sink *)user;
    xxfv_document *document = sink->document;
    xxfv_string *item;
    ++document->string_total;
    if (document->string_count >= document->options.string_limit) return true;
    if (document->string_count == sink->capacity) {
        size_t capacity = sink->capacity ? sink->capacity * 2 : 1024;
        xxfv_string *grown = (xxfv_string *)realloc(document->strings, capacity * sizeof(*grown));
        if (!grown) {
            sink->failed = 1;
            return false;
        }
        document->strings = grown;
        sink->capacity = capacity;
    }
    item = &document->strings[document->string_count];
    item->offset = record->offset;
    item->byte_size = record->byte_size;
    item->characters = record->character_length;
    item->encoding = record->encoding == XX_STRINGS_ASCII ? "A" : record->encoding == XX_STRINGS_UTF8 ? "U8" : record->encoding == XX_STRINGS_UTF16BE ? "UB" : "U";
    item->text = xxfv_strdup(record->text ? record->text : "");
    if (!item->text) {
        sink->failed = 1;
        return false;
    }
    ++document->string_count;
    return true;
}

void xxfv_strings_free(xxfv_document *document)
{
    size_t i;
    for (i = 0; i < document->string_count; ++i) free(document->strings[i].text);
    free(document->strings);
    document->strings = NULL;
    document->string_count = 0;
}

xxfv_status xxfv_document_strings(xxfv_document *document, const xxfv_string **strings, size_t *count, uint64_t *total)
{
    if (!document) return XXFV_INVALID;
    if (!document->strings_loaded) {
        xx_strings_scan_options options = xx_strings_scan_defaults();
        strings_sink sink;
        document->strings_loaded = 1;
        options.minimum_length = document->options.string_minimum;
        options.encodings = XX_STRINGS_ASCII | XX_STRINGS_UTF16LE;
        options.max_text_bytes = 4096;
        memset(&sink, 0, sizeof(sink));
        sink.document = document;
        (void)xx_strings_scan_device(document->device, &options, NULL, strings_collect, &sink, NULL);
        if (sink.failed) return XXFV_NO_MEMORY;
    }
    if (strings) *strings = document->strings;
    if (count) *count = document->string_count;
    if (total) *total = document->string_total;
    return XXFV_OK;
}

/* ----------------------------------------------------------------- hashes */

static void hex_digest(const unsigned char *digest, size_t size, char *out)
{
    size_t i;
    for (i = 0; i < size; ++i) {
        out[i * 2] = "0123456789abcdef"[digest[i] >> 4];
        out[i * 2 + 1] = "0123456789abcdef"[digest[i] & 15];
    }
    out[size * 2] = 0;
}

xxfv_status xxfv_document_hashes(xxfv_document *document, const xxfv_hash **hashes, size_t *count)
{
    if (!document) return XXFV_INVALID;
    if (!document->hashes_loaded) {
        xx_md5_context md5;
        xx_sha1_context sha1;
        xx_sha256_context sha256;
        xx_sha512_context sha512;
        unsigned char buffer[65536], digest[64];
        int64_t position = 0;
        uint32_t crc;
        document->hashes_loaded = 1;
        if (!xx_md5_init(&md5) || !xx_sha1_init(&sha1) || !xx_sha256_init(&sha256) || !xx_sha512_init(&sha512)) return XXFV_NO_MEMORY;
        while (position < document->size) {
            size_t n = (size_t)(document->size - position < (int64_t)sizeof(buffer) ? document->size - position : (int64_t)sizeof(buffer));
            if (!xxfv_read(document, position, buffer, n)) return XXFV_INPUT_ERROR;
            xx_md5_update(&md5, buffer, n);
            xx_sha1_update(&sha1, buffer, n);
            xx_sha256_update(&sha256, buffer, n);
            (void)xx_sha512_update(&sha512, buffer, n);
            position += (int64_t)n;
        }
        crc = xx_crc32_device(document->device, 0, document->size, 0);
        document->hashes[0].algorithm = "CRC32";
        snprintf(document->hashes[0].value, sizeof(document->hashes[0].value), "%08x", (unsigned)crc);
        document->hashes[1].algorithm = "MD5";
        if (xx_md5_final(&md5, digest, 16)) hex_digest(digest, 16, document->hashes[1].value);
        document->hashes[2].algorithm = "SHA1";
        if (xx_sha1_final(&sha1, digest, 20)) hex_digest(digest, 20, document->hashes[2].value);
        document->hashes[3].algorithm = "SHA256";
        if (xx_sha256_final(&sha256, digest, 32)) hex_digest(digest, 32, document->hashes[3].value);
        document->hashes[4].algorithm = "SHA512";
        if (xx_sha512_final(&sha512, digest, 64)) hex_digest(digest, 64, document->hashes[4].value);
        document->hash_count = 5;
    }
    if (hashes) *hashes = document->hashes;
    if (count) *count = document->hash_count;
    return XXFV_OK;
}

double xxfv_entropy(xxfv_document *document, int64_t offset, int64_t size)
{
    if (!document || offset < 0 || size <= 0 || offset > document->size || size > document->size - offset) return 0.0;
    return xx_entropy_calculate_device(document->device, offset, size);
}

/* --------------------------------------------------------------- demangle */

char *xxfv_demangle(const char *name)
{
    char *output = NULL, *copy;
    if (!name || !*name) return NULL;
    if (xxdemangle_detect_mode(name) == XXDEMANGLE_MODE_UNKNOWN) return NULL;
    if (xxdemangle_alloc(name, XXDEMANGLE_MODE_AUTO, &output) != XXDEMANGLE_STATUS_OK || !output) {
        if (output) xxdemangle_free(output);
        return NULL;
    }
    if (!strcmp(output, name)) {
        xxdemangle_free(output);
        return NULL;
    }
    copy = xxfv_strdup(output);
    xxdemangle_free(output);
    return copy;
}

/* ------------------------------------------------------------------ hex */

xxfv_status xxfv_hex_dump(xxfv_document *document, int64_t offset, int64_t size, int64_t limit, xxfv_text *out)
{
    int64_t position, end;
    int digits;
    if (!document || offset < 0 || offset > document->size) return XXFV_INVALID;
    if (size < 0 || size > document->size - offset) size = document->size - offset;
    if (limit > 0 && size > limit) size = limit;
    end = offset + size;
    digits = end > 0xFFFFFFFFll ? 16 : 8;
    for (position = offset; position < end; position += 16) {
        unsigned char bytes[16];
        size_t n = (size_t)(end - position < 16 ? end - position : 16), i;
        if (!xxfv_read(document, position, bytes, n)) return XXFV_INPUT_ERROR;
        xxfv_text_printf(out, "%0*llX ", digits, (unsigned long long)position);
        for (i = 0; i < 16; ++i) {
            if (i < n) xxfv_text_printf(out, "%s%02X", i == 8 ? "  " : " ", bytes[i]);
            else xxfv_text_puts(out, i == 8 ? "    " : "   ");
        }
        xxfv_text_puts(out, "  ");
        for (i = 0; i < n; ++i) {
            char c = bytes[i] >= 0x20 && bytes[i] < 0x7F ? (char)bytes[i] : '.';
            xxfv_text_append(out, &c, 1);
        }
        xxfv_text_puts(out, "\n");
    }
    return out->failed ? XXFV_NO_MEMORY : XXFV_OK;
}

/* ------------------------------------------------------------ disassembly */

enum { MODE_X86_16 = 0, MODE_X86_32, MODE_X86_64, MODE_ARM32, MODE_THUMB, MODE_ARM64, MODE_COUNT };

size_t xxfv_disasm_mode_count(void)
{
    return MODE_COUNT;
}

const char *xxfv_disasm_mode_name(size_t mode)
{
    static const char *const names[MODE_COUNT] = {"x86-16", "x86-32", "x86-64", "arm32", "thumb", "arm64"};
    return mode < MODE_COUNT ? names[mode] : "";
}

size_t xxfv_disasm_default_mode(const xxfv_document *document)
{
    switch (xxfv_document_arch(document)) {
        case XX_ARCH_X86_16: return MODE_X86_16;
        case XX_ARCH_X86_32: return MODE_X86_32;
        case XX_ARCH_X86_64: return MODE_X86_64;
        case XX_ARCH_ARM: return MODE_ARM32;
        case XX_ARCH_ARM64: return MODE_ARM64;
        default: return MODE_COUNT; /* unsupported architectures must not decode as x86 */
    }
}

/* One instruction at code[0..available): its length (0: not decoded) and text. */
static unsigned decode_one(size_t mode, const uint8_t *code, size_t available, uint64_t address, char *text, size_t text_size)
{
    uint32_t decoded = 0;
    text[0] = 0;
    if (mode <= MODE_X86_64) {
        cdisasm_instruction instruction;
        cdisasm_x86_decode_flags flags = CDISASM_X86_DECODE_FLAGS_ALL_INITIALIZER;
        cdisasm_mode m = mode == MODE_X86_16 ? CDISASM_MODE_16 : mode == MODE_X86_32 ? CDISASM_MODE_32 : CDISASM_MODE_64;
        decoded = cdisasm_x86_decode(CDISASM_CPU_X86, m, code, available, address, &flags, &instruction);
        if (decoded) (void)cdisasm_x86_format(&instruction, CDISASM_FORMAT_SYNTAX_INTEL, text, text_size);
    }
#if USE_ARCH_ARM
    else if (mode <= MODE_ARM64) {
        cdisasm_arm_instruction instruction;
        cdisasm_arm_decode_flags flags = CDISASM_ARM_DECODE_FLAGS_NONE_INITIALIZER;
        cdisasm_arm_mode m = mode == MODE_ARM64 ? CDISASM_ARM_MODE_A64 : mode == MODE_THUMB ? CDISASM_ARM_MODE_T32 : CDISASM_ARM_MODE_A32;
        decoded = cdisasm_arm_decode(CDISASM_ARM_CPU_ANY, m, code, available, address, &flags, &instruction);
        if (decoded) (void)cdisasm_arm_format(&instruction, CDISASM_FORMAT_SYNTAX_ARM_CANONICAL, text, text_size);
    }
#endif
    return (unsigned)decoded;
}

xxfv_status xxfv_disassemble(xxfv_document *document, size_t mode, int64_t offset, int64_t size, size_t limit, xxfv_instruction **out, size_t *count)
{
    uint8_t buffer[4096 + 16];
    xxfv_instruction *list = NULL;
    size_t capacity = 0, n = 0;
    int64_t position = offset, end;
    *out = NULL;
    *count = 0;
    if (!document || offset < 0 || offset > document->size) return XXFV_INVALID;
    if (mode == MODE_COUNT) return XXFV_UNSUPPORTED;
    if (mode > MODE_COUNT) return XXFV_INVALID;
#if !USE_ARCH_ARM
    if (mode >= MODE_ARM32) return XXFV_UNSUPPORTED;
#endif
    if (size < 0 || size > document->size - offset) size = document->size - offset;
    end = offset + size;
    if (!limit) limit = 1000;
    while (position < end && n < limit) {
        size_t available = (size_t)(end - position < (int64_t)sizeof(buffer) ? end - position : (int64_t)sizeof(buffer)), index = 0;
        if (!xxfv_read(document, position, buffer, available)) break;
        while (index < available && n < limit) {
            xxfv_instruction *item;
            char text[160];
            uint64_t address = xxfv_document_offset_to_address(document, position + (int64_t)index);
            unsigned length, i, used = 0;
            /* an instruction cut by the buffer is decoded from the next read */
            if (available - index < 16 && position + (int64_t)available < end) break;
            length = decode_one(mode, buffer + index, available - index, address == XXFV_NO_ADDRESS ? (uint64_t)(position + (int64_t)index) : address, text, sizeof(text));
            if (!length) {
                length = mode == MODE_ARM64 || mode == MODE_ARM32 ? 4 : mode == MODE_THUMB ? 2 : 1;
                if (length > available - index) length = (unsigned)(available - index);
                snprintf(text, sizeof(text), "db ?");
            }
            if (n == capacity) {
                size_t next = capacity ? capacity * 2 : 256;
                xxfv_instruction *grown = (xxfv_instruction *)realloc(list, next * sizeof(*grown));
                if (!grown) {
                    free(list);
                    return XXFV_NO_MEMORY;
                }
                list = grown;
                capacity = next;
            }
            item = &list[n++];
            item->offset = position + (int64_t)index;
            item->address = address;
            item->size = length;
            for (i = 0; i < length && used + 3 < sizeof(item->bytes); ++i) used += (unsigned)snprintf(item->bytes + used, sizeof(item->bytes) - used, "%02X", buffer[index + i]);
            item->bytes[used] = 0;
            snprintf(item->text, sizeof(item->text), "%s", text);
            index += length;
        }
        if (!index) break;
        position += (int64_t)index;
    }
    *out = list;
    *count = n;
    return XXFV_OK;
}
