/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* LE and LX have the same header and table schema. Compile the callbacks
 * separately so each format has its own reader and provider identity. */
#include "xxformatviewer/xxformatviewer.h"
#include <xxfclib/formats/executable/le/xx_le.h>
#include <xxfclib/formats/executable/lx/xx_lx.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if LINEAR_LX
#define LINEAR_PROVIDER xxfv_provider_lx
#define LINEAR_NAME "lx"
#define LINEAR_TITLE "LX"
#else
#define LINEAR_PROVIDER xxfv_provider_le
#define LINEAR_NAME "le"
#define LINEAR_TITLE "LE"
#endif
extern const xxfv_provider LINEAR_PROVIDER;
#define LINEAR_ROWS 20000u
#define LINEAR_CHILDREN 128u
enum { L_STRUCT = 1, L_HEX, L_INFO, L_OBJECTS, L_OBJECT, L_PAGES, L_PAGE, L_CATALOG, L_EXPANDED };
/* The header, tables, page layout, fixup page entries, directives and page
 * expansion come from the xxfclib LE/LX reader (xx_linear_get_*). */
typedef struct linear_state {
    xx_linear_header_info header;
    xx_linear_executable *reader;
    int valid;
} linear_state;

static uint32_t linear_u32(const unsigned char *b)
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static xxfv_range linear_range(xxfv_document *d, uint64_t offset, uint64_t size, uint64_t address)
{
    uint64_t total = (uint64_t)xxfv_document_size(d);
    if (offset > total || size > total - offset) return xxfv_range_none();
    return xxfv_range_make((int64_t)offset, (int64_t)size, address);
}
/* The file range of one header table (the reader's base address is 0). */
static xxfv_range linear_table(linear_state *s, xx_linear_table_t table, int require_present)
{
    xx_linear_table_info info;
    if (!xx_linear_get_table_info(s->reader, table, &info) || !info.in_file || (require_present && !info.present)) return xxfv_range_none();
    return xxfv_range_make(info.file_offset, (int64_t)info.size, XXFV_NO_ADDRESS);
}
static size_t linear_add(xxfv_document *d, size_t parent, const char *name, xxfv_view view, uint32_t tag, uint64_t index, xxfv_range range)
{
    return xxfv_node_add(d, parent, name, view, &LINEAR_PROVIDER, tag, index, range);
}
static uint64_t linear_key(uint32_t id, uint32_t occurrence) { return ((uint64_t)id << 32) | occurrence; }
/* Detection sniffs the signature bytes only (no reader exists yet). */
static int linear_signature(xxfv_document *d, unsigned char *header)
{
    unsigned char b[64];
    uint32_t h = 0;
    if (!xxfv_read(d, 0, b, 2)) return 0;
    if (b[0] == 'M' && b[1] == 'Z') {
        if (!xxfv_read(d, 0, b, sizeof(b))) return 0;
        h = linear_u32(b + 0x3c);
    }
    if (!xxfv_read(d, h, header, 0xAC) || header[0] != 'L' || header[1] != (LINEAR_LX ? 'X' : 'E')) return 0;
    return 1;
}
static int linear_detect(xxfv_document *d)
{
    unsigned char b[0xAC];
    if (!linear_signature(d, b)) return 0;
    /* Unsupported ordering and a zero page size are damaged signatures,
     * not a full header match. Keep them inspectable with a lower score. */
    return b[2] == 0 && b[3] == 0 && linear_u32(b + 0x28) != 0 ? 100 : 60;
}
static Abstractformat *linear_create(xxfv_document *d)
{
#if LINEAR_LX
    return xx_lx_to_format(xx_lx_create(xxfv_document_device(d), 0));
#else
    return xx_le_to_format(xx_le_create(xxfv_document_device(d), 0));
#endif
}
static void linear_free(Abstractformat *r)
{
#if LINEAR_LX
    xx_lx_free((xx_lx *)r);
#else
    xx_le_free((xx_le *)r);
#endif
}
static xxfv_status linear_open(xxfv_document *d, void **out)
{
    linear_state *s = (linear_state *)calloc(1, sizeof(*s));
    if (!s) return XXFV_NO_MEMORY;
    s->reader = (xx_linear_executable *)xxfv_document_reader(d);
    if (!s->reader || !xx_linear_get_header_info(s->reader, &s->header)) { free(s); return XXFV_INVALID; }
    s->valid = s->reader->format.is_valid;
    *out = s;
    return XXFV_OK;
}
static void linear_close(void *s) { free(s); }

/* Only normal file-backed pages get a physical range. Iterated, compressed,
 * invalid and zero pages must never be shown as ordinary disk bytes. */
static xxfv_range linear_page_range(linear_state *s, uint32_t i)
{
    xx_linear_page_info p;
    if (!s->valid || !xx_linear_get_page_info(s->reader, i, &p) || p.type != XX_LINEAR_PAGE_TYPE_LEGAL || !p.file_backed) return xxfv_range_none();
    return xxfv_range_make(p.file_offset, (int64_t)p.declared_size, XXFV_NO_ADDRESS);
}
static xxfv_range linear_object_range(linear_state *s, uint32_t i)
{
    const xx_linear_object *o;
    xxfv_range first, next;
    uint32_t j;
    if (!s->valid || !(o = xx_le_get_object(s->reader, i))) return xxfv_range_none();
    if (!o->first_page || !o->page_count || !o->virtual_size) return xxfv_range_none();
    first = linear_page_range(s, o->first_page - 1);
    if (!xxfv_range_has_bytes(&first)) return first;
    if ((uint64_t)first.size > s->header.page_size) first.size = s->header.page_size;
    /* A single range cannot represent holes/noncontiguous pages. In that case
     * retain only the first page; individual page children remain available. */
    for (j = 1; j < o->page_count && j < LINEAR_ROWS; ++j) {
        if ((uint64_t)first.size >= o->virtual_size) break;
        /* A short LX disk page leaves a virtual gap before the next page. */
        if ((uint64_t)first.size != (uint64_t)j * s->header.page_size) break;
        next = linear_page_range(s, o->first_page - 1 + j);
        if (!xxfv_range_has_bytes(&next) || next.offset != first.offset + first.size) break;
        if ((uint64_t)next.size > s->header.page_size) next.size = s->header.page_size;
        first.size += next.size;
    }
    if ((uint64_t)first.size > o->virtual_size) first.size = o->virtual_size;
    first.address = o->base_address;
    return first;
}
static xxfv_status linear_build(xxfv_document *d, void *opaque, size_t parent)
{
    linear_state *s = (linear_state *)opaque;
    size_t n, i;
    static const struct { const char *name; uint32_t id; xx_linear_table_t table; } pages[] = {
        {"Resource table",XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE,XX_LINEAR_TABLE_RESOURCES},
        {"Resident name table",XX_LINEAR_DATA_STRUCT_RESIDENT_NAME_TABLE,XX_LINEAR_TABLE_RESIDENT_NAMES},
        {"Non-resident name table",XX_LINEAR_DATA_STRUCT_NONRESIDENT_NAME_TABLE,XX_LINEAR_TABLE_NONRESIDENT_NAMES},
        {"Entry table",XX_LINEAR_DATA_STRUCT_ENTRY_TABLE,XX_LINEAR_TABLE_ENTRY},
        {"Fixup page table",XX_LINEAR_DATA_STRUCT_FIXUP_PAGE_TABLE,XX_LINEAR_TABLE_FIXUP_PAGES},
        {"Fixups (relocations)",XX_LINEAR_DATA_STRUCT_FIXUP_RECORDS,XX_LINEAR_TABLE_FIXUP_RECORDS},
        {"Import module table",XX_LINEAR_DATA_STRUCT_IMPORT_MODULE_TABLE,XX_LINEAR_TABLE_IMPORT_MODULES},
        {"Import procedure table",XX_LINEAR_DATA_STRUCT_IMPORT_PROCEDURE_TABLE,XX_LINEAR_TABLE_IMPORT_PROCEDURES},
        {"Module directives",XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE,XX_LINEAR_TABLE_MODULE_DIRECTIVES}
    };
    uint32_t h = s->header.header_offset;
    if (linear_add(d,parent,"Info",XXFV_VIEW_FIELDS,L_INFO,0,xxfv_range_none()) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if (h) {
        if (linear_add(d,parent,"DOS header",XXFV_VIEW_STRUCT,L_STRUCT,linear_key(XX_LINEAR_DATA_STRUCT_DOS_HEADER,0),linear_range(d,0,64,XXFV_NO_ADDRESS)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
        if (h > 64 && linear_add(d,parent,"DOS stub",XXFV_VIEW_HEX,L_HEX,0,linear_range(d,64,h-64,XXFV_NO_ADDRESS)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
    if (linear_add(d,parent,"Linear header (" LINEAR_TITLE ")",XXFV_VIEW_STRUCT,L_STRUCT,linear_key(XX_LINEAR_DATA_STRUCT_HEADER,0),linear_range(d,h,s->header.header_size,XXFV_NO_ADDRESS)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    n = linear_add(d,parent,"Objects",XXFV_VIEW_TABLE,L_OBJECTS,0,linear_table(s,XX_LINEAR_TABLE_OBJECTS,0));
    if (n == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    xxfv_node_set_flags(d,n,XXFV_NODE_LAZY);
    n = linear_add(d,parent,"Object page map",XXFV_VIEW_TABLE,L_PAGES,0,linear_table(s,XX_LINEAR_TABLE_PAGE_MAP,0));
    if (n == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    xxfv_node_set_flags(d,n,XXFV_NODE_LAZY);
    for (i=0;i<sizeof(pages)/sizeof(pages[0]);++i) {
        n = linear_add(d,parent,pages[i].name,XXFV_VIEW_TABLE,L_CATALOG,pages[i].id,linear_table(s,pages[i].table,1));
        if(n==XXFV_NO_NODE) return XXFV_NO_MEMORY;
        xxfv_node_set_flags(d,n,XXFV_NODE_LAZY);
    }
    {
        xxfv_range data = xxfv_range_none();
        uint32_t page, count = s->valid ? s->header.module_page_count : 0;
        for (page = 0; page < count && page < LINEAR_ROWS; ++page) {
            xxfv_range r = linear_page_range(s,page);
            if (xxfv_range_has_bytes(&r)) {
                if (!xxfv_range_has_bytes(&data)) data = r;
                else {
                    int64_t end = data.offset + data.size;
                    if (r.offset + r.size > end) end = r.offset + r.size;
                    if (r.offset < data.offset) data.offset = r.offset;
                    data.size = end - data.offset;
                }
            }
        }
        if (linear_add(d,parent,"Data pages",XXFV_VIEW_HEX,L_HEX,count > LINEAR_ROWS ? count : 0,data) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    }
    if (s->header.debug_info_size && linear_add(d,parent,"Debug data",XXFV_VIEW_HEX,L_HEX,0,linear_table(s,XX_LINEAR_TABLE_DEBUG,0)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    /* LE only: the reader reports no VxD fields for LX (reserved bytes there). */
    if (s->valid && s->header.windows_resource_size && linear_add(d,parent,"Windows VxD resources",XXFV_VIEW_STRUCT,L_STRUCT,linear_key(XX_LINEAR_DATA_STRUCT_WINDOWS_VXD_RESOURCE,0),linear_table(s,XX_LINEAR_TABLE_VXD_RESOURCES,0)) == XXFV_NO_NODE) return XXFV_NO_MEMORY;
    if(s->valid && s->reader->format.overlay_size > 0 && linear_add(d,parent,"Overlay",XXFV_VIEW_HEX,L_HEX,0,linear_range(d,(uint64_t)s->reader->format.overlay_offset,(uint64_t)s->reader->format.overlay_size,XXFV_NO_ADDRESS))==XXFV_NO_NODE) return XXFV_NO_MEMORY;
    return XXFV_OK;
}
static xxfv_status linear_expand(xxfv_document *d, void *opaque, size_t node)
{
    linear_state *s=(linear_state *)opaque;
    const xxfv_node *n=xxfv_node_get(d,node);
    uint32_t tag=n->tag, id=(uint32_t)n->index;
    size_t i,count,shown=0;
    if(tag==L_OBJECTS || tag==L_PAGES) {
        xx_linear_table_info table;
        count=tag==L_OBJECTS?s->header.object_count:s->header.module_page_count;
        /* Bound even damaged declared counts by the bytes in the file. */
        if(xx_linear_get_table_info(s->reader,tag==L_OBJECTS?XX_LINEAR_TABLE_OBJECTS:XX_LINEAR_TABLE_PAGE_MAP,&table)) {
            uint64_t total=(uint64_t)xxfv_document_size(d);
            size_t available=table.relative_offset<=total?(size_t)((total-table.relative_offset)/table.entry_size):0;
            if(count>available) count=available;
        } else count=0;
        for(i=0;i<count && i<LINEAR_CHILDREN;++i) {
            char title[48];
            size_t child;
            xxfv_range r=tag==L_OBJECTS?linear_object_range(s,(uint32_t)i):linear_page_range(s,(uint32_t)i);
            const xx_linear_object *object=tag==L_OBJECTS&&s->valid?xx_le_get_object(s->reader,(uint32_t)i):NULL;
            snprintf(title,sizeof(title),"%s %zu",tag==L_OBJECTS?"Object":"Page",i+1);
            child=linear_add(d,node,title,XXFV_VIEW_STRUCT,tag==L_OBJECTS?L_OBJECT:L_PAGE,i,r);
            if(child==XXFV_NO_NODE) return XXFV_NO_MEMORY;
            if(xxfv_range_has_bytes(&r) && linear_add(d,child,"Hex",XXFV_VIEW_HEX,L_HEX,0,r)==XXFV_NO_NODE) return XXFV_NO_MEMORY;
            if(object && (object->flags&4u) && xxfv_range_has_bytes(&r) && linear_add(d,child,"Disassembly",XXFV_VIEW_DISASM,L_HEX,0,r)==XXFV_NO_NODE) return XXFV_NO_MEMORY;
            if(tag==L_PAGES && s->valid) {
                /* Packed pages: their logical contents, expanded by the reader. */
                xx_linear_page_info page;
                if(xx_linear_get_page_info(s->reader,(uint32_t)i,&page) && (page.type==XX_LINEAR_PAGE_TYPE_ITERATED || page.type==XX_LINEAR_PAGE_TYPE_COMPRESSED) &&
                   linear_add(d,child,"Expanded",XXFV_VIEW_TEXT,L_EXPANDED,i,xxfv_range_none())==XXFV_NO_NODE) return XXFV_NO_MEMORY;
            }
        }
    } else if(tag==L_CATALOG) {
        count=xxfv_struct_count(d);
        for(i=0;i<count && shown<LINEAR_CHILDREN;++i) {
            const xxfv_struct *st=xxfv_struct_at(d,i);
            if(st->data.id==id) {
                char title[48];
                snprintf(title,sizeof(title),"Record %zu",st->occurrence+1);
                if(linear_add(d,node,title,XXFV_VIEW_STRUCT,L_STRUCT,linear_key(id,(uint32_t)st->occurrence),linear_range(d,(uint64_t)st->data.offset,(uint64_t)st->data.total_size,XXFV_NO_ADDRESS))==XXFV_NO_NODE) return XXFV_NO_MEMORY;
                ++shown;
            }
        }
    }
    return XXFV_OK;
}
static void linear_overview(xxfv_document *d, void *opaque, xxfv_content *c)
{
    linear_state *s=(linear_state *)opaque;
    (void)d;
    if(!s) return;
    xxfv_content_field(c,"Linear format",NULL,xxfv_range_none(),"%s",LINEAR_TITLE);
    xxfv_content_field(c,"Header offset",NULL,xxfv_range_none(),"0x%X",s->header.header_offset);
    xxfv_content_field(c,"CPU",NULL,xxfv_range_none(),"0x%04X",(unsigned)s->header.cpu_type);
    xxfv_content_field(c,"Objects",NULL,xxfv_range_none(),"%u",s->header.object_count);
    xxfv_content_field(c,"Pages",NULL,xxfv_range_none(),"%u",s->header.module_page_count);
    xxfv_content_field(c,"Page size",NULL,xxfv_range_none(),"%u",s->header.page_size);
    xxfv_content_field(c,"Reader valid",s->valid?"":"Damaged or unsupported tables; bounded raw inspection available",xxfv_range_none(),"%s",s->valid?"yes":"no");
}
static void linear_object_flags(uint32_t flags, char *out, size_t capacity)
{
    static const struct { uint32_t bit; const char *name; } names[] = {
        {1,"READABLE"},{2,"WRITABLE"},{4,"EXECUTABLE"},{8,"RESOURCE"},
        {0x10,"DISCARDABLE"},{0x20,"SHARED"},{0x40,"PRELOAD"},{0x80,"INVALID"},
        {0x400,"RESIDENT_LONG_LOCKABLE"},{0x1000,"16:16_ALIAS"},{0x2000,"BIG"},
        {0x4000,"CONFORMING"},{0x8000,"IOPL"}
    };
    size_t i;
    out[0] = 0;
    for (i=0;i<sizeof(names)/sizeof(names[0]);++i) {
        if (flags & names[i].bit) {
            size_t used = strlen(out);
            if (used < capacity) snprintf(out+used,capacity-used,"%s%s",used?" | ":"",names[i].name);
        }
    }
    if (flags & 0x300) {
        const char *name = (flags & 0x300)==0x300 ? "RESIDENT_CONTIGUOUS" : (flags & 0x100) ? "ZEROFILL" : "RESIDENT";
        size_t used = strlen(out);
        if (used < capacity) snprintf(out+used,capacity-used,"%s%s",used?" | ":"",name);
    }
}
static xxfv_status linear_fill_struct(xxfv_document *d, size_t index, xxfv_content *c)
{
    const xxfv_struct *st = xxfv_struct_at(d,index);
    uint32_t id = st ? st->data.id : 0;
    xxfv_status status = xxfv_struct_fill(d,index,c);
    if (status == XXFV_OK && !c->note &&
        (id == XX_LINEAR_DATA_STRUCT_NONRESIDENT_NAME_TABLE || id == XX_LINEAR_DATA_STRUCT_RESIDENT_NAME_TABLE ||
         id == XX_LINEAR_DATA_STRUCT_ENTRY_TABLE || id == XX_LINEAR_DATA_STRUCT_FIXUP_RECORDS ||
         id == XX_LINEAR_DATA_STRUCT_IMPORT_MODULE_TABLE || id == XX_LINEAR_DATA_STRUCT_IMPORT_PROCEDURE_TABLE ||
         id == XX_LINEAR_DATA_STRUCT_WINDOWS_VXD_RESOURCE))
        xxfv_content_set_note(c,"%zu decoded rows; DataStructs caps variable structures at 6000 rows",c->rows);
    return c->failed ? XXFV_NO_MEMORY : status;
}
/* The logical contents of an iterated (EXEPACK1) or compressed (EXEPACK2)
 * page as a hex listing; the reader does the expansion. */
static xxfv_status linear_fill_expanded(linear_state *s, uint32_t index, xxfv_content *c)
{
    xx_linear_page_info page;
    xx_pd_struct pd = xx_pd_init();
    size_t decoded = 0, at;
    uint8_t *buffer;
    xxfv_text text;
    c->view = XXFV_VIEW_TEXT;
    if (!xx_linear_get_page_info(s->reader,index,&page)) {
        xxfv_content_set_note(c,"Page map entry unavailable");
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    if (!s->header.page_size || s->header.page_size > XX_LINEAR_MAX_EXPANDED_PAGE_SIZE) {
        xxfv_content_set_note(c,"Unsupported page size %u",s->header.page_size);
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    buffer = (uint8_t *)malloc(s->header.page_size);
    if (!buffer) return XXFV_NO_MEMORY;
    if (!xx_linear_expand_page(s->reader,index,buffer,s->header.page_size,&decoded,&pd)) {
        free(buffer);
        xxfv_content_set_note(c,"Cannot expand the %s page: %s",page.type==XX_LINEAR_PAGE_TYPE_ITERATED?"iterated (EXEPACK1)":"compressed (EXEPACK2)",pd.error_string);
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    xxfv_text_init(&text);
    for (at = 0; at < s->header.page_size; at += 16) {
        size_t k, n = s->header.page_size - at < 16 ? s->header.page_size - at : 16;
        xxfv_text_printf(&text,"%08zX ",at);
        for (k = 0; k < 16; ++k) {
            if (k < n) xxfv_text_printf(&text," %02X",buffer[at+k]);
            else xxfv_text_puts(&text,"   ");
        }
        xxfv_text_puts(&text,"  ");
        for (k = 0; k < n; ++k) xxfv_text_printf(&text,"%c",buffer[at+k] >= 0x20 && buffer[at+k] < 0x7f ? buffer[at+k] : '.');
        xxfv_text_puts(&text,"\n");
    }
    free(buffer);
    if (text.failed || !xxfv_content_set_text(c,text.data ? text.data : "")) { xxfv_text_free(&text); return XXFV_NO_MEMORY; }
    xxfv_text_free(&text);
    xxfv_content_set_note(c,"%s page: 0x%llX packed bytes at file offset 0x%llX expand to 0x%zX bytes of the 0x%X-byte page (zero-filled after them)",
                          page.type==XX_LINEAR_PAGE_TYPE_ITERATED?"Iterated (EXEPACK1)":"Compressed (EXEPACK2)",(unsigned long long)page.declared_size,
                          (unsigned long long)page.file_offset,decoded,s->header.page_size);
    return c->failed?XXFV_NO_MEMORY:XXFV_OK;
}
static xxfv_status linear_fill(xxfv_document *d, void *opaque, size_t node, xxfv_content *c)
{
    linear_state *s=(linear_state *)opaque;
    const xxfv_node *n=xxfv_node_get(d,node);
    uint32_t tag=n->tag;
    uint64_t h=s->header.header_offset;
    if(tag==L_INFO) {
        unsigned os = s->header.target_os;
        const char *os_name = os==1 ? "OS/2" : os==2 ? "Windows" : os==3 ? "DOS" : os==4 ? "Windows 386" : "unknown";
        xxfv_content_field(c,"File",NULL,xxfv_range_none(),"%s",xxfv_document_path(d));
        xxfv_content_field(c,"Size",NULL,linear_range(d,0,(uint64_t)xxfv_document_size(d),XXFV_NO_ADDRESS),"%lld",(long long)xxfv_document_size(d));
        xxfv_content_field(c,"Type",NULL,xxfv_range_none(),"%s",xxfv_document_type_name(d));
        xxfv_content_field(c,"Architecture",NULL,xxfv_range_none(),"%s",xx_arch_to_string(xxfv_document_arch(d)));
        xxfv_content_field(c,"Target OS",NULL,linear_range(d,h+10,2,XXFV_NO_ADDRESS),"%s (0x%X)",os_name,os);
        xxfv_content_field(c,"Byte order",NULL,xxfv_range_none(),"%s",s->header.byte_order==0?"little":"unsupported");
        xxfv_content_field(c,"Word order",NULL,xxfv_range_none(),"%s",s->header.word_order==0?"little":"unsupported");
        xxfv_content_field(c,"Module flags",NULL,linear_range(d,h+0x10,4,XXFV_NO_ADDRESS),"0x%08X",s->header.module_flags);
        if (s->valid) {
            xxfv_content_field(c,"Format size",NULL,xxfv_range_none(),"%lld",(long long)s->reader->format.format_size);
            xxfv_content_field(c,"Overlay size",NULL,xxfv_range_none(),"%lld",(long long)s->reader->format.overlay_size);
        }
        xxfv_content_field(c,"Imports",NULL,xxfv_range_none(),"%llu",(unsigned long long)xxfv_document_record_total(d,XXFV_VIEW_IMPORTS));
        xxfv_content_field(c,"Exports",NULL,xxfv_range_none(),"%llu",(unsigned long long)xxfv_document_record_total(d,XXFV_VIEW_EXPORTS));
        xxfv_content_field(c,"Resources",NULL,xxfv_range_none(),"%llu",(unsigned long long)xxfv_document_record_total(d,XXFV_VIEW_RESOURCES));
        linear_overview(d,s,c);
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    if(tag==L_HEX) {
        c->view=n->view; c->range=n->range;
        if(n->index) xxfv_content_set_note(c,"Data range covers first %u of %llu pages",LINEAR_ROWS,(unsigned long long)n->index);
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    if(tag==L_EXPANDED) return linear_fill_expanded(s,(uint32_t)n->index,c);
    if(tag==L_STRUCT || tag==L_OBJECT || tag==L_PAGE) {
        uint32_t id=tag==L_OBJECT?XX_LINEAR_DATA_STRUCT_OBJECT_TABLE:tag==L_PAGE?XX_LINEAR_DATA_STRUCT_PAGE_MAP:(uint32_t)(n->index>>32);
        size_t occurrence=tag==L_STRUCT?(uint32_t)n->index:(size_t)n->index;
        size_t st=xxfv_struct_find(d,id,NULL,occurrence);
        if(st!=SIZE_MAX) {
            if(id==XX_LINEAR_DATA_STRUCT_DATA_PAGES) { const xxfv_struct *data=xxfv_struct_at(d,st); c->view=XXFV_VIEW_HEX; c->range=linear_range(d,(uint64_t)data->data.offset,(uint64_t)data->data.total_size,XXFV_NO_ADDRESS); return XXFV_OK; }
            {
                xxfv_status status = linear_fill_struct(d,st,c);
                if (status == XXFV_OK && tag == L_OBJECT)
                    xxfv_content_set_note(c,"Object extraction covers its contiguous file-backed prefix; inspect the page map for other pages");
                return c->failed ? XXFV_NO_MEMORY : status;
            }
        }
        c->view=XXFV_VIEW_HEX; c->range=n->range;
        xxfv_content_set_note(c,"Structure unavailable; bounded hex fallback. %s",xxfv_struct_error(d));
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    if(tag==L_OBJECTS || tag==L_PAGES) {
        static const char *const oc[]={"#","Virtual size","Base address","Flags","First page","Page count","Reserved","Attributes"};
        static const char *const pc[]={"#","Data offset","Data size","Flags","File offset","Page type"};
        static const char *const types[]={"valid","iterated","invalid","zero","range","iterated 2","reserved","reserved"};
        uint32_t count=tag==L_OBJECTS?s->header.object_count:s->header.module_page_count,i;
        if(!xxfv_content_columns(c,XXFV_VIEW_TABLE,tag==L_OBJECTS?8:6,tag==L_OBJECTS?oc:pc)) return XXFV_NO_MEMORY;
        for(i=0;i<count && i<LINEAR_ROWS;++i) {
            char values[8][256];
            const char *cells[8];
            unsigned j;
            xxfv_range r;
            snprintf(values[0],sizeof(values[0]),"%u",i+1);
            if(tag==L_OBJECTS) {
                xx_linear_object o;
                uint32_t raw[6];
                if(!xx_linear_get_raw_object(s->reader,i,&o,NULL)) break;
                raw[0]=o.virtual_size; raw[1]=o.base_address; raw[2]=o.flags; raw[3]=o.first_page; raw[4]=o.page_count; raw[5]=o.reserved;
                for(j=0;j<6;++j) snprintf(values[j+1],sizeof(values[j+1]),"0x%08X",raw[j]);
                linear_object_flags(o.flags,values[7],sizeof(values[7]));
                r=linear_object_range(s,i);
            } else {
                xx_linear_page_info p;
                if(!xx_linear_get_page_info(s->reader,i,&p)) break;
                snprintf(values[1],sizeof(values[1]),"0x%08X",p.data_offset);
                snprintf(values[2],sizeof(values[2]),"0x%X",p.data_size);
                snprintf(values[3],sizeof(values[3]),"0x%X",(unsigned)p.flags);
                r=linear_page_range(s,i);
                if(r.offset>=0) snprintf(values[4],sizeof(values[4]),"0x%llX",(unsigned long long)r.offset); else snprintf(values[4],sizeof(values[4]),"unmapped");
                snprintf(values[5],sizeof(values[5]),"%s",types[p.type&7u]);
            }
            for(j=0;j<(tag==L_OBJECTS?8u:6u);++j) cells[j]=values[j];
            if(xxfv_content_row(c,cells,r)==SIZE_MAX) return XXFV_NO_MEMORY;
        }
        xxfv_content_set_note(c,"%u of %u rows; first %u children on expansion%s",i,count,LINEAR_CHILDREN,i<count?"; table capped or truncated":"");
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    if(tag==L_CATALOG) {
        uint32_t id=(uint32_t)n->index;
        size_t i,count,total=0;
        static const char *const titles[]={"Record","Offset","Size","Structure"};
        if(id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE || id==XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE || id==XX_LINEAR_DATA_STRUCT_FIXUP_PAGE_TABLE) {
            static const char *const resource_cols[]={"#","Type","Name","Size","Object","Offset"};
            static const char *const directive_cols[]={"#","Directive","Length","Data offset"};
            static const char *const fixup_cols[]={"Page","Record offset","End offset","Record bytes"};
            xx_linear_table_info table;
            uint64_t entries,j;
            const char *const *columns=id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE?resource_cols:id==XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE?directive_cols:fixup_cols;
            if(!xxfv_content_columns(c,XXFV_VIEW_TABLE,id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE?6:4,columns)) return XXFV_NO_MEMORY;
            if(!xx_linear_get_table_info(s->reader,id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE?XX_LINEAR_TABLE_RESOURCES:id==XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE?XX_LINEAR_TABLE_MODULE_DIRECTIVES:XX_LINEAR_TABLE_FIXUP_PAGES,&table) || !table.present) {
                xxfv_content_set_note(c,"Table absent"); return c->failed?XXFV_NO_MEMORY:XXFV_OK;
            }
            entries=id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE?s->header.resource_count:id==XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE?xx_linear_get_number_of_module_directives(s->reader):xx_linear_get_number_of_fixup_pages(s->reader);
            for(j=0;j<entries && j<LINEAR_ROWS;++j) {
                char values[6][40]; const char *cells[6]; unsigned k;
                xxfv_range r;
                snprintf(values[0],sizeof(values[0]),"%llu",(unsigned long long)(j+1));
                if(id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE) {
                    xx_linear_resource_entry e;
                    if(!xx_linear_get_resource_entry(s->reader,(uint32_t)j,&e)) break;
                    r=xxfv_range_make(e.entry_file_offset,14,XXFV_NO_ADDRESS);
                    snprintf(values[1],sizeof(values[1]),"0x%X",(unsigned)e.type_id);
                    snprintf(values[2],sizeof(values[2]),"0x%X",(unsigned)e.name_id);
                    snprintf(values[3],sizeof(values[3]),"0x%X",e.size);
                    snprintf(values[4],sizeof(values[4]),"%u",(unsigned)e.object);
                    snprintf(values[5],sizeof(values[5]),"0x%X",e.offset);
                } else if(id==XX_LINEAR_DATA_STRUCT_MODULE_DIRECTIVE) {
                    xx_linear_module_directive e;
                    if(!xx_linear_get_module_directive(s->reader,(uint32_t)j,&e)) break;
                    r=xxfv_range_make(e.entry_file_offset,8,XXFV_NO_ADDRESS);
                    snprintf(values[1],sizeof(values[1]),"0x%X",(unsigned)e.directive);
                    snprintf(values[2],sizeof(values[2]),"%u",(unsigned)e.data_length);
                    snprintf(values[3],sizeof(values[3]),"0x%X",e.data_offset);
                } else {
                    xx_linear_fixup_page e;
                    if(!xx_linear_get_fixup_page(s->reader,j,&e)) break;
                    snprintf(values[1],sizeof(values[1]),"0x%X",e.record_offset);
                    snprintf(values[2],sizeof(values[2]),"0x%X",e.end_offset);
                    snprintf(values[3],sizeof(values[3]),"%u",e.records_size);
                    r=e.records_valid?xxfv_range_make(e.records_file_offset,(int64_t)e.records_size,XXFV_NO_ADDRESS):xxfv_range_none();
                }
                for(k=0;k<(id==XX_LINEAR_DATA_STRUCT_RESOURCE_TABLE?6u:4u);++k) cells[k]=values[k];
                if(xxfv_content_row(c,cells,r)==SIZE_MAX) return XXFV_NO_MEMORY;
            }
            xxfv_content_set_note(c,"%llu of %llu rows; decoded children capped at %u%s",(unsigned long long)j,(unsigned long long)entries,LINEAR_CHILDREN,j<entries?"; table capped or truncated":"");
            return c->failed?XXFV_NO_MEMORY:XXFV_OK;
        }
        /* SPEC tables already have decoded variable-length rows in DataStructs.
         * Display them directly when there is a single occurrence. */
        size_t first=SIZE_MAX;
        count=xxfv_struct_count(d);
        for(i=0;i<count;++i) { const xxfv_struct *st=xxfv_struct_at(d,i); if(st->data.id==id) { if(first==SIZE_MAX) first=i; ++total; } }
        if(total==1) return linear_fill_struct(d,first,c);
        if(!xxfv_content_columns(c,XXFV_VIEW_TABLE,4,titles)) return XXFV_NO_MEMORY;
        total=0;
        for(i=0;i<count;++i) {
            const xxfv_struct *st=xxfv_struct_at(d,i);
            if(st->data.id==id) {
                if(total<LINEAR_ROWS) {
                    char number[32],off[32],size[32]; const char *cells[]={number,off,size,st->name};
                    snprintf(number,sizeof(number),"%zu",st->occurrence+1);
                    snprintf(off,sizeof(off),"0x%llX",(unsigned long long)st->data.offset);
                    snprintf(size,sizeof(size),"0x%llX",(unsigned long long)st->data.total_size);
                    if(xxfv_content_row(c,cells,linear_range(d,(uint64_t)st->data.offset,(uint64_t)st->data.total_size,XXFV_NO_ADDRESS))==SIZE_MAX) return XXFV_NO_MEMORY;
                }
                ++total;
            }
        }
        xxfv_content_set_note(c,"%zu of %zu records; decoded children capped at %u%s",c->rows,total,LINEAR_CHILDREN,total?"":"; absent or unavailable");
        return c->failed?XXFV_NO_MEMORY:XXFV_OK;
    }
    return XXFV_UNSUPPORTED;
}
const xxfv_provider LINEAR_PROVIDER={XXFV_PROVIDER_ABI,LINEAR_NAME,LINEAR_TITLE,linear_detect,linear_create,linear_free,linear_open,linear_close,linear_build,linear_expand,linear_fill,linear_overview};
