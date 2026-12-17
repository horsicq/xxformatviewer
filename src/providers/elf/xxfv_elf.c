/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* ELF pages. The reader owns normalized headers and streams; DataStructs owns
 * structure definitions. Local decoding is limited to bounded table views. */
#include "xxformatviewer/xxformatviewer.h"
#include <xxfclib/formats/executable/elf/xx_elf.h>
#include <xxfclib/formats/executable/elf/xx_elf_dwarf_analysis.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const xxfv_provider xxfv_provider_elf;
#define ELF_LIMIT 20000u
#define ELF_PROGRAM (UINT64_C(1) << 63)
enum {
    E_STRUCT = 1, E_HEX, E_SECTIONS, E_PROGRAMS, E_SECTION, E_PROGRAM,
    E_SECTION_FIELDS, E_PROGRAM_FIELDS, E_DATA, E_ENTRY, E_OVERLAY,
    E_STRINGS, E_SYMBOLS, E_REL, E_RELA, E_RELR, E_DYNAMIC, E_LIBRARIES,
    E_RUNPATH, E_RPATH, E_INTERP, E_NOTES, E_WORDS, E_STRUCTS, E_CORE,
    E_DWARF, E_UNITS, E_DIES, E_DIE, E_ABBREVS, E_ABBREV, E_LINES,
    E_FILES, E_ANALYSIS, E_TYPES, E_FUNCTIONS, E_PARAMETERS, E_VARIABLES,
    E_ACCESSES, E_CAPABILITIES, E_NOTE
};
typedef struct elf_state {
    xx_elf *elf; /* borrowed from document */
    xx_elf_inspection inspect;
    int valid, has_debug, dwarf_loaded, analysis_loaded;
    uint64_t *extended_indices; /* companion header index for displayed symtabs */
    size_t displayed_sections;
    xx_elf_dwarf *dwarf;
    xx_elf_dwarf_analysis *analysis;
} elf_state;

static uint64_t number(const unsigned char *p, unsigned bytes, int be)
{
    uint64_t n = 0;
    unsigned i;
    for (i = 0; i < bytes; ++i) n = (n << 8) | p[be ? i : bytes - 1 - i];
    return n;
}
static xxfv_range bytes_range(xxfv_document *d, uint64_t off, uint64_t size, uint64_t address)
{
    uint64_t total = (uint64_t)xxfv_document_size(d);
    if (off > total || size > total - off) return xxfv_range_none();
    return xxfv_range_make((int64_t)off, (int64_t)size, address);
}
static size_t add(xxfv_document *d, size_t parent, const char *name, xxfv_view view,
                  unsigned tag, uint64_t index, xxfv_range range, int lazy)
{
    size_t n = xxfv_node_add(d, parent, name, view, &xxfv_provider_elf, tag, index, range);
    if (n != XXFV_NO_NODE && lazy) xxfv_node_set_flags(d, n, XXFV_NODE_LAZY);
    return n;
}
#define ADD(d,p,n,v,t,i,r,l) do { if (add(d,p,n,v,t,i,r,l) == XXFV_NO_NODE) return XXFV_NO_MEMORY; } while (0)
static int detect(xxfv_document *d)
{
    unsigned char h[64];
    unsigned size;
    int be;
    if (!xxfv_read(d, 0, h, 16) || memcmp(h, "\177ELF", 4)) return 0;
    if ((h[4] != 1 && h[4] != 2) || (h[5] != 1 && h[5] != 2) || h[6] != 1) return 20;
    size = h[4] == 2 ? 64 : 52;
    if (!xxfv_read(d, 0, h, size)) return 40;
    be = h[5] == 2;
    if (number(h + 20, 4, be) != 1 || number(h + (h[4] == 2 ? 52 : 40), 2, be) < size) return 40;
    return 100;
}
static bool memory_map(Abstractformat *format, xx_memory_map_mode_t mode, xx_memory_map *output, xx_pd_struct *pd)
{
    xx_elf *elf = (xx_elf *)format;
    if (mode == XX_MEMORY_MAP_MODE_UNKNOWN) {
        uint64_t i; int loaded = 0;
        for (i = 0; i < elf->program_header_count; ++i)
            if (elf->program_headers[i].type == XX_ELF_PROGRAM_LOAD) { loaded = 1; break; }
        if (elf->section_header_count && (!loaded || elf->type == XX_ELF_TYPE_REL)) mode = XX_MEMORY_MAP_MODE_SECTIONS;
    }
    return xx_elf_get_memory_map(format,mode,output,pd);
}
static Abstractformat *create_reader(xxfv_document *d)
{
    xx_elf *elf = xx_elf_create(xxfv_document_device(d), 0);
    if (elf) elf->format.get_memory_map = memory_map;
    return xx_elf_to_format(elf);
}
static void free_reader(Abstractformat *r) { xx_elf_free((xx_elf *)r); }
static void section_name(xxfv_document *d, elf_state *s, uint64_t index, char *out, size_t capacity);
static xxfv_status open_elf(xxfv_document *d, void **out)
{
    elf_state *s = (elf_state *)calloc(1, sizeof(*s));
    uint64_t i;
    if (!s) return XXFV_NO_MEMORY;
    s->elf = (xx_elf *)xxfv_document_reader(d);
    s->valid = s->elf && s->elf->header_size >= (s->elf->elf_class == 2 ? 64 : 52);
    if (s->valid) {
        s->displayed_sections = (size_t)(s->elf->section_header_count > ELF_LIMIT ? ELF_LIMIT : s->elf->section_header_count);
        if (s->displayed_sections) {
            s->extended_indices = (uint64_t *)malloc(s->displayed_sections*sizeof(*s->extended_indices));
            if (!s->extended_indices) { free(s); return XXFV_NO_MEMORY; }
            for (i = 0; i < s->displayed_sections; ++i) s->extended_indices[i] = UINT64_MAX;
        }
        xx_elf_inspect_parse(s->elf, &s->inspect, NULL);
        xxfv_document_set_entry(d, s->elf->type == XX_ELF_TYPE_REL || !s->elf->entry_point ? XXFV_NO_ADDRESS : s->elf->entry_point);
        /* Metadata association scans the reader's already validated array,
         * independently of the visible row cap (XINDEX companions are often
         * beyond section 65535). No file-sized allocations are made here. */
        for (i = 0; i < s->elf->section_header_count; ++i) {
            const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,i);
            char name[256];
            if (h->type == XX_ELF_SECTION_SYMTAB_SHNDX && h->link < s->displayed_sections)
                s->extended_indices[h->link] = i;
            if (!s->has_debug && h->type == XX_ELF_SECTION_PROGBITS) {
                section_name(d, s, i, name, sizeof(name));
                if (!strncmp(name, ".debug_", 7) || !strncmp(name, ".zdebug_", 8)) s->has_debug = 1;
            }
        }
    }
    *out = s;
    return XXFV_OK;
}
static void close_elf(void *opaque)
{
    elf_state *s = (elf_state *)opaque;
    if (!s) return;
    xx_elf_dwarf_analysis_free(s->analysis);
    xx_elf_dwarf_free(s->dwarf);
    xx_elf_inspect_free(&s->inspect);
    free(s->extended_indices);
    free(s);
}
/* A bounded, printable preview. Never scan to an untrusted NUL beyond a range. */
static size_t string_at(xxfv_document *d, uint64_t off, uint64_t size, char *out, size_t capacity)
{
    unsigned char buf[1024];
    size_t i, n = size < sizeof(buf) ? (size_t)size : sizeof(buf);
    if (!capacity) return 0;
    out[0] = 0;
    if (!n || !xxfv_read(d, (int64_t)off, buf, n)) return 0;
    for (i = 0; i < n && i + 1 < capacity && buf[i]; ++i) out[i] = buf[i] >= 32 && buf[i] < 127 ? (char)buf[i] : '.';
    out[i] = 0;
    return i;
}
static void section_name(xxfv_document *d, elf_state *s, uint64_t index, char *out, size_t capacity)
{
    const xx_elf_section_header *h = xx_elf_get_section_header(s->elf, index);
    const xx_elf_section_header *str = xx_elf_get_section_header(s->elf, s->elf->section_name_index);
    out[0] = 0;
    if (h && str && str->type == XX_ELF_SECTION_STRTAB && h->name_offset < str->size)
        string_at(d, str->offset + h->name_offset, str->size - h->name_offset, out, capacity);
}
static const char *program_type(uint32_t type)
{
    switch (type) {
        case 0: return "NULL"; case 1: return "LOAD"; case 2: return "DYNAMIC";
        case 3: return "INTERP"; case 4: return "NOTE"; case 6: return "PHDR";
        case 7: return "TLS"; case 0x6474e550: return "GNU_EH_FRAME";
        case 0x6474e551: return "GNU_STACK"; case 0x6474e552: return "GNU_RELRO";
        case 0x6474e553: return "GNU_PROPERTY"; default: return "Unknown";
    }
}
static const char *section_type(uint32_t type)
{
    switch (type) {
        case 0: return "NULL"; case 1: return "PROGBITS"; case 2: return "SYMTAB";
        case 3: return "STRTAB"; case 4: return "RELA"; case 5: return "HASH";
        case 6: return "DYNAMIC"; case 7: return "NOTE"; case 8: return "NOBITS";
        case 9: return "REL"; case 11: return "DYNSYM"; case 14: return "INIT_ARRAY";
        case 15: return "FINI_ARRAY"; case 16: return "PREINIT_ARRAY";
        case 17: return "GROUP"; case 18: return "SYMTAB_SHNDX"; case 19: return "RELR";
        case 0x6ffffff6: return "GNU_HASH"; case 0x6ffffffd: return "GNU_VERDEF";
        case 0x6ffffffe: return "GNU_VERNEED"; case 0x6fffffff: return "GNU_VERSYM";
        default: return "Unknown";
    }
}
static xxfv_range section_range(xxfv_document *d, const xx_elf_section_header *h)
{
    if (!h || h->type == XX_ELF_SECTION_NOBITS || h->type == XX_ELF_SECTION_NULL) return xxfv_range_none();
    return bytes_range(d, h->offset, h->size, h->flags & 2 ? h->address : XXFV_NO_ADDRESS);
}
static xxfv_status build(xxfv_document *d, void *opaque, size_t parent)
{
    elf_state *s = (elf_state *)opaque;
    xx_elf *e = s->elf;
    xxfv_range none = xxfv_range_none();
    uint32_t hid = e && e->elf_class == 2 ? XX_ELF_DATA_STRUCT_ELF_HEADER64 : XX_ELF_DATA_STRUCT_ELF_HEADER32;
    uint64_t hs = e && e->elf_class == 2 ? 64 : 52;
    ADD(d,parent,"ELF header",XXFV_VIEW_STRUCT,E_STRUCT,(uint64_t)hid << 32,bytes_range(d,0,hs,XXFV_NO_ADDRESS),0);
    if (!s->valid) return XXFV_OK;
    ADD(d,parent,"Sections",XXFV_VIEW_TABLE,E_SECTIONS,0,none,1);
    ADD(d,parent,"Programs",XXFV_VIEW_TABLE,E_PROGRAMS,0,none,1);
    ADD(d,parent,"Entry point",XXFV_VIEW_FIELDS,E_ENTRY,0,none,0);
    if (s->inspect.nOverlaySize > 0) {
        xxfv_range r = bytes_range(d, (uint64_t)s->inspect.nOverlayOffset, (uint64_t)s->inspect.nOverlaySize, XXFV_NO_ADDRESS);
        ADD(d,parent,"Overlay",XXFV_VIEW_FIELDS,E_OVERLAY,0,r,1);
    }
    if (s->inspect.nCoreRegisterCount) ADD(d,parent,"Core registers",XXFV_VIEW_TABLE,E_CORE,0,none,0);
    if (s->has_debug) ADD(d,parent,"DWARF",XXFV_VIEW_GROUP,E_DWARF,0,none,1);
    ADD(d,parent,"Tool capabilities",XXFV_VIEW_TEXT,E_CAPABILITIES,0,none,0);
    return XXFV_OK;
}
static unsigned dataset(uint32_t type, const char **name)
{
    switch (type) {
        case 2: case 11: *name = "Symbols"; return E_SYMBOLS;
        case 3: *name = "String table"; return E_STRINGS;
        case 4: *name = "RELA"; return E_RELA;
        case 6: *name = "Dynamic tags"; return E_DYNAMIC;
        case 7: *name = "Notes"; return E_NOTES;
        case 9: *name = "REL"; return E_REL;
        case 19: *name = "RELR"; return E_RELR;
        case 14: case 15: case 16: *name = "Addresses"; return E_WORDS;
        case 17: *name = "Groups"; return E_WORDS;
        case 18: *name = "Extended indices"; return E_WORDS;
        case 5: *name = "SysV hash"; return E_STRUCTS;
        case 0x6ffffff6: *name = "GNU hash"; return E_STRUCTS;
        case 0x6ffffffd: case 0x6ffffffe: case 0x6fffffff: *name = "Symbol versions"; return E_STRUCTS;
        default: *name = "Decoded structures"; return E_STRUCTS;
    }
}
static int inside(const xxfv_range *r, const xxfv_struct *st)
{
    return r->offset >= 0 && r->size >= 0 && st->data.offset >= r->offset && st->data.total_size >= 0 &&
        st->data.offset - r->offset <= r->size && st->data.total_size <= r->size - (st->data.offset - r->offset);
}
static xxfv_range linked_strings(xxfv_document *d, elf_state *s, const xxfv_node *n);
typedef struct elf_note {
    uint64_t size, name_size, descriptor, descriptor_size, type;
} elf_note;
static int read_note(xxfv_document *d, elf_state *s, const xxfv_node *n, uint64_t pos, elf_note *note)
{
    unsigned char b[12]; uint64_t alignment = 4, total, end;
    if (n->range.offset < 0 || n->range.size < 0) return 0;
    total = (uint64_t)n->range.size;
    if (pos > total || total-pos < 12 || !xxfv_read(d,n->range.offset+(int64_t)pos,b,12)) return 0;
    if (n->index & ELF_PROGRAM) {
        const xx_elf_program_header *h = xx_elf_get_program_header(s->elf,n->index & ~ELF_PROGRAM);
        if (h && h->alignment == 8) alignment = 8;
    } else {
        const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
        if (h && h->address_alignment == 8) alignment = 8;
    }
    note->name_size = number(b,4,s->elf->data_encoding == 2);
    note->descriptor_size = number(b+4,4,s->elf->data_encoding == 2);
    note->type = number(b+8,4,s->elf->data_encoding == 2);
    if (note->name_size > total-pos-12) return 0;
    note->descriptor = (pos+12+note->name_size+alignment-1)&~(alignment-1);
    if (note->descriptor > total || note->descriptor_size > total-note->descriptor) return 0;
    end = (note->descriptor+note->descriptor_size+alignment-1)&~(alignment-1);
    if (end > total) return 0;
    note->size = end-pos;
    return 1;
}
static xxfv_status expand_structs(xxfv_document *d, size_t parent, xxfv_range range)
{
    size_t i, total = xxfv_struct_count(d), shown = 0;
    for (i = 0; i < total && shown < ELF_LIMIT; ++i) {
        const xxfv_struct *st = xxfv_struct_at(d, i);
        char title[256];
        if (!inside(&range, st)) continue;
        snprintf(title, sizeof(title), "[%zu] %s", shown, st->name);
        ADD(d,parent,title,XXFV_VIEW_STRUCT,E_STRUCT,((uint64_t)st->data.id << 32) | st->occurrence,
            bytes_range(d,(uint64_t)st->data.offset,(uint64_t)st->data.total_size,XXFV_NO_ADDRESS),0);
        ++shown;
    }
    return XXFV_OK;
}
static xxfv_status expand(xxfv_document *d, void *opaque, size_t id)
{
    elf_state *s = (elf_state *)opaque;
    const xxfv_node *ptr = xxfv_node_get(d, id);
    xxfv_node n = *ptr; /* adding nodes invalidates pointers */
    xx_elf *e = s->elf;
    uint64_t i;
    xxfv_range none = xxfv_range_none();
    if (n.tag == E_SECTIONS || n.tag == E_PROGRAMS) {
        uint64_t count = n.tag == E_SECTIONS ? e->section_header_count : e->program_header_count;
        for (i = 0; i < count && i < ELF_LIMIT; ++i) {
            char title[320], name[256];
            xxfv_range r;
            if (n.tag == E_SECTIONS) {
                const xx_elf_section_header *h = xx_elf_get_section_header(e,i);
                section_name(d,s,i,name,sizeof(name));
                snprintf(title,sizeof(title),"[%llu] %s",(unsigned long long)i,*name ? name : "(no name)");
                r = section_range(d,h);
            } else {
                const xx_elf_program_header *h = xx_elf_get_program_header(e,i);
                snprintf(title,sizeof(title),"[%llu] %s",(unsigned long long)i,program_type(h->type));
                r = bytes_range(d,h->offset,h->file_size,h->virtual_address);
            }
            ADD(d,id,title,XXFV_VIEW_GROUP,n.tag == E_SECTIONS ? E_SECTION : E_PROGRAM,i,r,1);
        }
    } else if (n.tag == E_SECTION || n.tag == E_PROGRAM) {
        int prog = n.tag == E_PROGRAM;
        uint32_t hid = prog ? (e->elf_class == 2 ? XX_ELF_DATA_STRUCT_PROGRAM_HEADER64 : XX_ELF_DATA_STRUCT_PROGRAM_HEADER32) :
            (e->elf_class == 2 ? XX_ELF_DATA_STRUCT_SECTION_HEADER64 : XX_ELF_DATA_STRUCT_SECTION_HEADER32);
        uint64_t off = prog ? e->program_header_offset : e->section_header_offset;
        uint64_t stride = prog ? e->program_header_entry_size : e->section_header_entry_size;
        const char *name;
        unsigned kind;
        uint64_t owner = n.index | (prog ? ELF_PROGRAM : 0);
        ADD(d,id,"Header",XXFV_VIEW_STRUCT,E_STRUCT,((uint64_t)hid << 32) | n.index,bytes_range(d,off+n.index*stride,stride,XXFV_NO_ADDRESS),0);
        ADD(d,id,"Fields",XXFV_VIEW_FIELDS,prog ? E_PROGRAM_FIELDS : E_SECTION_FIELDS,n.index,none,0);
        ADD(d,id,"Data",XXFV_VIEW_HEX,E_DATA,owner,n.range,0);
        if (!prog) {
            const xx_elf_section_header *h = xx_elf_get_section_header(e,n.index);
            char sn[256];
            kind = dataset(h->type,&name);
            section_name(d,s,n.index,sn,sizeof(sn));
            if (!strcmp(sn,".interp")) { kind = E_INTERP; name = "Interpreter"; }
            else if (!strncmp(sn,".eh_frame",9) || !strcmp(sn,".ARM.exidx")) name = "Unwind";
            else if (!strcmp(sn,".gnu_debuglink") || !strcmp(sn,".go.buildinfo") || !strcmp(sn,".comment") || strstr(sn,"attributes")) name = "Build metadata";
            if (h->flags & 0x800) { kind = E_STRUCTS; name = "Compression"; }
            if (xxfv_range_has_bytes(&n.range)) ADD(d,id,name,kind == E_INTERP ? XXFV_VIEW_TEXT : XXFV_VIEW_TABLE,kind,owner,n.range,kind != E_INTERP && kind != E_STRINGS && kind != E_WORDS);
        } else {
            const xx_elf_program_header *h = xx_elf_get_program_header(e,n.index);
            kind = h->type == 2 ? E_DYNAMIC : h->type == 3 ? E_INTERP : (h->type == 4 || h->type == 0x6474e553) ? E_NOTES : E_STRUCTS;
            name = kind == E_DYNAMIC ? "Dynamic tags" : kind == E_INTERP ? "Interpreter" : kind == E_NOTES ? "Notes" : "Decoded structures";
            if (xxfv_range_has_bytes(&n.range) && kind != E_STRUCTS)
                ADD(d,id,name,kind == E_INTERP ? XXFV_VIEW_TEXT : XXFV_VIEW_TABLE,kind,owner,n.range,kind != E_INTERP);
        }
    } else if (n.tag == E_DYNAMIC) {
        xxfv_range strings = linked_strings(d,s,&n);
        ADD(d,id,"Libraries",XXFV_VIEW_TABLE,E_LIBRARIES,n.index,n.range,0);
        ADD(d,id,"RunPath",XXFV_VIEW_TABLE,E_RUNPATH,n.index,n.range,0);
        ADD(d,id,"RPath",XXFV_VIEW_TABLE,E_RPATH,n.index,n.range,0);
        if (xxfv_range_has_bytes(&strings)) ADD(d,id,"String table",XXFV_VIEW_TABLE,E_STRINGS,n.index,strings,0);
        return expand_structs(d,id,n.range);
    } else if (n.tag == E_NOTES) {
        uint64_t pos = 0;
        for (i = 0; i < ELF_LIMIT; ++i) {
            elf_note note; char name[256], title[320];
            if (!read_note(d,s,&n,pos,&note)) break;
            string_at(d,(uint64_t)n.range.offset+pos+12,note.name_size,name,sizeof(name));
            snprintf(title,sizeof(title),"[%llu] %s",(unsigned long long)i,*name ? name : "(no name)");
            ADD(d,id,title,XXFV_VIEW_GROUP,E_NOTE,n.index,bytes_range(d,(uint64_t)n.range.offset+pos,note.size,XXFV_NO_ADDRESS),1);
            pos += note.size;
        }
    } else if (n.tag == E_NOTE) {
        elf_note note; uint64_t header_index = ((uint64_t)XX_ELF_DATA_STRUCT_NOTE_HEADER << 32) | UINT32_MAX;
        size_t at, total = xxfv_struct_count(d);
        if (!read_note(d,s,&n,0,&note)) return XXFV_OK;
        for (at = 0; at < total; ++at) {
            const xxfv_struct *st = xxfv_struct_at(d,at);
            if (st->data.id == XX_ELF_DATA_STRUCT_NOTE_HEADER && st->data.offset == n.range.offset) {
                header_index = ((uint64_t)st->data.id << 32) | st->occurrence; break;
            }
        }
        ADD(d,id,"Header",XXFV_VIEW_STRUCT,E_STRUCT,header_index,bytes_range(d,(uint64_t)n.range.offset,12,XXFV_NO_ADDRESS),0);
        ADD(d,id,"Descriptor",XXFV_VIEW_HEX,E_HEX,0,bytes_range(d,(uint64_t)n.range.offset+note.descriptor,note.descriptor_size,XXFV_NO_ADDRESS),0);
        ADD(d,id,"Decoded descriptor",XXFV_VIEW_TABLE,E_STRUCTS,n.index,bytes_range(d,(uint64_t)n.range.offset+note.descriptor,note.descriptor_size,XXFV_NO_ADDRESS),1);
    } else if (n.tag == E_STRUCTS || n.tag == E_SYMBOLS || n.tag == E_REL || n.tag == E_RELA || n.tag == E_RELR) {
        return expand_structs(d,id,n.range);
    } else if (n.tag == E_OVERLAY) {
        ADD(d,id,"Data",XXFV_VIEW_HEX,E_HEX,0,n.range,0);
    } else if (n.tag == E_DWARF) {
        ADD(d,id,"Units",XXFV_VIEW_TABLE,E_UNITS,0,none,0);
        ADD(d,id,"DIEs",XXFV_VIEW_TABLE,E_DIES,0,none,1);
        ADD(d,id,"Abbreviations",XXFV_VIEW_TABLE,E_ABBREVS,0,none,1);
        ADD(d,id,"Lines",XXFV_VIEW_TABLE,E_LINES,0,none,0);
        ADD(d,id,"Files",XXFV_VIEW_TABLE,E_FILES,0,none,0);
        ADD(d,id,"Analysis",XXFV_VIEW_GROUP,E_ANALYSIS,0,none,1);
    } else if (n.tag == E_ANALYSIS) {
        ADD(d,id,"Types",XXFV_VIEW_TABLE,E_TYPES,0,none,0);
        ADD(d,id,"Functions",XXFV_VIEW_TABLE,E_FUNCTIONS,0,none,0);
        ADD(d,id,"Parameters",XXFV_VIEW_TABLE,E_PARAMETERS,0,none,0);
        ADD(d,id,"Variables",XXFV_VIEW_TABLE,E_VARIABLES,0,none,0);
        ADD(d,id,"Accesses",XXFV_VIEW_TABLE,E_ACCESSES,0,none,0);
    } else if (n.tag == E_DIES || n.tag == E_ABBREVS) {
        uint64_t count;
        if (!s->dwarf_loaded) { s->dwarf_loaded = 1; s->dwarf = xx_elf_dwarf_create(e,NULL); }
        count = n.tag == E_DIES ? xx_elf_dwarf_get_number_of_dies(s->dwarf) : xx_elf_dwarf_get_number_of_abbreviations(s->dwarf);
        for (i = 0; i < count && i < ELF_LIMIT; ++i) {
            char title[64];
            snprintf(title,sizeof(title),"[%llu]",(unsigned long long)i);
            ADD(d,id,title,XXFV_VIEW_TABLE,n.tag == E_DIES ? E_DIE : E_ABBREV,i,none,0);
        }
    }
    return XXFV_OK;
}

static void cap_note(xxfv_content *c, uint64_t total)
{
    if (total > ELF_LIMIT) xxfv_content_set_note(c,"first %u of %llu entries",ELF_LIMIT,(unsigned long long)total);
}
static void table_note(xxfv_content *c, uint64_t total, int trailing, const char *kind)
{
    if (trailing && total > ELF_LIMIT)
        xxfv_content_set_note(c,"first %u of %llu entries; incomplete trailing %s record",ELF_LIMIT,(unsigned long long)total,kind);
    else if (trailing) xxfv_content_set_note(c,"Incomplete trailing %s record",kind);
    else cap_note(c,total);
}
static void hexnum(char *out, uint64_t n) { snprintf(out,32,"0x%llX",(unsigned long long)n); }
static uint64_t stored_program_size(xxfv_document *d, elf_state *s, uint64_t index, uint64_t fallback)
{
    unsigned char raw[8];
    unsigned width = s->elf->elf_class == 2 ? 8 : 4;
    uint64_t off = s->elf->program_header_offset+index*s->elf->program_header_entry_size+(width == 8 ? 32 : 16);
    if (!xxfv_read(d,(int64_t)off,raw,width)) return fallback;
    return number(raw,width,s->elf->data_encoding == 2);
}
static xxfv_status fill_headers(xxfv_document *d, elf_state *s, int programs, xxfv_content *c)
{
    static const char *const sections[] = {"#", "Name", "sh_type", "sh_flags", "sh_addr", "sh_offset", "sh_size", "sh_link", "sh_info"};
    static const char *const progs[] = {"#", "p_type", "p_flags", "p_offset", "p_vaddr", "p_paddr", "p_filesz", "p_memsz", "p_align"};
    uint64_t i, count = programs ? s->elf->program_header_count : s->elf->section_header_count;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,9,programs ? progs : sections)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        char b[9][32], name[256]; const char *cells[9]; unsigned j; xxfv_range r;
        for (j = 0; j < 9; ++j) { b[j][0] = 0; cells[j] = b[j]; }
        snprintf(b[0],32,"%llu",(unsigned long long)i);
        if (programs) {
            const xx_elf_program_header *h = xx_elf_get_program_header(s->elf,i);
            hexnum(b[1],h->type); hexnum(b[2],h->flags); hexnum(b[3],h->offset);
            hexnum(b[4],h->virtual_address); hexnum(b[5],h->physical_address); hexnum(b[6],stored_program_size(d,s,i,h->file_size));
            hexnum(b[7],h->memory_size); hexnum(b[8],h->alignment);
            r = bytes_range(d,h->offset,h->file_size,h->virtual_address);
        } else {
            const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,i);
            section_name(d,s,i,name,sizeof(name)); cells[1] = name;
            hexnum(b[2],h->type); hexnum(b[3],h->flags); hexnum(b[4],h->address);
            hexnum(b[5],h->offset); hexnum(b[6],h->size); hexnum(b[7],h->link); hexnum(b[8],h->info);
            r = section_range(d,h);
        }
        if (xxfv_content_row(c,cells,r) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    cap_note(c,count);
    if (!programs && count <= ELF_LIMIT) xxfv_content_set_note(c,"Additional raw fields and decoded type are in each section's Header and Fields pages");
    return XXFV_OK;
}
static xxfv_status fill_fields(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    /* Keep normalized values associated with their stored fields. Header
     * pages retain the complete DataStructs field metadata and raw values. */
    uint64_t base = n->tag == E_SECTION_FIELDS ? s->elf->section_header_offset+n->index*s->elf->section_header_entry_size :
        s->elf->program_header_offset+n->index*s->elf->program_header_entry_size;
    unsigned field_index = 0;
    static const unsigned section32_offsets[] = {0,4,8,12,16,20,24,28,32,36};
    static const unsigned section64_offsets[] = {0,4,8,16,24,32,40,44,48,56};
    static const unsigned section32_sizes[] = {4,4,4,4,4,4,4,4,4,4};
    static const unsigned section64_sizes[] = {4,4,8,8,8,8,4,4,8,8};
    static const unsigned program32_offsets[] = {0,24,4,8,12,16,16,20,28};
    static const unsigned program64_offsets[] = {0,4,8,16,24,32,32,40,48};
    static const unsigned program32_sizes[] = {4,4,4,4,4,4,4,4,4};
    static const unsigned program64_sizes[] = {4,4,8,8,8,8,8,8,8};
    const unsigned *offsets = n->tag == E_SECTION_FIELDS ? (s->elf->elf_class == 2 ? section64_offsets : section32_offsets) :
        (s->elf->elf_class == 2 ? program64_offsets : program32_offsets);
    const unsigned *sizes = n->tag == E_SECTION_FIELDS ? (s->elf->elf_class == 2 ? section64_sizes : section32_sizes) :
        (s->elf->elf_class == 2 ? program64_sizes : program32_sizes);
#define FIELD(name,value,comment) do { \
    xxfv_content_field(c,name,comment,bytes_range(d,base+offsets[field_index],sizes[field_index],XXFV_NO_ADDRESS),"0x%llX",(unsigned long long)(value)); \
    ++field_index; \
} while (0)
    if (n->tag == E_SECTION_FIELDS) {
        const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
        FIELD("sh_name",h->name_offset,NULL); FIELD("sh_type",h->type,section_type(h->type)); FIELD("sh_flags",h->flags,NULL);
        FIELD("sh_addr",h->address,NULL); FIELD("sh_offset",h->offset,NULL); FIELD("sh_size",h->size,NULL);
        FIELD("sh_link",h->link,"Linked section index"); FIELD("sh_info",h->info,NULL);
        FIELD("sh_addralign",h->address_alignment,NULL); FIELD("sh_entsize",h->entry_size,NULL);
        if (h->type == XX_ELF_SECTION_NOBITS) xxfv_content_set_note(c,"NOBITS: virtual bytes; no file payload");
    } else {
        const xx_elf_program_header *h = xx_elf_get_program_header(s->elf,n->index);
        uint64_t raw_size = stored_program_size(d,s,n->index,h->file_size);
        FIELD("p_type",h->type,program_type(h->type)); FIELD("p_flags",h->flags,NULL); FIELD("p_offset",h->offset,NULL);
        FIELD("p_vaddr",h->virtual_address,NULL); FIELD("p_paddr",h->physical_address,NULL);
        FIELD("p_filesz (stored)",raw_size,NULL); FIELD("p_filesz (file-backed)",h->file_size,"Reader clamps beyond EOF");
        FIELD("p_memsz",h->memory_size,NULL); FIELD("p_align",h->alignment,NULL);
    }
#undef FIELD
    return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
}
/* Locate the string table associated with a symbol or dynamic dataset. */
static xxfv_range linked_strings(xxfv_document *d, elf_state *s, const xxfv_node *n)
{
    if (!(n->index & ELF_PROGRAM)) {
        const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
        const xx_elf_section_header *str = h ? xx_elf_get_section_header(s->elf,h->link) : NULL;
        if (str && str->type == XX_ELF_SECTION_STRTAB) return section_range(d,str);
    } else {
        uint64_t at, addr = 0, size = 0, stride = s->elf->elf_class == 2 ? 16 : 8, count;
        unsigned width = s->elf->elf_class == 2 ? 8 : 4;
        unsigned char b[16]; int be = s->elf->data_encoding == 2;
        if (n->range.offset < 0 || n->range.size < 0) return xxfv_range_none();
        count = (uint64_t)n->range.size/stride;
        for (at = 0; at < count && at < ELF_LIMIT; ++at) {
            uint64_t tag, val;
            if (!xxfv_read(d,n->range.offset+(int64_t)(at*stride),b,(size_t)stride)) break;
            tag = number(b,width,be); val = number(b+width,width,be);
            if (!tag) break;
            if (tag == 5) addr = val;
            if (tag == 10) size = val;
        }
        if (addr && size) {
            int64_t off = xxfv_document_address_to_offset(d,addr);
            int64_t last = size-1 <= UINT64_MAX-addr ? xxfv_document_address_to_offset(d,addr+size-1) : -1;
            if (off >= 0 && last >= off && (uint64_t)(last-off) == size-1) return bytes_range(d,(uint64_t)off,size,addr);
        }
    }
    return xxfv_range_none();
}
static void table_string(xxfv_document *d, xxfv_range r, uint64_t index, char *out, size_t size)
{
    if (r.offset >= 0 && r.size >= 0 && index < (uint64_t)r.size) string_at(d,(uint64_t)r.offset+index,(uint64_t)r.size-index,out,size);
    else snprintf(out,size,"<invalid string 0x%llX>",(unsigned long long)index);
}
static const char *dynamic_name(uint64_t tag)
{
    switch (tag) {
        case 0: return "NULL"; case 1: return "NEEDED"; case 2: return "PLTRELSZ";
        case 3: return "PLTGOT"; case 4: return "HASH"; case 5: return "STRTAB";
        case 6: return "SYMTAB"; case 7: return "RELA"; case 8: return "RELASZ";
        case 9: return "RELAENT"; case 10: return "STRSZ"; case 11: return "SYMENT";
        case 12: return "INIT"; case 13: return "FINI"; case 14: return "SONAME";
        case 15: return "RPATH"; case 16: return "SYMBOLIC"; case 17: return "REL";
        case 18: return "RELSZ"; case 19: return "RELENT"; case 20: return "PLTREL";
        case 21: return "DEBUG"; case 22: return "TEXTREL"; case 23: return "JMPREL";
        case 25: return "INIT_ARRAY"; case 26: return "FINI_ARRAY"; case 27: return "INIT_ARRAYSZ";
        case 28: return "FINI_ARRAYSZ"; case 29: return "RUNPATH"; case 30: return "FLAGS";
        case 35: return "RELRSZ"; case 36: return "RELR"; case 37: return "RELRENT";
        case 0x6ffffef5: return "GNU_HASH"; case 0x6ffffff0: return "VERSYM";
        case 0x6ffffffb: return "FLAGS_1"; case 0x6ffffffe: return "VERNEED";
        case 0x6fffffff: return "VERNEEDNUM"; default: return "Unknown";
    }
}
static xxfv_status fill_dynamic(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "d_tag", "d_value", "Type", "String"};
    uint64_t i, stride = s->elf->elf_class == 2 ? 16 : 8, count;
    unsigned width = s->elf->elf_class == 2 ? 8 : 4; int be = s->elf->data_encoding == 2;
    xxfv_range str = linked_strings(d,s,n);
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,5,titles)) return XXFV_NO_MEMORY;
    if (n->range.offset < 0 || n->range.size < 0) return XXFV_OK;
    if (!(n->index & ELF_PROGRAM)) {
        const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
        if (h && h->entry_size) { if (h->entry_size < stride) { xxfv_content_set_note(c,"Invalid dynamic entry stride"); return XXFV_OK; } stride = h->entry_size; }
    }
    count = (uint64_t)n->range.size/stride;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        unsigned char b[16]; char idx[32], tagstr[32], value[32], text[1024];
        uint64_t tag, val; const char *cells[5];
        if (!xxfv_read(d,n->range.offset+(int64_t)(i*stride),b,width*2)) break;
        tag = number(b,width,be); val = number(b+width,width,be);
        if (n->tag == E_LIBRARIES && tag != 1) { if (!tag) break; continue; }
        if (n->tag == E_RUNPATH && tag != 29) { if (!tag) break; continue; }
        if (n->tag == E_RPATH && tag != 15) { if (!tag) break; continue; }
        snprintf(idx,sizeof(idx),"%llu",(unsigned long long)i); hexnum(tagstr,tag); hexnum(value,val); text[0] = 0;
        if (tag == 1 || tag == 14 || tag == 15 || tag == 29) table_string(d,str,val,text,sizeof(text));
        cells[0] = idx; cells[1] = tagstr; cells[2] = value; cells[3] = dynamic_name(tag); cells[4] = text;
        if (xxfv_content_row(c,cells,bytes_range(d,(uint64_t)n->range.offset+i*stride,width*2,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
        if (!tag) break;
    }
    /* A DT_NULL terminator ends the logical array before physical padding. */
    table_note(c,i >= ELF_LIMIT ? count : 0,(uint64_t)n->range.size%stride != 0,"dynamic");
    return XXFV_OK;
}
static xxfv_status fill_symbols(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "st_name", "Name", "st_value", "st_size", "Bind", "Type", "Visibility", "st_shndx"};
    static const char *const binds[] = {"LOCAL","GLOBAL","WEAK"};
    static const char *const types[] = {"NOTYPE","OBJECT","FUNC","SECTION","FILE","COMMON","TLS"};
    const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
    const xx_elf_section_header *extended = NULL;
    uint64_t stride = h->entry_size, minimum = s->elf->elf_class == 2 ? 24 : 16, i, count;
    xxfv_range str = linked_strings(d,s,n); int be = s->elf->data_encoding == 2;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,9,titles)) return XXFV_NO_MEMORY;
    if (stride < minimum) { xxfv_content_set_note(c,"Invalid symbol entry stride"); return XXFV_OK; }
    if (n->index < s->displayed_sections && s->extended_indices[n->index] != UINT64_MAX)
        extended = xx_elf_get_section_header(s->elf,s->extended_indices[n->index]);
    count = h->size/stride;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        unsigned char b[24]; char buf[9][32], name[1024]; const char *cells[9];
        uint64_t ni, value, size, shndx; unsigned info, other, j;
        if (!xxfv_read(d,(int64_t)(h->offset+i*stride),b,(size_t)minimum)) break;
        ni = number(b,4,be);
        if (s->elf->elf_class == 2) { info = b[4]; other = b[5]; shndx = number(b+6,2,be); value = number(b+8,8,be); size = number(b+16,8,be); }
        else { value = number(b+4,4,be); size = number(b+8,4,be); info = b[12]; other = b[13]; shndx = number(b+14,2,be); }
        for (j = 0; j < 9; ++j) { cells[j] = buf[j]; buf[j][0] = 0; }
        snprintf(buf[0],32,"%llu",(unsigned long long)i); hexnum(buf[1],ni);
        table_string(d,str,ni,name,sizeof(name)); cells[2] = name; hexnum(buf[3],value); hexnum(buf[4],size);
        hexnum(buf[5],info >> 4); if ((info >> 4) < 3) cells[5] = binds[info >> 4];
        hexnum(buf[6],info & 15); if ((info & 15) < 7) cells[6] = types[info & 15];
        hexnum(buf[7],other & 3); hexnum(buf[8],shndx);
        if (shndx == 0xffff) {
            unsigned char x[4]; uint64_t xstride = extended && extended->entry_size ? extended->entry_size : 4;
            if (extended && xstride >= 4 && i < extended->size/xstride &&
                xxfv_read(d,(int64_t)(extended->offset+i*xstride),x,4))
                snprintf(buf[8],32,"XINDEX -> 0x%llX",(unsigned long long)number(x,4,be));
            else snprintf(buf[8],32,"XINDEX (unresolved)");
        }
        if (xxfv_content_row(c,cells,bytes_range(d,h->offset+i*stride,minimum,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    table_note(c,count,h->size%stride != 0,"symbol");
    return XXFV_OK;
}
static xxfv_status fill_relocations(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "r_offset / raw word", "r_info", "r_sym", "r_type", "r_addend / interpretation"};
    const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
    unsigned width = s->elf->elf_class == 2 ? 8 : 4, be = s->elf->data_encoding == 2;
    uint64_t minimum = width*(n->tag == E_RELA ? 3u : n->tag == E_REL ? 2u : 1u), stride = h->entry_size, count, i;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,6,titles)) return XXFV_NO_MEMORY;
    if (!stride) stride = minimum;
    if (stride < minimum) { xxfv_content_set_note(c,"Invalid relocation entry stride"); return XXFV_OK; }
    count = h->size/stride;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        unsigned char b[24]; char buf[6][64]; const char *cells[6]; unsigned j;
        uint64_t off, info = 0, sym, type;
        if (!xxfv_read(d,(int64_t)(h->offset+i*stride),b,(size_t)minimum)) break;
        for (j = 0; j < 6; ++j) { cells[j] = buf[j]; buf[j][0] = 0; }
        off = number(b,width,(int)be); snprintf(buf[0],64,"%llu",(unsigned long long)i); hexnum(buf[1],off);
        if (n->tag == E_RELR) snprintf(buf[5],64,"%s",off & 1 ? "bitmap (not expanded)" : "address");
        else {
            info = number(b+width,width,(int)be);
            sym = width == 8 ? info >> 32 : info >> 8; type = width == 8 ? info & UINT32_MAX : info & 255;
            if (width == 8 && s->elf->machine == 8) { sym = number(b+width,4,(int)be); type = b[width+7]; }
            hexnum(buf[2],info); hexnum(buf[3],sym); hexnum(buf[4],type);
            if (n->tag == E_RELA) {
                uint64_t raw = number(b+2*width,width,(int)be);
                int64_t signed_value = width == 4 ? (int64_t)(int32_t)(uint32_t)raw : (raw <= INT64_MAX ? (int64_t)raw : -1-(int64_t)(UINT64_MAX-raw));
                snprintf(buf[5],64,"%lld",(long long)signed_value);
            }
        }
        if (xxfv_content_row(c,cells,bytes_range(d,h->offset+i*stride,minimum,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    table_note(c,count,h->size%stride != 0,"relocation");
    if (s->elf->type == XX_ELF_TYPE_REL && count <= ELF_LIMIT) xxfv_content_set_note(c,"ET_REL: r_offset is relative to the target section; row ranges identify relocation records");
    return XXFV_OK;
}
static xxfv_status fill_notes(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "Type", "Name", "Descriptor offset", "Descriptor size"};
    uint64_t pos = 0, i = 0, total = n->range.size >= 0 ? (uint64_t)n->range.size : 0;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,5,titles)) return XXFV_NO_MEMORY;
    while (total-pos >= 12 && i < ELF_LIMIT) {
        elf_note note;
        char idx[32], type[32], name[1024], offset[32], ds[32]; const char *cells[5];
        if (!read_note(d,s,n,pos,&note)) { xxfv_content_set_note(c,"Truncated note name, descriptor or padding"); return XXFV_OK; }
        string_at(d,(uint64_t)n->range.offset+pos+12,note.name_size,name,sizeof(name));
        snprintf(idx,32,"%llu",(unsigned long long)i); hexnum(type,note.type);
        hexnum(offset,(uint64_t)n->range.offset+note.descriptor); hexnum(ds,note.descriptor_size);
        cells[0] = idx; cells[1] = type; cells[2] = name; cells[3] = offset; cells[4] = ds;
        if (xxfv_content_row(c,cells,bytes_range(d,(uint64_t)n->range.offset+pos,note.size,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
        pos += note.size; ++i;
    }
    if (pos < total) xxfv_content_set_note(c,i == ELF_LIMIT ? "first 20000 notes; remaining bytes omitted" : "Incomplete trailing note header");
    return XXFV_OK;
}
static xxfv_status fill_strings(xxfv_document *d, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"String offset", "String (bounded preview)"};
    uint64_t pos = 0, rows = 0, total = n->range.size >= 0 ? (uint64_t)n->range.size : 0;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,2,titles)) return XXFV_NO_MEMORY;
    while (pos < total && rows < ELF_LIMIT && pos < UINT64_C(8388608)) {
        unsigned char block[1024]; uint64_t start = pos; size_t used = 0; char text[1024], off[32]; const char *cells[2]; int done = 0;
        /* Bound bytes inspected as well as rows, even for unterminated strings. */
        while (pos < total && pos < UINT64_C(8388608) && pos-start < 65536 && !done) {
            size_t j, amount = total-pos < sizeof(block) ? (size_t)(total-pos) : sizeof(block);
            if (UINT64_C(8388608)-pos < amount) amount = (size_t)(UINT64_C(8388608)-pos);
            if (!xxfv_read(d,n->range.offset+(int64_t)pos,block,amount)) { done = 1; break; }
            for (j = 0; j < amount; ++j) {
                ++pos;
                if (!block[j]) { done = 1; break; }
                if (used+1 < sizeof(text)) text[used++] = block[j] >= 32 && block[j] < 127 ? (char)block[j] : '.';
            }
        }
        text[used] = 0; hexnum(off,start); cells[0] = off; cells[1] = text;
        if (xxfv_content_row(c,cells,bytes_range(d,(uint64_t)n->range.offset+start,pos-start,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
        if (pos == start) break;
        ++rows;
    }
    if (pos < total) xxfv_content_set_note(c,"String scan capped at 20000 rows / 8 MiB; long strings split at 65536 bytes; previews limited to 1023 bytes");
    return XXFV_OK;
}
static xxfv_status fill_words(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"#", "Value"};
    const xx_elf_section_header *h = xx_elf_get_section_header(s->elf,n->index);
    unsigned width = h->type == 17 || h->type == 18 ? 4 : s->elf->elf_class == 2 ? 8 : 4;
    uint64_t count = h->size/width, i;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,2,titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        unsigned char b[8]; char idx[32], val[32]; const char *cells[2];
        if (!xxfv_read(d,(int64_t)(h->offset+i*width),b,width)) break;
        snprintf(idx,32,"%llu",(unsigned long long)i); hexnum(val,number(b,width,s->elf->data_encoding == 2));
        cells[0] = idx; cells[1] = val;
        if (xxfv_content_row(c,cells,bytes_range(d,h->offset+i*width,width,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    cap_note(c,count); return XXFV_OK;
}
static xxfv_status fill_structs(xxfv_document *d, const xxfv_node *n, xxfv_content *c)
{
    static const char *const titles[] = {"Structure", "Occurrence", "Offset", "Size"};
    size_t i, total = xxfv_struct_count(d), count = 0;
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,4,titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < total; ++i) {
        const xxfv_struct *st = xxfv_struct_at(d,i); char occurrence[32], offset[32], size[32]; const char *cells[4];
        if (!inside(&n->range,st)) continue;
        if (++count > ELF_LIMIT) continue;
        snprintf(occurrence,32,"%zu",st->occurrence); hexnum(offset,(uint64_t)st->data.offset); hexnum(size,(uint64_t)st->data.total_size);
        cells[0] = st->name; cells[1] = occurrence; cells[2] = offset; cells[3] = size;
        if (xxfv_content_row(c,cells,bytes_range(d,(uint64_t)st->data.offset,(uint64_t)st->data.total_size,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    cap_note(c,count);
    if (!count) xxfv_content_set_note(c,"No typed DataStructs occurrence; Data page preserves the bounded payload");
    return XXFV_OK;
}
/* DWARF offsets refer to decoded sections, which may be compressed or
 * relocated. Do not invent file ranges for them. Address rows may navigate
 * only when a linked image has a file-backed mapping. */
static xxfv_range dwarf_address(xxfv_document *d, elf_state *s, uint64_t address)
{
    int64_t off;
    if (s->elf->type == XX_ELF_TYPE_REL) return xxfv_range_none();
    off = xxfv_document_address_to_offset(d,address);
    return off >= 0 ? bytes_range(d,(uint64_t)off,1,address) : xxfv_range_none();
}
static xxfv_status fill_dwarf(xxfv_document *d, elf_state *s, const xxfv_node *n, xxfv_content *c)
{
    const char *titles[9]; size_t columns = 0;
    uint64_t count = 0, i;
    if (!s->dwarf_loaded) { s->dwarf_loaded = 1; s->dwarf = xx_elf_dwarf_create(s->elf,NULL); }
    if (!s->dwarf) {
        xxfv_content_set_text(c,"DWARF is absent, invalid, or unavailable. Raw debug sections remain accessible.\n");
        return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
    }
    if (n->tag >= E_TYPES && n->tag <= E_ACCESSES && !s->analysis_loaded) {
        s->analysis_loaded = 1; s->analysis = xx_elf_dwarf_analysis_create(s->elf,s->dwarf,NULL);
    }
#define COL(x) titles[columns++] = x
    switch (n->tag) {
        case E_UNITS:
            COL("#"); COL("Offset"); COL("Length"); COL("Version"); COL("Address size"); COL("Name"); COL("Directory"); COL("Producer");
            count = xx_elf_dwarf_get_number_of_units(s->dwarf); break;
        case E_DIES:
            COL("#"); COL("Offset"); COL("Tag"); COL("Unit"); COL("Depth"); COL("Parent"); COL("Name"); COL("Attributes");
            count = xx_elf_dwarf_get_number_of_dies(s->dwarf); break;
        case E_ABBREVS:
            COL("#"); COL("Offset"); COL("Code"); COL("Tag"); COL("Children"); COL("Attributes");
            count = xx_elf_dwarf_get_number_of_abbreviations(s->dwarf); break;
        case E_LINES:
            COL("#"); COL("Address"); COL("File"); COL("Line"); COL("Column"); COL("Statement"); COL("End sequence"); COL("Discriminator");
            count = xx_elf_dwarf_get_number_of_line_rows(s->dwarf); break;
        case E_FILES:
            COL("#"); COL("Path"); COL("Size"); COL("Timestamp");
            count = xx_elf_dwarf_get_number_of_line_files(s->dwarf); break;
        case E_DIE: {
            const xx_elf_dwarf_die *die = xx_elf_dwarf_get_die(s->dwarf,n->index);
            COL("Attribute"); COL("Form"); COL("Kind"); COL("Value"); COL("Decoded section offset"); COL("Size");
            count = die ? die->attribute_count : 0; break;
        }
        case E_ABBREV: {
            const xx_elf_dwarf_abbreviation *a = xx_elf_dwarf_get_abbreviation(s->dwarf,n->index);
            COL("Attribute"); COL("Form"); COL("Implicit constant"); count = a ? a->attribute_spec_count : 0; break;
        }
        case E_TYPES:
            COL("#"); COL("DIE offset"); COL("Tag"); COL("Size"); COL("Name");
            count = xx_elf_dwarf_analysis_get_number_of_types(s->analysis); break;
        case E_FUNCTIONS:
            COL("#"); COL("DIE offset"); COL("Address"); COL("Size"); COL("Name"); COL("Prototype"); COL("Linkage name");
            count = xx_elf_dwarf_analysis_get_number_of_functions(s->analysis); break;
        case E_PARAMETERS:
            COL("#"); COL("DIE offset"); COL("Function"); COL("Name"); COL("Type"); COL("Artificial");
            count = xx_elf_dwarf_analysis_get_number_of_parameters(s->analysis); break;
        case E_VARIABLES:
            COL("#"); COL("DIE offset"); COL("Function"); COL("Name"); COL("Type"); COL("Location kind"); COL("Register"); COL("Offset"); COL("Address");
            count = xx_elf_dwarf_analysis_get_number_of_variables(s->analysis); break;
        case E_ACCESSES:
            COL("#"); COL("Address"); COL("Variable"); COL("Access");
            count = xx_elf_dwarf_analysis_get_number_of_accesses(s->analysis); break;
        default: return XXFV_UNSUPPORTED;
    }
#undef COL
    if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,columns,titles)) return XXFV_NO_MEMORY;
    for (i = 0; i < count && i < ELF_LIMIT; ++i) {
        char b[9][64]; const char *cells[9]; unsigned j; xxfv_range range = xxfv_range_none();
        for (j = 0; j < 9; ++j) { b[j][0] = 0; cells[j] = b[j]; }
#define NUM(col,val) snprintf(b[col],64,"%llu",(unsigned long long)(val))
#define HEX(col,val) hexnum(b[col],(uint64_t)(val))
#define STR(col,val) cells[col] = (val) ? (val) : ""
        NUM(0,i);
        switch (n->tag) {
            case E_UNITS: {
                const xx_elf_dwarf_unit *u = xx_elf_dwarf_get_unit(s->dwarf,i);
                HEX(1,u->offset); HEX(2,u->length); NUM(3,u->version); NUM(4,u->address_size);
                STR(5,u->name); STR(6,u->compilation_directory); STR(7,u->producer); break;
            }
            case E_DIES: {
                const xx_elf_dwarf_die *die = xx_elf_dwarf_get_die(s->dwarf,i);
                const xx_elf_dwarf_attribute *name = xx_elf_dwarf_find_die_attribute(s->dwarf,die,XX_DW_AT_NAME);
                HEX(1,die->offset); HEX(2,die->tag); NUM(3,die->unit_index); NUM(4,die->depth);
                if (die->parent_index != UINT32_MAX) NUM(5,die->parent_index);
                if (name) STR(6,name->string_value);
                NUM(7,die->attribute_count); break;
            }
            case E_ABBREVS: {
                const xx_elf_dwarf_abbreviation *a = xx_elf_dwarf_get_abbreviation(s->dwarf,i);
                HEX(1,a->offset); NUM(2,a->code); HEX(3,a->tag); NUM(4,a->has_children); NUM(5,a->attribute_spec_count); break;
            }
            case E_LINES: {
                const xx_elf_dwarf_line_row *r = xx_elf_dwarf_get_line_row(s->dwarf,i);
                const xx_elf_dwarf_line_file *file = xx_elf_dwarf_get_line_file(s->dwarf,r->file_index);
                HEX(1,r->address); if (file) STR(2,file->path);
                NUM(3,r->line); NUM(4,r->column); NUM(5,r->is_statement); NUM(6,r->end_sequence); NUM(7,r->discriminator);
                if (!r->end_sequence) range = dwarf_address(d,s,r->address);
                break;
            }
            case E_FILES: {
                const xx_elf_dwarf_line_file *f = xx_elf_dwarf_get_line_file(s->dwarf,i);
                STR(1,f->path); NUM(2,f->size); NUM(3,f->timestamp); break;
            }
            case E_DIE: {
                const xx_elf_dwarf_die *die = xx_elf_dwarf_get_die(s->dwarf,n->index);
                const xx_elf_dwarf_attribute *a = xx_elf_dwarf_get_die_attribute(s->dwarf,die,i);
                HEX(0,a->name); HEX(1,a->form); NUM(2,a->kind);
                if (a->kind == XX_ELF_DWARF_VALUE_STRING) { STR(3,a->string_value); }
                else if (a->kind == XX_ELF_DWARF_VALUE_BLOCK) {
                    const uint8_t *block = xx_elf_dwarf_get_attribute_block(s->dwarf,a);
                    unsigned k; size_t used = 0;
                    if (!a->data_size) snprintf(b[3],64,"<empty block>");
                    else if (!block) snprintf(b[3],64,"<block unavailable>");
                    else {
                        for (k = 0; k < a->data_size && k < 16; ++k)
                            used += (size_t)snprintf(b[3]+used,64-used,"%s%02X",k ? " " : "",(unsigned)block[k]);
                        if (a->data_size > 16) snprintf(b[3]+used,64-used," ...");
                    }
                }
                else if (a->kind == XX_ELF_DWARF_VALUE_SIGNED) snprintf(b[3],64,"%lld",(long long)a->signed_value);
                else HEX(3,a->unsigned_value);
                HEX(4,a->data_offset); NUM(5,a->data_size); break;
            }
            case E_ABBREV: {
                const xx_elf_dwarf_abbreviation *a = xx_elf_dwarf_get_abbreviation(s->dwarf,n->index);
                const xx_elf_dwarf_attribute_spec *at = xx_elf_dwarf_get_abbreviation_attribute(s->dwarf,a,i);
                HEX(0,at->name); HEX(1,at->form); snprintf(b[2],64,"%lld",(long long)at->implicit_constant); break;
            }
            case E_TYPES: {
                const xx_elf_dwarf_analysis_type *t = xx_elf_dwarf_analysis_get_type(s->analysis,i);
                HEX(1,t->die_offset); HEX(2,t->tag); NUM(3,t->byte_size); STR(4,t->name); break;
            }
            case E_FUNCTIONS: {
                const xx_elf_dwarf_analysis_function *f = xx_elf_dwarf_analysis_get_function(s->analysis,i);
                HEX(1,f->die_offset); HEX(2,f->address); HEX(3,f->size); STR(4,f->name); STR(5,f->prototype); STR(6,f->linkage_name);
                range = dwarf_address(d,s,f->address); break;
            }
            case E_PARAMETERS: {
                const xx_elf_dwarf_analysis_parameter *p = xx_elf_dwarf_analysis_get_parameter(s->analysis,i);
                HEX(1,p->die_offset); NUM(2,p->function_index); STR(3,p->name); STR(4,p->type_name); NUM(5,p->artificial); break;
            }
            case E_VARIABLES: {
                const xx_elf_dwarf_analysis_variable *v = xx_elf_dwarf_analysis_get_variable(s->analysis,i);
                HEX(1,v->die_offset); NUM(2,v->function_index); STR(3,v->name); STR(4,v->type_name);
                NUM(5,v->location_kind); STR(6,v->register_name); snprintf(b[7],64,"%lld",(long long)v->offset); HEX(8,v->address);
                if (v->location_kind == XX_ELF_DWARF_LOCATION_ADDRESS) range = dwarf_address(d,s,v->address);
                break;
            }
            case E_ACCESSES: {
                const xx_elf_dwarf_analysis_access *a = xx_elf_dwarf_analysis_get_access(s->analysis,i);
                HEX(1,a->address); NUM(2,a->variable_index); STR(3,a->kind == XX_ELF_DWARF_ACCESS_READ ? "read" : "write");
                range = dwarf_address(d,s,a->address); break;
            }
        }
#undef NUM
#undef HEX
#undef STR
        if (xxfv_content_row(c,cells,range) == SIZE_MAX) return XXFV_NO_MEMORY;
    }
    cap_note(c,count);
    if (!xx_elf_dwarf_has_valid_line_table(s->dwarf))
        xxfv_content_set_note(c,count > ELF_LIMIT ? "First 20000 entries; malformed optional line table; other DWARF data retained" : "Malformed optional line table; other DWARF data retained");
    else if (!count) xxfv_content_set_note(c,"No records supplied by the DWARF reader for this page");
    return XXFV_OK;
}
static xxfv_status fill(xxfv_document *d, void *opaque, size_t id, xxfv_content *c)
{
    elf_state *s = (elf_state *)opaque; const xxfv_node *n = xxfv_node_get(d,id);
    xxfv_range none = xxfv_range_none();
    switch (n->tag) {
        case E_STRUCT: {
            size_t at = xxfv_struct_find(d,(uint32_t)(n->index >> 32),NULL,(size_t)(n->index & UINT32_MAX));
            if (at != SIZE_MAX) return xxfv_struct_fill(d,at,c);
            c->view = XXFV_VIEW_HEX; c->range = n->range;
            xxfv_content_set_note(c,"Structure unavailable: %s; bounded raw bytes",xxfv_struct_error(d)); return XXFV_OK;
        }
        case E_SECTIONS: return fill_headers(d,s,0,c);
        case E_PROGRAMS: return fill_headers(d,s,1,c);
        case E_SECTION_FIELDS: case E_PROGRAM_FIELDS: return fill_fields(d,s,n,c);
        case E_SECTION: case E_PROGRAM: case E_DWARF: case E_ANALYSIS: case E_NOTE: return XXFV_UNSUPPORTED;
        case E_DATA: case E_HEX:
            if (n->range.offset < 0) { xxfv_content_set_text(c,"Virtual-only or absent file payload (NOBITS/NULL).\n"); return XXFV_OK; }
            c->view = XXFV_VIEW_HEX; c->range = n->range; return XXFV_OK;
        case E_ENTRY: {
            uint64_t entry = s->elf->entry_point; int64_t off = s->elf->type == XX_ELF_TYPE_REL || !entry ? -1 : xxfv_document_address_to_offset(d,entry);
            xxfv_content_field(c,"Stored entry",NULL,none,"0x%llX",(unsigned long long)entry);
            xxfv_content_field(c,"Mapping",NULL,none,"%s",off >= 0 ? "file-backed" : "absent or unmapped");
            if (off >= 0) xxfv_content_field(c,"File offset",NULL,bytes_range(d,(uint64_t)off,1,entry),"0x%llX",(unsigned long long)off);
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        }
        case E_OVERLAY:
            xxfv_content_field(c,"Offset",NULL,n->range,"0x%llX",(unsigned long long)n->range.offset);
            xxfv_content_field(c,"Size",NULL,n->range,"%lld",(long long)n->range.size); return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        case E_INTERP: {
            char text[1024];
            if (n->range.offset < 0) return XXFV_OK;
            string_at(d,(uint64_t)n->range.offset,(uint64_t)n->range.size,text,sizeof(text));
            xxfv_content_set_text(c,text);
            xxfv_content_set_note(c,"Bounded preview (1023 bytes); use Data for all bytes"); return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        }
        case E_STRINGS: return fill_strings(d,n,c);
        case E_SYMBOLS: return fill_symbols(d,s,n,c);
        case E_REL: case E_RELA: case E_RELR: return fill_relocations(d,s,n,c);
        case E_DYNAMIC: case E_LIBRARIES: case E_RUNPATH: case E_RPATH: return fill_dynamic(d,s,n,c);
        case E_NOTES: return fill_notes(d,s,n,c);
        case E_WORDS: return fill_words(d,s,n,c);
        case E_STRUCTS: return fill_structs(d,n,c);
        case E_CORE: {
            static const char *const titles[] = {"Thread", "Kind", "Primary", "Offset", "Size"}; int i;
            if (!xxfv_content_columns(c,XXFV_VIEW_TABLE,5,titles)) return XXFV_NO_MEMORY;
            for (i = 0; i < s->inspect.nCoreRegisterCount && i < (int)ELF_LIMIT; ++i) {
                const xx_elf_inspect_core_register *r = xx_elf_inspect_core_register_at(&s->inspect,i);
                char thread[32], off[32], size[32]; const char *cells[5];
                snprintf(thread,32,"%u",r->nThreadId); hexnum(off,r->nOffset); hexnum(size,r->nSize);
                cells[0] = thread; cells[1] = r->nKind == XX_ELF_CORE_REGISTER_GENERAL ? "general" : "floating point";
                cells[2] = r->bPrimary ? "yes" : "no"; cells[3] = off; cells[4] = size;
                if (xxfv_content_row(c,cells,bytes_range(d,r->nOffset,r->nSize,XXFV_NO_ADDRESS)) == SIZE_MAX) return XXFV_NO_MEMORY;
            }
            cap_note(c,(uint64_t)s->inspect.nCoreRegisterCount); return XXFV_OK;
        }
        case E_CAPABILITIES:
            xxfv_content_set_text(c,"ELF recognition, memory map, imports, exports, resources, symbols, strings, entropy, hashes, extraction and architecture-dependent disassembly use the shared viewer and xxfclib.\n\nNFD, DiE, Yara, VirusTotal, signature-service, visualization and interactive pattern-search adapters are unavailable in this shell. No external service is contacted.\n");
            return c->failed ? XXFV_NO_MEMORY : XXFV_OK;
        default: return fill_dwarf(d,s,n,c);
    }
}
static void overview(xxfv_document *d, void *opaque, xxfv_content *c)
{
    elf_state *s = (elf_state *)opaque; xx_elf *e = s->elf; xxfv_range none = xxfv_range_none();
    (void)d;
    if (!s->valid) { xxfv_content_field(c,"ELF","damaged",none,"Header or tables are truncated or invalid"); return; }
    xxfv_content_field(c,"Format",NULL,none,"ELF%u",e->elf_class == 2 ? 64 : 32);
    xxfv_content_field(c,"Endian",NULL,none,"%s",e->data_encoding == 2 ? "big" : "little");
    xxfv_content_field(c,"Type",NULL,none,"0x%04X",e->type);
    xxfv_content_field(c,"Machine",NULL,none,"0x%04X",e->machine);
    xxfv_content_field(c,"OS ABI",NULL,none,"%u",e->os_abi);
    xxfv_content_field(c,"ABI version",NULL,none,"%u",e->abi_version);
    xxfv_content_field(c,"Entry",NULL,none,"0x%llX",(unsigned long long)e->entry_point);
    xxfv_content_field(c,"Sections","Resolved count",none,"%llu",(unsigned long long)e->section_header_count);
    xxfv_content_field(c,"Programs","Resolved count",none,"%llu",(unsigned long long)e->program_header_count);
    xxfv_content_field(c,"Section-name index","Resolved index",none,"%llu",(unsigned long long)e->section_name_index);
    if (e->section_header_count > ELF_LIMIT) xxfv_content_set_note(c,"Section display limited to first 20000 headers");
    xxfv_content_field(c,"Operating system",NULL,none,"%s %s",s->inspect.sOsName,s->inspect.sOsVersion);
}

const xxfv_provider xxfv_provider_elf = {XXFV_PROVIDER_ABI,"elf","ELF",detect,create_reader,free_reader,
    open_elf,close_elf,build,expand,fill,overview};
