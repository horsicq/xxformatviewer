# Writing a provider

A provider gives the pages of one format. The PE provider
(`src/providers/pe/xxfv_pe.c`) is the worked example; the generic provider
(`src/xxfv_generic.c`) adds the pages every file gets.

## The contract

```c
struct xxfv_provider {
    uint32_t abi;          /* XXFV_PROVIDER_ABI (1) */
    const char *name;      /* "elf", "macho", ...; "generic" is reserved */
    const char *title;     /* "ELF", "Mach-O", ... */
    int (*detect)(xxfv_document *document);                 /* 0..100 */
    Abstractformat *(*create_reader)(xxfv_document *document);
    void (*free_reader)(Abstractformat *reader);
    xxfv_status (*open)(xxfv_document *document, void **state);
    void (*close)(void *state);
    xxfv_status (*build_tree)(xxfv_document *document, void *state, size_t parent);
    xxfv_status (*expand)(xxfv_document *document, void *state, size_t node);
    xxfv_status (*fill)(xxfv_document *document, void *state, size_t node, xxfv_content *content);
    void (*overview)(xxfv_document *document, void *state, xxfv_content *content);
};
```

Only `detect` is required. What happens when a file opens
(`xxfv_document_open`):

1. The file is opened as a buffered xxfclib device and its xxfclib file type
   detected (`xx_format_get_file_type_device`).
2. Every registered provider's `detect` runs; it reads bytes only (through
   `xxfv_read`) and returns 0 (not mine) to 100 (certain). The highest score
   wins. When the program asked for a primary provider (`xxfv_app.primary`,
   e.g. `"pe"`) and the winner is not that one, the document records a note
   ("not a PE file (detected as ...); showing ...") and the console exits 1.
3. The winner's `create_reader` makes the xxfclib reader (NULL callback: the
   generic reader of the detected type, `xx_format_create_reader`). The
   document calls `xx_format_handle_base_info`, reads the architecture and
   the memory map's entry point.
4. `open` makes the provider's private state (anything; read it back with
   `xxfv_document_provider_state`). If `open` fails, the provider's pages are
   left out and the generic pages still show.
5. The Overview page is added first; then the provider's `build_tree` adds
   its top pages below `parent` (the root), then the generic provider adds
   Memory map, Imports, Exports, Resources, Symbols, Strings, Entropy,
   Hashes, Hex, Disassembly and Structures.
6. When a page is shown, `fill` puts its content into `xxfv_content`. Return
   `XXFV_UNSUPPORTED` for a `XXFV_VIEW_GROUP` page to get the default listing
   of its children.
7. Pages flagged `XXFV_NODE_LAZY` get their children from `expand` the first
   time someone asks for them (tree expand, path lookup, smoke test). Use it
   for anything that can have thousands of items (relocation blocks,
   certificates, per-symbol pages).

Nodes: `xxfv_node_add(document, parent, title, view, provider, tag, index,
range)`. `tag` and `index` are yours (page kind and item index); `range` is
the bytes the page stands for (`xxfv_range_make(offset, size, address)`,
`xxfv_range_none()`): Save, `--extract` and Go to hex use it. Titles must not
be empty; a `/` becomes `|`; repeated sibling titles get `" #2"`, ...

Contents (`xxfv_content`):

| View | How to fill |
|---|---|
| `XXFV_VIEW_FIELDS` | `xxfv_content_field(content, name, comment, range, "%...", ...)` per row (columns Field/Value/Comment). |
| `XXFV_VIEW_TABLE` (and IMPORTS/EXPORTS/...) | `xxfv_content_columns(content, view, n, titles)` once (n <= 9: xxwidgets tables have at most 9 columns), then `xxfv_content_row(content, cells, range)`. |
| `XXFV_VIEW_STRUCT` | A DataStructs structure: `xxfv_struct_fill(document, xxfv_struct_find(document, id, NULL, occurrence), content)`. |
| `XXFV_VIEW_TEXT` | `xxfv_content_set_text` (valid UTF-8, under 8 MiB for the GUI). |
| `XXFV_VIEW_HEX` / `XXFV_VIEW_DISASM` | Set `content->view` and `content->range`; the shell and console render it. |

`xxfv_content_set_note` adds a one-line remark (shown in the title bar and
the console), e.g. "first 20000 of 81234 entries". Cap natively decoded
tables (the PE provider uses 20000 rows) and say so in the note.

Helpers for providers: `xxfv_read` (bounds-checked read), `xxfv_document_device`,
`xxfv_document_reader` (the xxfclib reader), `xxfv_document_size`,
`xxfv_document_address_to_offset` / `offset_to_address` (memory map),
`xxfv_document_set_entry` / `set_arch`, `xxfv_struct_*` (DataStructs),
`xxfv_document_records` (import/export/resource/symbol streams),
`xxfv_demangle`, `xxfv_disassemble`, `xxfv_entropy`.

## Imports, exports, resources, symbols

The generic Imports/Exports/Resources/Symbols pages read xxfclib's standard
stream cursors (`xx_format_create_imports_reading` and friends) of the
document's reader, so a provider gets them for free when its reader
implements the cursors. When a reader only reports a count (the NE, LE and
LX readers fill just `get_number_of_*` today), the page is still added, with
no rows and the note "N records; the reader reports the count only". Once
the reader gains cursors, the rows appear with no viewer change. Providers
should not decode these tables themselves unless the format needs a page the
stream does not give (the PE provider adds raw import/delay/bound descriptor
tables next to the generic Imports page).

## Adding a provider (exact steps)

Example: ELF for CXELFViewer.

1. Create `src/providers/elf/xxfv_elf.c` (MIT header, C11, LF). It includes
   `xxformatviewer/xxformatviewer.h` and the xxfclib reader header
   (`<xxfclib/formats/executable/elf/xx_elf.h>`, plus `xx_elf_inspect.h` if a
   native summary is wanted) and ends with

   ```c
   extern const xxfv_provider xxfv_provider_elf;
   const xxfv_provider xxfv_provider_elf = {XXFV_PROVIDER_ABI, "elf", "ELF", elf_detect, elf_create_reader, elf_free_reader,
                                            elf_open, elf_close, elf_build, elf_expand, elf_fill, elf_overview};
   ```

2. Add one line to `src/providers/providers.inc` (detection order; more
   specific formats first):

   ```c
   XXFV_PROVIDER(pe)
   XXFV_PROVIDER(elf)
   ```

3. Re-run CMake (the provider sources are found by a `CONFIGURE_DEPENDS`
   glob of `src/providers/*/*.c`; nothing else to register).

4. Pages: use the reader's DataStructs ids for header pages
   (`XX_ELF_DATA_STRUCT_*` in `xx_elf.h`, `XX_MACHO_DATA_STRUCT_*` in
   `xx_macho.h`, `XX_NE_DATA_STRUCT_*` in `xx_ne.h`,
   `XX_LINEAR_DATA_STRUCT_*` in `xx_le.h` for LE and LX), key them like the
   PE provider (`index = (id << 32) | occurrence`, fill with
   `xxfv_struct_fill`, fall back to a hex page with a note when the
   structure is missing), and decode big tables natively with lazy children.
   Reader constructors: `xx_elf_create` / `xx_elf_to_format` / `xx_elf_free`,
   `xx_macho_create`, `xx_msdos_create`, `xx_ne_create`, `xx_le_create`,
   `xx_lx_create` (all `(xx_io_device *, int64_t base_address)`).
   LE/LX raw tables come from the reader too (`xx_le.h`):
   `xx_linear_get_header_info`, `xx_linear_get_table_info`,
   `xx_linear_get_page_info` / `xx_linear_expand_page` (EXEPACK1/2),
   `xx_linear_get_fixup_page`, `xx_linear_get_module_directive`,
   `xx_linear_get_raw_object`, `xx_linear_get_resource_entry`; they also
   work on files whose tables the parser rejects.

5. Detection scores: a full magic + header check returns 100. Wrapping
   formats must outrank their container: NE/LE/LX files start with an MS-DOS
   header, so the MSDOS provider should return a low score (e.g. 10) when
   `e_lfanew` points at a `NE`/`LE`/`LX`/`PE` signature, and those providers
   100. Mach-O fat files: one provider ("macho") handling both thin and fat
   (children per architecture) keeps CXMachOViewer simple. The macho
   provider (`src/providers/macho/xxfv_macho.c`) returns 100 for a
   consistent header and 60 for a damaged one (known CPU and file type, but
   the load commands or slices do not fit the file), so truncated files are
   still shown as Mach-O with notes; CAFEBABE counts as universal only when
   the first slice holds a Mach header (Java classes stay out). Each fat
   slice gets its own `xx_macho` reader over `xx_io_sub_open_ro`, and the
   provider fills those slices' DataStructs itself (`xxfv_struct_*` only
   covers the document reader).

6. The program: copy `F:\ownCloud\prepare\qt5\CXPEViewer` to
   `CXELFViewer`, rename the targets/outputs (`cxelfviewer`,
   `cxelfviewer-tui`, `cxelfviewer-gui`), set `xxfv_app` to
   `{"CXELFViewer", "cxelfviewer", CXELFVIEWER_VERSION, "ELF viewer", "elf", about}`,
   and adapt `private_tests/test_core.c`, `cli.py` and `gui.py` (the
   independent reading of the header, the page names, the test files). Copy
   `F:\ownCloud_build\CXPEViewer` for the thin build reference
   (CMakeLists.txt, build.bat, build_mingw.bat with the names replaced).

7. Tests: the library test (`private_tests/test_document.c`) opens a real
   file through the generic path; add a provider check there only if the
   provider changes shared behaviour. Program tests must use real files of
   the format (no synthetic files), plus damaged copies written by the test.

## Rules

- Never trust a size or offset from the file: read through `xxfv_read`
  (bounds-checked) and cap loops.
- Checked allocations; return `XXFV_NO_MEMORY` when `xxfv_node_add` returns
  `XXFV_NO_NODE`.
- `fill` must not add nodes (it runs while the shell shows the page); add
  them in `build_tree` or `expand`.
- Keep per-document state in the provider state, never in globals: two
  documents can be open at once.
- Missing xxfclib functionality goes into xxfclib (library-first); decode
  locally only what the reader does not expose, and note it as a library gap.
