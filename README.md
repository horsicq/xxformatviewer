# xxformatviewer

The shared engine of the CX*Viewer programs (CXPEViewer now; CXELFViewer,
CXMachOViewer, CXMSDOSViewer, CXNEViewer, CXLEViewer and CXLXViewer next).
C11, MIT. A viewer program is a few lines: an `xxfv_app` record and three
`main` functions (console, terminal, native GUI).

## Pieces

| Part | Files | What it does |
|---|---|---|
| Document model | `include/xxformatviewer/xxformatviewer.h`, `src/xxfv_document.c`, `src/xxfv_text.c` | Opens a file (xxfclib device + reader), keeps a tree of pages (nodes) and fills a page into a `xxfv_content` (table, fields, DataStructs structure, text, hex or disassembly). Pages may be lazy (children added on first expand). |
| Data helpers | `src/xxfv_data.c` | DataStructs structures (xxdatastructs scripts through xxfclib), import/export/resource/symbol records, strings, hashes, entropy, hex dumps, disassembly (cdisasm: x86-16/32/64, ARM32, Thumb, ARM64), demangling (xxdemangle). |
| Providers | `src/providers/` | One folder per format; `providers.inc` lists them. `pe/` is the PE provider, `macho/` the Mach-O provider (thin and universal). |
| Generic pages | `src/xxfv_generic.c` | Overview, Memory map, Imports, Exports, Resources, Symbols, Strings, Entropy, Hashes, Hex, Disassembly, Structures: for every file, through xxfclib's generic streams. |
| Console | `include/xxformatviewer/xxfv_console.h`, `src/xxfv_console.c` | `--info --list --show PATH --all --all-rows --plain --json --hex OFF[:SIZE] --disasm ADDR[:SIZE] --mode MODE --extract PATH -o FILE --help --version`. Pages print as Markdown tables (heading line, header and `\|---\|---:\|` rows, `Rows: N`; hex/disassembly as tables, text fenced; 2000-row cap announced, `--all-rows` lifts it); `--plain` keeps the space-aligned columns; `--json` unchanged. Exit codes 0 ok, 1 the file is not the program's format (generic pages shown), 2 usage, 3 input/page error. |
| Shell | `include/xxformatviewer/xxfv_shell.h`, `src/xxfv_shell.c` | The GUI/TUI window over xxwidgets: path box, Open/Recent/Load, File/Edit/View/Help menu, drag and drop, command-line file, recent files, page tree, page view (table, structure table, text/disassembly code view, hex browser), Find, Copy, Save bytes, Go to hex/disassembly of the selected row, hidden `--smoke-test`. |

## Using it

```c
#include <xxformatviewer/xxformatviewer.h>
#include <xxformatviewer/xxfv_console.h>

const xxfv_app my_app = {"CXPEViewer", "cxpeviewer", "0.1.0", "PE viewer", "pe", NULL};

int main(int argc, char **argv)
{
    int count = 0, result;
    char **arguments = xxfv_utf8_arguments(argc, argv, &count);
    result = xxfv_console_main(&my_app, count, arguments);
    xxfv_free_arguments(arguments, argv);
    return result;
}
```

The GUI/TUI `main` calls `xxfv_shell_run(&my_app, count, arguments,
XXWIDGETS_BACKEND_NATIVE or XXWIDGETS_BACKEND_TUI)` and links
`xxformatviewer::xxformatviewer_ui`. See `F:\ownCloud\prepare\qt5\CXPEViewer`
for a complete program.

Library use without the shell:

```c
xxfv_document *document = NULL;
xxfv_open_options options = {"pe", 0, 0};
char error[256];
xxfv_initialize();
if (xxfv_document_open(path, &options, &document, error, sizeof(error)) == XXFV_OK) {
    size_t id = xxfv_node_find(document, "Sections");
    xxfv_content content;
    if (id != XXFV_NO_NODE && xxfv_node_fill(document, id, &content) == XXFV_OK) {
        /* content.columns, content.titles, content.rows, xxfv_content_cell(...) */
    }
    xxfv_content_free(&content);
    xxfv_document_close(document);
}
xxfv_shutdown();
```

Page paths are the titles joined with `/` (case-insensitive; a `/` inside a
title is shown as `|`), or `#N` for node id N. Sibling titles are unique
(`" #2"` is appended to repeats).

## Building

For a Git checkout, run `git submodule update --init` before configuring.

CMake 3.21+. The library adds its dependencies from the sibling `_mylibs`
checkouts unless the parent project already has the targets:
`xxfclib::xxfclib` (static, streams DATASTRUCTS/IMPORT/EXPORT/RESOURCES/
SYMBOLS on, cdisasm with ARM), `xxdatastructs::xxdatastructs`,
`xxdemangle::xxdemangle`, `cdisasm::cdisasm` and, with
`XXFORMATVIEWER_BUILD_UI` (ON), `xxwidgets::xxwidgets`. The checkout folders
can be overridden with `XXFORMATVIEWER_<LIB>_DIR`.

Targets: `xxformatviewer::xxformatviewer` (model, providers, console driver),
`xxformatviewer::xxformatviewer_ui` (shell). `XXFORMATVIEWER_BUILD_TESTS`
(default: top level only) adds `private_tests/test_document.c`
(`ctest -R xxformatviewer`).

## Adding a format

See [docs/PROVIDERS.md](docs/PROVIDERS.md).
