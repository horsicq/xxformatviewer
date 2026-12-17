/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The shared console driver of the CX*Viewer programs.
 *
 *   program [options] FILE
 *   --info              the Overview page (default)
 *   --list              every page path (lazy pages expanded)
 *   --show PATH         one page: a table, text, hex or disassembly
 *   --json              JSON output for --info, --list, --show, --hex, --disasm
 *   --hex OFFSET[:SIZE] hex dump of file bytes (SIZE default 256)
 *   --disasm ADDRESS[:SIZE]  disassembly at a virtual address ("entry" = the
 *                       entry point; SIZE in bytes, default 64)
 *   --mode MODE         disassembly mode (x86-16, x86-32, x86-64, arm32,
 *                       thumb, arm64); default from the file's architecture
 *   --extract PATH -o FILE   write the bytes of a page to FILE
 *   --help, --version
 *
 * Exit codes: 0 ok; 1 done, but the file is not of the program's format or a
 * page could not be read; 2 usage error; 3 the input cannot be read or PATH /
 * OFFSET / ADDRESS does not exist. */
#ifndef XXFV_CONSOLE_H
#define XXFV_CONSOLE_H

#include "xxformatviewer/xxformatviewer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* argv strings are UTF-8 (see xxfv_utf8_arguments on Windows). */
int xxfv_console_main(const xxfv_app *app, int argc, char **argv);

/* Windows: the process command line as UTF-8 argv (free with
 * xxfv_free_arguments); other systems return argv unchanged. */
char **xxfv_utf8_arguments(int argc, char **argv, int *out_argc);
void xxfv_free_arguments(char **arguments, char **argv);

#ifdef __cplusplus
}
#endif
#endif
