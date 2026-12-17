/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The shared window of the CX*Viewer programs (native GUI and terminal UI):
 * a path box with Open / Recent / Load, the page tree on the left, the page
 * on the right (a table, a DataStructs structure table, a hex browser, a
 * code view for text and disassembly), find, copy, save and a status line.
 *
 *   program [--smoke-test [--smoke-limit N]] [FILE]
 *
 * --smoke-test opens FILE in a hidden window, shows every page (lazy pages
 * expanded; at most N pages with --smoke-limit), checks the widgets took the
 * content, prints one "smoke:" summary line and exits (0 ok, 1 failure). */
#ifndef XXFV_SHELL_H
#define XXFV_SHELL_H

#include "xxformatviewer/xxformatviewer.h"

#include <xxwidgets/xxwidgets.h>

#ifdef __cplusplus
extern "C" {
#endif

/* argv strings are UTF-8 (xxfv_utf8_arguments on Windows). */
int xxfv_shell_run(const xxfv_app *app, int argc, char **argv, xxwidgets_backend backend);

#ifdef __cplusplus
}
#endif
#endif
