/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* The format providers, one per line, in detection order. Adding a provider:
 * a new folder src/providers/<name>/ that defines
 * `const xxfv_provider xxfv_provider_<name>` and one line here. Sources in
 * src/providers/<name>/ are found by the CMake glob. See docs/PROVIDERS.md. */
XXFV_PROVIDER(pe)
XXFV_PROVIDER(elf)
XXFV_PROVIDER(macho)
XXFV_PROVIDER(ne)
XXFV_PROVIDER(le)
XXFV_PROVIDER(lx)
XXFV_PROVIDER(msdos)
