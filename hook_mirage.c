/*
 * hook_mirage.c — SAGE-generated hook implementations.
 * Auto-regenerated; do not edit by hand.
 */
#include <stdio.h>
#include "hooking.h"
#include <tlhelp32.h>
#include <slpublic.h>
#include <wbemidl.h>
#include "log.h"
#include "config.h"

/*
 * NOTE (bake-to-194 merge): the diagnostic-only SAGE_DUMMY_HOOK stubs for
 * WMI_ExecQuery and NtQueryDirectoryObject were removed from here — the real,
 * behavior-altering implementations live in hook_wmi.c (sensor-class non-empty)
 * and hook_file.c (Hyper-V object-directory filter) with the same New_* symbol
 * names, so hook registration resolves to those. Keeping the stubs here caused
 * LNK2005 duplicate-symbol link errors.
 */
