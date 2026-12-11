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

/* SAGE_AGENT_BEGIN WMI_ExecQuery */
/* SAGE_DUMMY_HOOK: diagnostic-only — logs the real value, alters nothing. */
HOOKDEF(HRESULT, WINAPI, WMI_ExecQuery,
	__in	PVOID _this,
	__in	const BSTR strQueryLanguage,
	__in	const BSTR strQuery,
	__in	LONG lFlags,
	__in	IWbemContext *pCtx,
	__out	IEnumWbemClassObject **ppEnum
) {
	HRESULT ret;

	ret = Old_WMI_ExecQuery(_this, strQueryLanguage, strQuery, lFlags, pCtx, ppEnum);

	LOQ_hresult("system", "uui", "QueryLanguage", strQueryLanguage, "Query", strQuery, "Flags", lFlags);
	return ret;
}
/* SAGE_AGENT_END WMI_ExecQuery */

/* SAGE_AGENT_BEGIN NtQueryDirectoryObject */
/* SAGE_DUMMY_HOOK: diagnostic-only — logs the real value, alters nothing. */
HOOKDEF(NTSTATUS, WINAPI, NtQueryDirectoryObject,
	__in	HANDLE DirectoryHandle,
	__out	PVOID Buffer,
	__in	ULONG Length,
	__in	BOOLEAN ReturnSingleEntry,
	__in	BOOLEAN RestartScan,
	__inout	PULONG Context,
	__out	PULONG ReturnLength
) {
	NTSTATUS ret;

	ret = Old_NtQueryDirectoryObject(DirectoryHandle, Buffer, Length,
		ReturnSingleEntry, RestartScan, Context, ReturnLength);

	LOQ_ntstatus("system", "piii", "DirectoryHandle", DirectoryHandle,
		"Length", Length, "ReturnSingleEntry", ReturnSingleEntry,
		"RestartScan", RestartScan);
	return ret;
}
/* SAGE_AGENT_END NtQueryDirectoryObject */
