/*
 * Minimal Win32/PE shim so that src/version.c can be compiled and *executed* on
 * Linux, which is what tools/engine_test/main.c does.  It provides only what
 * the patch engine touches; the PE structure layouts are the real ones.
 */
#ifndef BZ_ENGINE_TEST_SHIM_H
#define BZ_ENGINE_TEST_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef uint32_t UINT;
typedef uint32_t UINT32;
typedef int32_t  INT32;
typedef uint64_t UINT64;
typedef uint64_t ULONG_PTR;
typedef size_t   SIZE_T;
typedef int      BOOL;
typedef void     *HANDLE;
typedef void     *HINSTANCE;
typedef void     *HMODULE;
typedef void    (*FARPROC)(void);
typedef void     *LPVOID;
typedef const void *LPCVOID;
typedef char     *LPSTR;
typedef const char *LPCSTR;
typedef wchar_t  *LPWSTR;
typedef const wchar_t *LPCWSTR;
typedef DWORD    *LPDWORD;
typedef unsigned *PUINT;

#define WINAPI
#define TRUE 1
#define FALSE 0
#define MAX_PATH 260
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#define GENERIC_WRITE 0x40000000u
#define FILE_SHARE_READ 1u
#define FILE_SHARE_WRITE 2u
#define CREATE_ALWAYS 2u
#define FILE_ATTRIBUTE_NORMAL 0x80u
#define PAGE_EXECUTE_READWRITE 0x40u
#define DLL_PROCESS_ATTACH 1
#define DLL_PROCESS_DETACH 0

typedef struct { int dummy; } CRITICAL_SECTION;

#define IMAGE_DOS_SIGNATURE 0x5A4D
#define IMAGE_NT_SIGNATURE  0x00004550
#define IMAGE_FILE_MACHINE_AMD64 0x8664
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20B
#define IMAGE_SCN_MEM_EXECUTE 0x20000000u
#define IMAGE_SCN_MEM_WRITE   0x80000000u

typedef struct {
    WORD e_magic, e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    WORD e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    WORD e_res[4], e_oemid, e_oeminfo, e_res2[10];
    DWORD e_lfanew;
} IMAGE_DOS_HEADER;

typedef struct {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
} IMAGE_FILE_HEADER;

typedef struct {
    WORD  Magic;
    BYTE  MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode;
    UINT64 ImageBase;
    DWORD SectionAlignment, FileAlignment;
    WORD  MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    WORD  MajorImageVersion, MinorImageVersion;
    WORD  MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage;
} IMAGE_OPTIONAL_HEADER64;

typedef struct {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;

typedef struct {
    BYTE Name[8];
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress, SizeOfRawData, PointerToRawData;
    DWORD PointerToRelocations, PointerToLinenumbers;
    WORD  NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER;

#define IMAGE_FIRST_SECTION(nt) \
    ((const IMAGE_SECTION_HEADER *)((const BYTE *)(nt) + 4 + 20 + (nt)->FileHeader.SizeOfOptionalHeader))

/* implemented by the test harness */
extern void *shim_module_base;
HMODULE GetModuleHandleW(LPCWSTR name);
BOOL    VirtualProtect(LPVOID p, SIZE_T n, DWORD prot, DWORD *old);
BOOL    FlushInstructionCache(HANDLE proc, LPCVOID p, SIZE_T n);
HANDLE  GetCurrentProcess(void);
DWORD   GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD cap);
HANDLE  CreateFileW(LPCWSTR path, DWORD acc, DWORD share, void *sa, DWORD disp, DWORD attr, HANDLE t);
BOOL    WriteFile(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, void *ov);
BOOL    CloseHandle(HANDLE h);
BOOL    InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin);
void    EnterCriticalSection(CRITICAL_SECTION *cs);
void    LeaveCriticalSection(CRITICAL_SECTION *cs);
void    DeleteCriticalSection(CRITICAL_SECTION *cs);
void    DisableThreadLibraryCalls(HMODULE m);
DWORD   GetSystemDirectoryW(LPWSTR buf, DWORD cap);
DWORD   GetTempPathW(DWORD cap, LPWSTR buf);
BOOL    CopyFileW(LPCWSTR a, LPCWSTR b, BOOL fail);
DWORD   GetFileAttributesW(LPCWSTR p);
HMODULE LoadLibraryW(LPCWSTR p);
FARPROC GetProcAddress(HMODULE m, LPCSTR n);
BOOL    FreeLibrary(HMODULE m);
DWORD   GetCurrentProcessId(void);

#endif
