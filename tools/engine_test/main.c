/*
 * Executes the shipped patch engine (src/version.c) on a Bandizip.exe image.
 *
 * The engine only needs the mapped module and a handful of kernel32 calls, so
 * the image is mapped at its own PE image base and the calls are shimmed.  The
 * result is the exact report the Windows build writes to BZPATCH_LOG, plus the
 * patched image written back with its original file layout, which lets
 * `make verify` compare the C implementation with the independent Python model
 * in tools/verify_patch.py - byte for byte.
 *
 *   gcc -O1 -I tools/engine_test -o /tmp/engine_test tools/engine_test/main.c
 *   BZPATCH_LOG=/tmp/bzpatch.log /tmp/engine_test Bandizip.exe /tmp/c_patched.exe
 */

#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "windows.h"
#include "../../src/version.c"

void *shim_module_base;

static UINT64 img_base;
static DWORD  img_size;

/* ------------------------------------------------------------- shim calls */

HMODULE GetModuleHandleW(LPCWSTR name) { (void)name; return (HMODULE)shim_module_base; }

BOOL VirtualProtect(LPVOID p, SIZE_T n, DWORD prot, DWORD *old)
{
    (void)p; (void)n; (void)prot;
    *old = PAGE_EXECUTE_READWRITE;
    return TRUE;
}

BOOL FlushInstructionCache(HANDLE proc, LPCVOID p, SIZE_T n)
{ (void)proc; (void)p; (void)n; return TRUE; }

HANDLE GetCurrentProcess(void) { return (HANDLE)1; }

DWORD GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD cap)
{
    char name_a[64], *value;
    size_t n;

    wcstombs(name_a, name, sizeof name_a);
    value = getenv(name_a);
    if (!value || cap < 2)
        return 0;
    n = mbstowcs(buf, value, cap - 1);
    if (n == (size_t)-1)
        return 0;
    buf[n] = 0;
    return (DWORD)n;
}

HANDLE CreateFileW(LPCWSTR path, DWORD acc, DWORD share, void *sa, DWORD disp,
                   DWORD attr, HANDLE tmpl)
{
    char path_a[MAX_PATH];
    FILE *f;

    (void)acc; (void)share; (void)sa; (void)disp; (void)attr; (void)tmpl;
    wcstombs(path_a, path, sizeof path_a);
    f = fopen(path_a, "wb");
    return f ? (HANDLE)f : INVALID_HANDLE_VALUE;
}

BOOL WriteFile(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, void *ov)
{
    (void)ov;
    fwrite(buf, 1, n, (FILE *)h);
    *written = n;
    return TRUE;
}

BOOL CloseHandle(HANDLE h)
{
    if (h && h != INVALID_HANDLE_VALUE)
        fclose((FILE *)h);
    return TRUE;
}

BOOL InitializeCriticalSectionAndSpinCount(CRITICAL_SECTION *cs, DWORD spin)
{ (void)cs; (void)spin; return TRUE; }
void EnterCriticalSection(CRITICAL_SECTION *cs) { (void)cs; }
void LeaveCriticalSection(CRITICAL_SECTION *cs) { (void)cs; }
void DeleteCriticalSection(CRITICAL_SECTION *cs) { (void)cs; }
void DisableThreadLibraryCalls(HMODULE m) { (void)m; }
DWORD GetSystemDirectoryW(LPWSTR buf, DWORD cap) { (void)buf; (void)cap; return 0; }
DWORD GetTempPathW(DWORD cap, LPWSTR buf) { (void)cap; (void)buf; return 0; }
BOOL CopyFileW(LPCWSTR a, LPCWSTR b, BOOL fail) { (void)a; (void)b; (void)fail; return FALSE; }
DWORD GetFileAttributesW(LPCWSTR p) { (void)p; return INVALID_FILE_ATTRIBUTES; }
HMODULE LoadLibraryW(LPCWSTR p) { (void)p; return NULL; }
FARPROC GetProcAddress(HMODULE m, LPCSTR n) { (void)m; (void)n; return NULL; }
BOOL FreeLibrary(HMODULE m) { (void)m; return TRUE; }
DWORD GetCurrentProcessId(void) { return 4242; }

/* --------------------------------------------------------------- the test */

static int load_image(const char *path)
{
    FILE *f = fopen(path, "rb");
    long len;
    BYTE *file, *base;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *sec;
    WORD i;

    if (!f) {
        perror(path);
        return 0;
    }
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);
    file = malloc((size_t)len);
    if (fread(file, 1, (size_t)len, f) != (size_t)len) {
        fclose(f);
        return 0;
    }
    fclose(f);

    dos = (const IMAGE_DOS_HEADER *)file;
    nt = (const IMAGE_NT_HEADERS64 *)(file + dos->e_lfanew);
    img_base = nt->OptionalHeader.ImageBase;
    img_size = nt->OptionalHeader.SizeOfImage;

    base = mmap((void *)(uintptr_t)img_base, img_size,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (base == MAP_FAILED) {
        perror("mmap");
        return 0;
    }
    memcpy(base, file, img_size < (DWORD)len ? img_size : (DWORD)len);
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        memcpy(base + sec[i].VirtualAddress, file + sec[i].PointerToRawData,
               sec[i].SizeOfRawData);
    free(file);
    shim_module_base = base;
    printf("image    : %s at %#llx (%#x bytes)\n", path,
           (unsigned long long)img_base, (unsigned)img_size);
    return 1;
}

/* the run-time self-check address has to come out of the image, not a table */
static void report_probe(void)
{
    if (g_probe_addr)
        printf("probe    : %#llx (global edition word)\n",
               (unsigned long long)(ULONG_PTR)g_probe_addr);
    else
        printf("probe    : none\n");
}

int main(int argc, char **argv)
{
    const char *out_path;

    if (argc < 2) {
        fprintf(stderr, "usage: %s Bandizip.exe [patched.exe]\n", argv[0]);
        return 2;
    }
    out_path = argc > 2 ? argv[2] : "/tmp/c_patched.exe";
    if (!load_image(argv[1]))
        return 1;

    log_open();
    patch_license();
    log_close();

    printf("status   : %s\n", g_status);
    report_probe();

    /* write the patched image back with the original file layout */
    {
        FILE *in = fopen(argv[1], "rb"), *out = fopen(out_path, "wb");
        long len;
        BYTE *file;
        const IMAGE_DOS_HEADER *dos;
        const IMAGE_NT_HEADERS64 *nt;
        const IMAGE_SECTION_HEADER *sec;
        WORD i;

        if (!in || !out) {
            perror("patched image");
            return 1;
        }
        fseek(in, 0, SEEK_END);
        len = ftell(in);
        fseek(in, 0, SEEK_SET);
        file = malloc((size_t)len);
        if (fread(file, 1, (size_t)len, in) != (size_t)len)
            return 1;
        fclose(in);
        dos = (const IMAGE_DOS_HEADER *)file;
        nt = (const IMAGE_NT_HEADERS64 *)(file + dos->e_lfanew);
        sec = IMAGE_FIRST_SECTION(nt);
        for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
            if (sec[i].SizeOfRawData)
                memcpy(file + sec[i].PointerToRawData,
                       (const BYTE *)shim_module_base + sec[i].VirtualAddress,
                       sec[i].SizeOfRawData);
        fwrite(file, 1, (size_t)len, out);
        fclose(out);
        free(file);
        printf("patched  : %s\n", out_path);
    }
    return 0;
}
