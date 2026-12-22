/*
 * version.dll  -  pass-through proxy for the system version.dll that also
 *                 unlocks the Professional edition of Bandizip.
 *
 * Verified against
 *     Bandizip 7.4.6   (Bandizip.exe 7.46.0.1 / BuildNo 71822, x86-64)
 *     Bandizip 7.47    (Bandizip.x64.exe 7.47.0.1, x86-64)
 *     Bandizip 8.03    (Bandizip.exe 8.3.0.1,  x86-64)
 *
 * None of them is described here by address: see "How the patch is located".
 *
 * Why a proxy works
 * -----------------
 * Bandizip.exe statically imports VERSION.dll (GetFileVersionInfoSizeW,
 * GetFileVersionInfoW, VerQueryValueW, VerQueryValueA).  version.dll is not a
 * KnownDLL, so the loader resolves it from the application directory first: a
 * version.dll next to Bandizip.exe runs in-process before the EXE entry point,
 * and before any of Bandizip's own code (including its integrity checks)
 * executes.
 *
 * What is patched
 * ---------------
 * The edition is one 32-bit word inside the application object.  Every edition
 * test in the image is the same inline expression
 *
 *     decode(appinfo + EDITION_OFF)
 *         = ((x & 0xD5555555) << 1) | ((x >> 1) & 0x55555555)
 *
 * compared against 100 (STD), 1000 (PRO) and 10000 (ENT); the stored
 * representations are therefore 152, 980 and 6944.  The word is decided by a
 * single block that checks the licence's edition string against L"PRO" and
 * L"ENT" and, when neither matches, stores the Standard edition:
 *
 *     lea   rdx, [rip + x]          ; -> L"STD"
 *     ...
 *     mov   dword [rXX + N], 98h    ; edition = 152 (STD)
 *
 * Both writes are redirected - the string source to the image's own L"PRO"
 * literal, the store to 980 - so every "is this the free/standard edition?"
 * gate is bypassed, the Professional gate succeeds and the edition string shown
 * in the UI becomes "PRO".  Enterprise-only gates (testing 10000) stay locked.
 *
 * A build may also re-assert the Standard edition later (8.03 downgrades from a
 * periodic licence re-validation when no licence file is present), so every
 * other Standard-edition writer for the same field is redirected as well.
 *
 * How the patch is located (no hard-coded addresses)
 * --------------------------------------------------
 * Nothing below depends on a version, an RVA or a register: the patch is
 * derived from the image at load time.
 *
 *   1. the unique wide L"PRO\0" literal is the replacement string source;
 *   2. every `lea r64, [rip+d]` whose target is exactly the wide L"STD\0"
 *      literal is a candidate anchor; the anchor must be followed, within a
 *      short window, by a `mov dword [rXX+disp], imm32` whose immediate
 *      decodes to 100 - that pair is the edition decision block.  Exactly one
 *      candidate may exist, otherwise nothing is patched;
 *   3. the displacement N of that store is the edition field offset for this
 *      build; every other `mov dword [rXX+N], 152` in a function that carries
 *      the decode masks (0xD5555555 / 0x55555555) is a Standard-edition
 *      re-assertion and is redirected too;
 *   4. a unique `mov dword [rip+X], 152` whose target is writable is the
 *      field's initial value; it is redirected and also serves as the address
 *      the runtime self-check reads back.
 *
 * The Professional value itself is not hard-coded either: it is taken from a
 * store the image already performs for the same field (a build that knows
 * about PRO necessarily writes 980), and only computed from the decode routine
 * when no such store exists.
 *
 * Safety
 * ------
 * Every write is bounded, read back and reported.  On any build that does not
 * match - no unique L"PRO" literal, no unique decision block, an unexpected
 * layout, a failed VirtualProtect - nothing is written and the DLL is a plain,
 * fully transparent proxy.  Set BZPATCH_LOG to a file path to get a report of
 * what was found, patched and later observed at run time.
 *
 * x86-64 only.  Linked without a CRT: its only import is KERNEL32.dll.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/* ------------------------------------------------------------- logging */

static HANDLE g_log = INVALID_HANDLE_VALUE;

static void log_open(void)
{
    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"BZPATCH_LOG", path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return;
    g_log = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void log_put(const char *s)
{
    DWORD written;
    const char *end = s;
    if (g_log == INVALID_HANDLE_VALUE)
        return;
    while (*end)
        end++;
    if (end != s)
        WriteFile(g_log, s, (DWORD)(end - s), &written, NULL);
}

static void log_hex(UINT64 v)
{
    static const char digits[] = "0123456789abcdef";
    char b[17];
    int i;
    for (i = 0; i < 16; i++)
        b[i] = digits[(v >> ((15 - i) * 4)) & 0xF];
    b[16] = 0;
    log_put("0x");
    log_put(b);
}

static void log_dec(unsigned v)
{
    char b[11];
    int i = 11;
    b[--i] = 0;
    if (v == 0)
        b[--i] = '0';
    while (v != 0) {
        b[--i] = (char)('0' + (v % 10));
        v /= 10;
    }
    log_put(b + i);
}

static void log_close(void)
{
    if (g_log != INVALID_HANDLE_VALUE) {
        CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
    }
}

/* ------------------------------------------------------ edition encoding */

#define ED_STD   100u
#define ED_PRO   1000u
#define ED_ENT   10000u

/* Bandizip's inline edition decode, applied at every edition test. */
static unsigned edition_decode(unsigned e)
{
    return ((e & 0xD5555555u) << 1) | ((e >> 1) & 0x55555555u);
}

/* inverse of edition_decode for the values the application compares against */
static unsigned edition_encode(unsigned pub)
{
    unsigned e;
    for (e = 0; e <= 0xFFFFu; e++)
        if (edition_decode(e) == pub)
            return e;
    return 0;
}

/* ------------------------------------------------- instruction sniffing */

/* The three shapes the scan needs.  They are matched on raw bytes, and only
 * the semantic checks that follow turn a match into a patch site. */

/* lea r64, [rip+disp32]      REX.W 8D /r, mod=00 rm=101 */
static int insn_lea_rip(const BYTE *p, SIZE_T size, SIZE_T i, SIZE_T *disp_off)
{
    if (i + 7 > size)
        return 0;
    if ((p[i] & 0xF8) != 0x48)
        return 0;
    if (p[i + 1] != 0x8D)
        return 0;
    if ((p[i + 2] & 0xC7) != 0x05)
        return 0;
    *disp_off = i + 3;
    return 1;
}

/* mov r/m32, imm32 with a disp32 memory operand:  C7 /0, mod=10 */
static int insn_mov_imm_disp32(const BYTE *p, SIZE_T size, SIZE_T i,
                               SIZE_T *imm_off, INT32 *disp)
{
    SIZE_T len;
    BYTE modrm;

    if (i + 10 > size)
        return 0;
    if (p[i] != 0xC7)
        return 0;
    modrm = p[i + 1];
    if ((modrm & 0xC0) != 0x80)      /* mod = 10 -> disp32 */
        return 0;
    if ((modrm & 0x38) != 0)         /* reg = 0  -> /0 (mov) */
        return 0;
    len = ((modrm & 0x07) == 4) ? 11 : 10;      /* SIB byte present? */
    if (i + len > size)
        return 0;
    *disp = *(const INT32 *)(p + i + 2 + (len == 11 ? 1 : 0));
    *imm_off = i + len - 4;
    return 1;
}

/* mov dword [rip+disp32], imm32    C7 /0, mod=00 rm=101 */
static int insn_mov_imm_rip(const BYTE *p, SIZE_T size, SIZE_T i,
                            SIZE_T *imm_off, const BYTE **target)
{
    if (i + 10 > size)
        return 0;
    if (p[i] != 0xC7)
        return 0;
    if ((p[i + 1] & 0xC7) != 0x05)
        return 0;
    *target = p + i + 10 + *(const INT32 *)(p + i + 2);
    *imm_off = i + 6;
    return 1;
}

/* ---------------------------------------------------------------- image */

#define DECISION_WINDOW  0x80     /* lea -> edition store distance           */
#define MASK_WINDOW     0x800     /* decode masks around a re-assertion site */
#define MAX_SITES          8

static const BYTE W_STD[8] = {'S', 0, 'T', 0, 'D', 0, 0, 0};
static const BYTE W_PRO[8] = {'P', 0, 'R', 0, 'O', 0, 0, 0};

static BYTE  *g_base;
static SIZE_T g_image_size;
static const IMAGE_SECTION_HEADER *g_sec;
static WORD   g_nsec;

static int in_image(const BYTE *p, SIZE_T n)
{
    return p >= g_base && p + n <= g_base + g_image_size;
}

static const IMAGE_SECTION_HEADER *section_of(const BYTE *p)
{
    WORD i;
    if (!in_image(p, 1))
        return NULL;
    for (i = 0; i < g_nsec; i++) {
        const BYTE *lo = g_base + g_sec[i].VirtualAddress;
        SIZE_T span = g_sec[i].Misc.VirtualSize ? g_sec[i].Misc.VirtualSize
                                               : g_sec[i].SizeOfRawData;
        if (p >= lo && p < lo + span)
            return &g_sec[i];
    }
    return NULL;
}

static int is_writable(const BYTE *p)
{
    const IMAGE_SECTION_HEADER *s = section_of(p);
    return s && (s->Characteristics & IMAGE_SCN_MEM_WRITE);
}

static int bytes_eq(const BYTE *a, const BYTE *b, SIZE_T n)
{
    SIZE_T i;
    for (i = 0; i < n; i++)
        if (a[i] != b[i])
            return FALSE;
    return TRUE;
}

/* exact pattern; exactly one occurrence required, else NULL */
static BYTE *scan_unique(const BYTE *p, SIZE_T size, const BYTE *pat, SIZE_T n)
{
    BYTE *hit = NULL;
    SIZE_T i;
    if (size < n)
        return NULL;
    for (i = 0; i + n <= size; i++) {
        if (p[i] != pat[0] || !bytes_eq(p + i, pat, n))
            continue;
        if (hit)
            return NULL;                 /* ambiguous: refuse to patch */
        hit = (BYTE *)(p + i);
    }
    return hit;
}

/* the decode masks (0x55555555 / 0xD5555555) anywhere near a site */
static int mask_near(const BYTE *p, SIZE_T size, SIZE_T i)
{
    SIZE_T lo = i > MASK_WINDOW ? i - MASK_WINDOW : 0;
    SIZE_T hi = i + MASK_WINDOW < size ? i + MASK_WINDOW : size;
    SIZE_T k;

    for (k = lo; k + 4 <= hi; k++) {
        const BYTE *b = p + k;
        if (b[0] == 0x55 && b[1] == 0x55 && b[2] == 0x55 &&
            (b[3] == 0x55 || b[3] == 0xD5))
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------ patching */

static const char *g_status = "not started";

typedef struct { BYTE *p; DWORD v; } cell_t;

#define MAX_CELLS 4

/*
 * All-or-nothing: every cell is made writable first, so a protection failure
 * leaves the image untouched, and every write is read back.
 */
static BOOL write_cells(cell_t *cell, UINT n, const char *what)
{
    DWORD old[MAX_CELLS];
    UINT i;

    if (n > MAX_CELLS)
        return FALSE;
    for (i = 0; i < n; i++) {
        if (!VirtualProtect(cell[i].p, 4, PAGE_EXECUTE_READWRITE, &old[i])) {
            while (i--)
                VirtualProtect(cell[i].p, 4, old[i], &old[i]);
            log_put("  ! VirtualProtect failed for ");
            log_put(what);
            log_put("\r\n");
            return FALSE;
        }
    }
    for (i = 0; i < n; i++) {
        *(DWORD *)cell[i].p = cell[i].v;
        FlushInstructionCache(GetCurrentProcess(), cell[i].p, 4);
    }
    for (i = 0; i < n; i++) {
        VirtualProtect(cell[i].p, 4, old[i], &old[i]);
        if (*(volatile DWORD *)cell[i].p != cell[i].v) {
            log_put("  ! read-back mismatch for ");
            log_put(what);
            log_put("\r\n");
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL write_u32(BYTE *p, DWORD v, const char *what)
{
    cell_t cell;
    cell.p = p;
    cell.v = v;
    return write_cells(&cell, 1, what);
}

/* ------------------------------------------------------- runtime probe */

static BYTE *g_probe_addr;      /* the field's global initial value, if any */
static DWORD g_probe_last;

static const char *edition_name(unsigned pub)
{
    if (pub == ED_STD)  return "STD";
    if (pub == ED_PRO)  return "PRO";
    if (pub == ED_ENT)  return "ENT";
    return "?";
}

/*
 * Enabled only when BZPATCH_LOG is set and the image was patched.  Every
 * forwarded version.dll call reads the edition word back: a change is logged,
 * so a later downgrade (or the Professional value the application really
 * ended up with) becomes visible in the report.
 */
static void probe_edition(void)
{
    DWORD v;

    if (!g_probe_addr)
        return;
    v = *(volatile DWORD *)g_probe_addr;
    if (v == g_probe_last)
        return;
    g_probe_last = v;
    if (v == 0)
        return;                     /* the application has not decided yet */

    log_put("runtime: edition=");
    log_dec(v);
    log_put(" decoded=");
    log_dec(edition_decode(v));
    log_put(" ");
    log_put(edition_name(edition_decode(v)));
    log_put("\r\n");
}

/* ---------------------------------------------------------- the patch */

static int patch_license(void)
{
    BYTE *mod = (BYTE *)GetModuleHandleW(NULL);
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS64 *nt;
    BYTE *pro = NULL;
    INT32 disp;
    BYTE *lea = NULL;               /* decision block: lea  ... L"STD" */
    BYTE *dec_insn = NULL;          /* decision block: the editing store */
    BYTE *dec_imm = NULL;           /* decision block: its immediate */
    int   nguard = 0;               /* later Standard-edition writers */
    INT32 ed_off = 0;
    BYTE *lea_disp = NULL;          /* the lea's rel32 field */
    BYTE *init_imm = NULL;          /* mov dword [rip+X], 152 */
    DWORD std_stored, pro_stored;
    cell_t cells[2];
    WORD i;
    int  candidates = 0;

    if (!mod) { g_status = "no main module"; return 0; }
    dos = (const IMAGE_DOS_HEADER *)mod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { g_status = "not a PE image"; return 0; }
    nt = (const IMAGE_NT_HEADERS64 *)(mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { g_status = "not a PE image"; return 0; }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) { g_status = "not x86-64"; return 0; }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) { g_status = "not PE32+"; return 0; }

    g_base = mod;
    g_image_size = nt->OptionalHeader.SizeOfImage;
    g_nsec = nt->FileHeader.NumberOfSections;
    g_sec = IMAGE_FIRST_SECTION(nt);

    /* -- 1. the replacement string source: the image's own L"PRO" ------- */
    pro = scan_unique(mod, g_image_size, W_PRO, sizeof W_PRO);
    if (!pro) { g_status = "no unique L\"PRO\" literal - not patched"; return 0; }

    /* -- 2. the edition decision block --------------------------------- */
    for (i = 0; i < g_nsec; i++) {
        const BYTE *p;
        SIZE_T sz, rva, k;

        rva = g_sec[i].VirtualAddress;
        if (!(g_sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) ||
            rva >= g_image_size)
            continue;
        sz = g_sec[i].Misc.VirtualSize ? g_sec[i].Misc.VirtualSize
                                       : g_sec[i].SizeOfRawData;
        if (rva + sz > g_image_size)
            sz = g_image_size - rva;
        p = mod + rva;

        for (k = 0; k < sz; k++) {
            SIZE_T disp_off, m;
            const BYTE *src;
            INT32 disp;

            if (!insn_lea_rip(p, sz, k, &disp_off))
                continue;
            disp = *(const INT32 *)(p + disp_off);
            src = p + k + 7 + disp;
            if (!in_image(src, sizeof W_STD))
                continue;
            if (!bytes_eq(src, W_STD, sizeof W_STD))
                continue;

            /* the store that makes it a decision block */
            for (m = k; m + 10 <= sz && m <= k + DECISION_WINDOW; m++) {
                SIZE_T imm_off;
                INT32  off;
                DWORD  imm;

                if (!insn_mov_imm_disp32(p, sz, m, &imm_off, &off))
                    continue;
                imm = *(const DWORD *)(p + imm_off);
                if (edition_decode(imm) != ED_STD)
                    continue;
                candidates++;
                lea = (BYTE *)(p + k);
                lea_disp = (BYTE *)(p + disp_off);
                dec_insn = (BYTE *)(p + m);
                dec_imm = (BYTE *)(p + imm_off);
                ed_off = off;
                break;
            }
        }
    }

    if (candidates == 0) { g_status = "edition decision block not found - not patched"; return 0; }
    if (candidates > 1)  { g_status = "edition decision block ambiguous - not patched"; return 0; }

    std_stored = *(const DWORD *)dec_imm;
    if (edition_decode(std_stored) != ED_STD) {
        g_status = "unexpected decision block - not patched";
        return 0;
    }

    /* -- 3. the Professional value, preferably from the image itself ---- */
    pro_stored = 0;
    for (i = 0; i < g_nsec && !pro_stored; i++) {
        const BYTE *p;
        SIZE_T sz, rva, k;

        rva = g_sec[i].VirtualAddress;
        if (!(g_sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) || rva >= g_image_size)
            continue;
        sz = g_sec[i].Misc.VirtualSize ? g_sec[i].Misc.VirtualSize
                                       : g_sec[i].SizeOfRawData;
        if (rva + sz > g_image_size)
            sz = g_image_size - rva;
        p = mod + rva;

        for (k = 0; k < sz; k++) {
            SIZE_T imm_off;
            INT32  off;
            DWORD  imm;
            if (!insn_mov_imm_disp32(p, sz, k, &imm_off, &off) || off != ed_off)
                continue;
            imm = *(const DWORD *)(p + imm_off);
            if (edition_decode(imm) == ED_PRO) {
                pro_stored = imm;
                break;
            }
        }
    }
    if (!pro_stored)
        pro_stored = edition_encode(ED_PRO);
    if (edition_decode(pro_stored) != ED_PRO) {
        g_status = "cannot derive the Professional value - not patched";
        return 0;
    }

    /* -- 4. redirect the decision block -------------------------------- */
    disp = (INT32)(pro - (lea + 7));
    if (!lea_disp) { g_status = "decision block layout unexpected"; return 0; }
    cells[0].p = lea_disp;
    cells[0].v = (DWORD)disp;
    cells[1].p = dec_imm;
    cells[1].v = pro_stored;
    if (!write_cells(cells, 2, "decision block")) {
        g_status = "decision block not writable";
        return 0;
    }
    /* the block must now load the Professional string and store 980 */
    if (lea + 7 + *(const INT32 *)lea_disp != pro ||
        edition_decode(*(const DWORD *)dec_imm) != ED_PRO) {
        g_status = "decision block verification failed";
        return 0;
    }

    log_put("bandizip edition patch\r\n  decision block: lea=");
    log_hex((UINT64)(ULONG_PTR)lea);
    log_put(" store=");
    log_hex((UINT64)(ULONG_PTR)dec_insn);
    log_put(" edition offset=");
    log_hex((UINT64)(ULONG_PTR)(UINT32)ed_off);
    log_put("\r\n  literals: STD -> PRO at ");
    log_hex((UINT64)(ULONG_PTR)pro);
    log_put("\r\n  edition: ");
    log_dec(std_stored);
    log_put("(");
    log_dec(edition_decode(std_stored));
    log_put(") -> ");
    log_dec(pro_stored);
    log_put("(");
    log_dec(edition_decode(pro_stored));
    log_put(")\r\n");

    /* -- 5. every other Standard-edition writer for the same field ------ */
    for (i = 0; i < g_nsec; i++) {
        const BYTE *p;
        SIZE_T sz, rva, k;

        rva = g_sec[i].VirtualAddress;
        if (!(g_sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) || rva >= g_image_size)
            continue;
        sz = g_sec[i].Misc.VirtualSize ? g_sec[i].Misc.VirtualSize
                                       : g_sec[i].SizeOfRawData;
        if (rva + sz > g_image_size)
            sz = g_image_size - rva;
        p = mod + rva;

        for (k = 0; k < sz; k++) {
            SIZE_T imm_off;
            INT32  off;
            BYTE  *imm;
            const BYTE *tgt;

            if (insn_mov_imm_disp32(p, sz, k, &imm_off, &off)) {
                imm = (BYTE *)(p + imm_off);
                if (off != ed_off || imm == dec_imm)
                    continue;
                if (*(const DWORD *)imm != std_stored)
                    continue;
                if (!mask_near(p, sz, k))
                    continue;           /* not an edition test: leave alone */
                if (nguard >= MAX_SITES)
                    continue;
                if (!write_u32(imm, pro_stored, "re-assertion store"))
                    continue;
                log_put("  re-assertion redirected at ");
                log_hex((UINT64)(ULONG_PTR)(p + k));
                log_put("\r\n");
                nguard++;
                continue;
            }

            /* the field's initial value: mov dword [rip+X], 152 */
            if (init_imm == NULL &&
                insn_mov_imm_rip(p, sz, k, &imm_off, &tgt)) {
                imm = (BYTE *)(p + imm_off);
                if (*(const DWORD *)imm != std_stored)
                    continue;
                if (!in_image(tgt, 4) || !is_writable(tgt))
                    continue;
                if (!scan_unique(mod, g_image_size, (const BYTE *)(p + k), 10))
                    continue;           /* ambiguous: leave it alone */
                g_probe_addr = (BYTE *)tgt;
                if (write_u32(imm, pro_stored, "initial value"))
                    init_imm = imm;
            }
        }
    }

    if (g_probe_addr) {
        log_put("  initial value at ");
        log_hex((UINT64)(ULONG_PTR)g_probe_addr);
        log_put(init_imm ? " patched\r\n" : " not patched\r\n");
    }
    log_put("  re-assertion sites: ");
    log_dec((unsigned)nguard);
    log_put("\r\n");

    g_status = "patched";
    return 1;
}

/* ------------------------------------- pass-through to the real version.dll */

static CRITICAL_SECTION g_lock;
static BOOL g_lock_ready;
static HMODULE g_real;

static UINT w_len(const wchar_t *s)
{
    UINT n = 0;
    while (s[n])
        n++;
    return n;
}

static BOOL w_cat(wchar_t *dst, const wchar_t *src, UINT cap)
{
    UINT n = w_len(dst);
    UINT i = 0;
    while (src[i]) {
        if (n + i + 1 >= cap)
            return FALSE;
        dst[n + i] = src[i];
        i++;
    }
    dst[n + i] = 0;
    return TRUE;
}

static void w_copy(wchar_t *dst, const wchar_t *src, UINT cap)
{
    UINT i = 0;
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

/*
 * The genuine version.dll is loaded under a different base name: the loader
 * matches loaded modules by base name, so LoadLibraryW("...\version.dll")
 * would return *this* module and every forward would recurse.
 */
static HMODULE load_real_version(void)
{
    wchar_t sys[MAX_PATH], dir[MAX_PATH], dst[MAX_PATH];
    wchar_t pid[16];
    UINT n, i, v;
    DWORD attr;
    HMODULE m;

    n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 16)
        return NULL;
    if (!w_cat(sys, L"\\version.dll", MAX_PATH))
        return NULL;

    if (GetTempPathW(MAX_PATH, dir) == 0 || w_len(dir) >= MAX_PATH - 32)
        return NULL;

    v = GetCurrentProcessId();
    for (i = 0; i < 5; i++) {
        static const DWORD scale[5] = {10000, 1000, 100, 10, 1};
        pid[i] = (wchar_t)('0' + (v / scale[i]) % 10);
    }
    pid[5] = 0;

    w_copy(dst, dir, MAX_PATH);
    if (!w_cat(dst, L"bz_version_", MAX_PATH) || !w_cat(dst, pid, MAX_PATH) ||
        !w_cat(dst, L".dll", MAX_PATH))
        return NULL;

    attr = GetFileAttributesW(dst);
    if (attr == INVALID_FILE_ATTRIBUTES)
        CopyFileW(sys, dst, FALSE);                  /* best effort */
    m = LoadLibraryW(dst);
    if (m)
        return m;

    /* last resort: a single shared copy */
    w_copy(dst, dir, MAX_PATH);
    if (!w_cat(dst, L"bz_version.dll", MAX_PATH))
        return NULL;
    if (GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES)
        CopyFileW(sys, dst, FALSE);
    return LoadLibraryW(dst);
}

static FARPROC real_proc(const char *name)
{
    probe_edition();
    if (!g_real) {
        if (g_lock_ready)
            EnterCriticalSection(&g_lock);
        if (!g_real)
            g_real = load_real_version();
        if (g_lock_ready)
            LeaveCriticalSection(&g_lock);
    }
    return g_real ? GetProcAddress(g_real, name) : NULL;
}

#define FWD(fail_value, type, name, ...)             \
    do {                                             \
        type f_ = (type)real_proc(name);             \
        if (!f_)                                     \
            return fail_value;                       \
        return f_(__VA_ARGS__);                      \
    } while (0)

typedef BOOL  (WINAPI *F_GVI)(LPCSTR, DWORD, DWORD, LPVOID);
typedef BOOL  (WINAPI *F_GVIH)(DWORD, HANDLE, LPVOID, DWORD);
typedef BOOL  (WINAPI *F_GVIExA)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
typedef BOOL  (WINAPI *F_GVIExW)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD (WINAPI *F_GVISzA)(LPCSTR, LPDWORD);
typedef DWORD (WINAPI *F_GVISzExA)(DWORD, LPCSTR, LPDWORD);
typedef DWORD (WINAPI *F_GVISzExW)(DWORD, LPCWSTR, LPDWORD);
typedef DWORD (WINAPI *F_GVISzW)(LPCWSTR, LPDWORD);
typedef BOOL  (WINAPI *F_GVIW)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD (WINAPI *F_FFA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, PUINT, LPSTR, PUINT);
typedef DWORD (WINAPI *F_FFW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
typedef DWORD (WINAPI *F_IFA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, PUINT);
typedef DWORD (WINAPI *F_IFW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT);
typedef DWORD (WINAPI *F_LNA)(DWORD, LPSTR, DWORD);
typedef DWORD (WINAPI *F_LNW)(DWORD, LPWSTR, DWORD);
typedef BOOL  (WINAPI *F_QVA)(LPCVOID, LPCSTR, LPVOID *, PUINT);
typedef BOOL  (WINAPI *F_QVW)(LPCVOID, LPCWSTR, LPVOID *, PUINT);

BOOL WINAPI GetFileVersionInfoA(LPCSTR a, DWORD b, DWORD c, LPVOID d)
{ FWD(FALSE, F_GVI, "GetFileVersionInfoA", a, b, c, d); }

BOOL WINAPI GetFileVersionInfoByHandle(DWORD a, HANDLE b, LPVOID c, DWORD d)
{ FWD(FALSE, F_GVIH, "GetFileVersionInfoByHandle", a, b, c, d); }

BOOL WINAPI GetFileVersionInfoExA(DWORD a, LPCSTR b, DWORD c, DWORD d, LPVOID e)
{ FWD(FALSE, F_GVIExA, "GetFileVersionInfoExA", a, b, c, d, e); }

BOOL WINAPI GetFileVersionInfoExW(DWORD a, LPCWSTR b, DWORD c, DWORD d, LPVOID e)
{ FWD(FALSE, F_GVIExW, "GetFileVersionInfoExW", a, b, c, d, e); }

DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR a, LPDWORD b)
{ FWD(0, F_GVISzA, "GetFileVersionInfoSizeA", a, b); }

DWORD WINAPI GetFileVersionInfoSizeExA(DWORD a, LPCSTR b, LPDWORD c)
{ FWD(0, F_GVISzExA, "GetFileVersionInfoSizeExA", a, b, c); }

DWORD WINAPI GetFileVersionInfoSizeExW(DWORD a, LPCWSTR b, LPDWORD c)
{ FWD(0, F_GVISzExW, "GetFileVersionInfoSizeExW", a, b, c); }

DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR a, LPDWORD b)
{ FWD(0, F_GVISzW, "GetFileVersionInfoSizeW", a, b); }

BOOL WINAPI GetFileVersionInfoW(LPCWSTR a, DWORD b, DWORD c, LPVOID d)
{ FWD(FALSE, F_GVIW, "GetFileVersionInfoW", a, b, c, d); }

DWORD WINAPI VerFindFileA(DWORD a, LPSTR b, LPSTR c, LPSTR d, LPSTR e, PUINT f, LPSTR g, PUINT h)
{ FWD(0, F_FFA, "VerFindFileA", a, b, c, d, e, f, g, h); }

DWORD WINAPI VerFindFileW(DWORD a, LPWSTR b, LPWSTR c, LPWSTR d, LPWSTR e, PUINT f, LPWSTR g, PUINT h)
{ FWD(0, F_FFW, "VerFindFileW", a, b, c, d, e, f, g, h); }

DWORD WINAPI VerInstallFileA(DWORD a, LPSTR b, LPSTR c, LPSTR d, LPSTR e, LPSTR f, LPSTR g, PUINT h)
{ FWD(0, F_IFA, "VerInstallFileA", a, b, c, d, e, f, g, h); }

DWORD WINAPI VerInstallFileW(DWORD a, LPWSTR b, LPWSTR c, LPWSTR d, LPWSTR e, LPWSTR f, LPWSTR g, PUINT h)
{ FWD(0, F_IFW, "VerInstallFileW", a, b, c, d, e, f, g, h); }

DWORD WINAPI VerLanguageNameA(DWORD a, LPSTR b, DWORD c)
{ FWD(0, F_LNA, "VerLanguageNameA", a, b, c); }

DWORD WINAPI VerLanguageNameW(DWORD a, LPWSTR b, DWORD c)
{ FWD(0, F_LNW, "VerLanguageNameW", a, b, c); }

BOOL WINAPI VerQueryValueA(LPCVOID a, LPCSTR b, LPVOID *c, PUINT d)
{ FWD(FALSE, F_QVA, "VerQueryValueA", a, b, c, d); }

BOOL WINAPI VerQueryValueW(LPCVOID a, LPCWSTR b, LPVOID *c, PUINT d)
{ FWD(FALSE, F_QVW, "VerQueryValueW", a, b, c, d); }

/* ------------------------------------------------------------- DllMain */

static BOOL WINAPI bz_dll_main(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        if (InitializeCriticalSectionAndSpinCount(&g_lock, 0x400))
            g_lock_ready = TRUE;
        log_open();
        patch_license();
        log_put("status=");
        log_put(g_status);
        log_put("\r\n");
        if (g_log != INVALID_HANDLE_VALUE && !g_probe_addr)
            log_close();            /* nothing left to observe */
    } else if (reason == DLL_PROCESS_DETACH) {
        log_close();
        if (g_lock_ready)
            DeleteCriticalSection(&g_lock);
        g_lock_ready = FALSE;
        if (g_real) {
            FreeLibrary(g_real);
            g_real = NULL;
        }
    }
    return TRUE;
}

/* entry point (linked with -nostartfiles); the loader honours the returned
   BOOL for DLL_PROCESS_ATTACH, so pass it through unchanged */
BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    return bz_dll_main(inst, reason, reserved);
}
