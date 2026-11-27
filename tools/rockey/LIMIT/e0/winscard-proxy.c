/*
 * WinSCard.dll 代理 —— 绕过"CCID 读卡器名字坏了"的问题:
 *
 * 飞天的 SDK(Dongle_s.lib) 用 WinSCard 枚举 CCID 设备, 按 "FT ROCKEY ARM <n>" 前缀匹配读卡器名;
 * E0 切到 CCID 后 Windows 报的名字是 "\x06 ROCKEY ARM 0"(缺 "FT ", 前面多控制字符)
 * ⇒ SDK 认为没有设备(Enum = DONGLE_NOT_FOUND)。
 *
 * 本 DLL 与宿主 exe 同目录即可被优先加载(app 目录优先)。行为:
 *   - SCardListReadersA: 把真实读卡器列表改写成 "FT ROCKEY ARM 0/1/..." 给 SDK 看;
 *   - SCardConnectA:     把假名映射回真实名再转发;
 *   - 其余导出原样转发。只做名字翻译, 不碰 APDU。
 *
 * 日志: 本 DLL 同目录 winscard-proxy.log (逐次调用, 便于确认 SDK 到底走了哪条路)。
 * 不 include <winscard.h>: 避免 const/类型冲突, 自己声明最小 ABI(布局与 Windows 一致)。
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>

typedef ULONG_PTR SCARDCONTEXT;
typedef ULONG_PTR SCARDHANDLE;

typedef struct {
  DWORD dwProtocol;
  DWORD cbPciLength;
} rlSCARD_IO_REQUEST;

#define rlSCARD_PROTOCOL_T1 0x00000002u
#define rlSCARD_S_SUCCESS 0L
#define rlSCARD_E_INSUFFICIENT_BUFFER 0x80100008L
#define rlSCARD_E_NO_READERS_AVAILABLE 0x8010002EL
#define rlSCARD_E_INVALID_PARAMETER 0x80100004L
#define rlSCARD_E_NO_SERVICE 0x8010001DL

/* SDK 还导入了这个数据符号(SCardTransmit 的 pciSend) */
__declspec(dllexport) rlSCARD_IO_REQUEST g_rgSCardT1Pci = {rlSCARD_PROTOCOL_T1, sizeof(rlSCARD_IO_REQUEST)};

static HMODULE g_mod;
static LONG(WINAPI* pEstablish)(DWORD, const void*, const void*, SCARDCONTEXT*);
static LONG(WINAPI* pRelease)(SCARDCONTEXT);
static LONG(WINAPI* pListReadersA)(SCARDCONTEXT, const char*, char*, DWORD*);
static LONG(WINAPI* pConnectA)(SCARDCONTEXT, const char*, DWORD, DWORD, SCARDHANDLE*, DWORD*);
static LONG(WINAPI* pReconnect)(SCARDHANDLE, DWORD, DWORD, DWORD, DWORD*, rlSCARD_IO_REQUEST*);
static LONG(WINAPI* pDisconnect)(SCARDHANDLE, DWORD);
static LONG(WINAPI* pTransmit)(SCARDHANDLE, rlSCARD_IO_REQUEST*, const BYTE*, DWORD, rlSCARD_IO_REQUEST*, BYTE*,
                               DWORD*);

#define kMaxReaders 32
static char g_realName[kMaxReaders][512];
static char g_fakeName[kMaxReaders][64];
static int g_count = -1;

static void Log(const char* fmt, ...) {
  static char path[MAX_PATH];
  static int init = 0;
  if (!init) {
    init = 1;
    HMODULE self = NULL;
    GetModuleHandleExA(0x00000004 /*PIN*/, (LPCSTR)&Log, &self);
    GetModuleFileNameA(self, path, MAX_PATH);
    char* p = strrchr(path, '\\');
    if (p)
      strcpy(p + 1, "winscard-proxy.log");
    else
      strcpy(path, "winscard-proxy.log");
  }
  FILE* f = fopen(path, "a");
  if (!f) return;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(f, fmt, ap);
  va_end(ap);
  fputc('\n', f);
  fclose(f);
}

static void Ensure(void) {
  static int done = 0;
  if (done) return;
  done = 1;
  WCHAR path[MAX_PATH];
  UINT n = GetSystemDirectoryW(path, MAX_PATH);
  if (n == 0 || n + 32 >= MAX_PATH) return;
  wcscpy(path + n, L"\\WinSCard.dll");
  g_mod = LoadLibraryW(path);
  Log("Ensure: real WinSCard mod=%p", (void*)g_mod);
  if (!g_mod) return;
  pEstablish = (void*)GetProcAddress(g_mod, "SCardEstablishContext");
  pRelease = (void*)GetProcAddress(g_mod, "SCardReleaseContext");
  pListReadersA = (void*)GetProcAddress(g_mod, "SCardListReadersA");
  pConnectA = (void*)GetProcAddress(g_mod, "SCardConnectA");
  pReconnect = (void*)GetProcAddress(g_mod, "SCardReconnect");
  pDisconnect = (void*)GetProcAddress(g_mod, "SCardDisconnect");
  pTransmit = (void*)GetProcAddress(g_mod, "SCardTransmit");
}

static void Refresh(SCARDCONTEXT ctx) {
  Ensure();
  g_count = 0;
  if (!pListReadersA) return;
  DWORD len = 0;
  LONG r = pListReadersA(ctx, NULL, NULL, &len);
  if (r != rlSCARD_S_SUCCESS && r != rlSCARD_E_INSUFFICIENT_BUFFER) return;
  if (len == 0) return;
  char* buf = (char*)malloc(len);
  if (!buf) return;
  r = pListReadersA(ctx, NULL, buf, &len);
  if (r == rlSCARD_S_SUCCESS) {
    for (char* p = buf; *p && g_count < kMaxReaders; p += strlen(p) + 1) {
      snprintf(g_realName[g_count], sizeof(g_realName[0]), "%s", p);
      snprintf(g_fakeName[g_count], sizeof(g_fakeName[0]), "FT ROCKEY ARM %d", g_count);
      Log("Refresh: real[%d]='%s' => fake='%s'", g_count, p, g_fakeName[g_count]);
      ++g_count;
    }
  }
  free(buf);
}

static const char* RealNameOf(const char* fake) {
  for (int i = 0; i < g_count; ++i)
    if (strcmp(g_fakeName[i], fake) == 0) return g_realName[i];
  return fake;
}

__declspec(dllexport) LONG WINAPI SCardEstablishContext(DWORD scope, const void* a, const void* b,
                                                        SCARDCONTEXT* ctx) {
  Ensure();
  if (!pEstablish) return rlSCARD_E_NO_SERVICE;
  LONG r = pEstablish(scope, a, b, ctx);
  Log("Establish: r=0x%08lX", (unsigned long)r);
  if (r == rlSCARD_S_SUCCESS && ctx) Refresh(*ctx);
  return r;
}

__declspec(dllexport) LONG WINAPI SCardReleaseContext(SCARDCONTEXT ctx) {
  Ensure();
  return pRelease ? pRelease(ctx) : rlSCARD_E_NO_SERVICE;
}

__declspec(dllexport) LONG WINAPI SCardListReadersA(SCARDCONTEXT ctx, const char* groups, char* readers, DWORD* len) {
  Ensure();
  if (!pListReadersA) return rlSCARD_E_NO_SERVICE;
  if (g_count < 0) Refresh(ctx);
  Log("ListReaders: n=%d readers=%p lenIn=%lu", g_count, (void*)readers, (unsigned long)(len ? *len : 0));
  if (g_count == 0) return rlSCARD_E_NO_READERS_AVAILABLE;
  if (!len) return rlSCARD_E_INVALID_PARAMETER;

  DWORD need = 1;
  for (int i = 0; i < g_count; ++i) need += (DWORD)strlen(g_fakeName[i]) + 1;
  if (!readers) {
    *len = need;
    Log("ListReaders: null-query => SUCCESS len=%lu", (unsigned long)need);
    return rlSCARD_S_SUCCESS;
  }
  if (*len < need) {
    *len = need;
    return rlSCARD_E_INSUFFICIENT_BUFFER;
  }
  char* o = readers;
  for (int i = 0; i < g_count; ++i) {
    size_t n = strlen(g_fakeName[i]);
    memcpy(o, g_fakeName[i], n + 1);
    o += n + 1;
  }
  *o = 0;
  *len = need;
  return rlSCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardConnectA(SCARDCONTEXT ctx, const char* reader, DWORD share, DWORD proto,
                                                SCARDHANDLE* card, DWORD* active) {
  Ensure();
  if (!pConnectA) return rlSCARD_E_NO_SERVICE;
  if (g_count < 0) Refresh(ctx);
  Log("Connect: fake='%s' real='%s'", reader ? reader : "(null)", RealNameOf(reader ? reader : ""));
  LONG r = pConnectA(ctx, RealNameOf(reader), share, proto, card, active);
  Log("Connect: r=0x%08lX proto=%lu", (unsigned long)r, (unsigned long)(active ? *active : 0));
  return r;
}

__declspec(dllexport) LONG WINAPI SCardReconnect(SCARDHANDLE card, DWORD share, DWORD proto, DWORD init, DWORD* active,
                                                 rlSCARD_IO_REQUEST* pci) {
  Ensure();
  return pReconnect ? pReconnect(card, share, proto, init, active, pci) : rlSCARD_E_NO_SERVICE;
}

__declspec(dllexport) LONG WINAPI SCardDisconnect(SCARDHANDLE card, DWORD disposition) {
  Ensure();
  return pDisconnect ? pDisconnect(card, disposition) : rlSCARD_E_NO_SERVICE;
}

__declspec(dllexport) LONG WINAPI SCardTransmit(SCARDHANDLE card, rlSCARD_IO_REQUEST* sendPci, const BYTE* in,
                                                DWORD inLen, rlSCARD_IO_REQUEST* recvPci, BYTE* out, DWORD* outLen) {
  Ensure();
  LONG r = pTransmit ? pTransmit(card, sendPci, in, inLen, recvPci, out, outLen) : rlSCARD_E_NO_SERVICE;
  Log("Transmit: inLen=%lu r=0x%08lX outLen=%lu", (unsigned long)inLen, (unsigned long)r,
      (unsigned long)(outLen ? *outLen : 0));
  return r;
}

