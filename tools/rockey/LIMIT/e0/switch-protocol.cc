/*
 * switch-protocol.cc —— 在 HID / CCID 之间切换 ROCKEY-ARM 的通讯协议。
 *
 * 用途: 当 ukey 被设成 CCID 后, Windows 的通用 CCID 驱动 + 飞天 SDK 的读卡器名前缀匹配
 *       会让它"枚举不到"(本仓的 WinSCard 代理可绕过, 见 winscard-proxy.c); 想在 HID 侧使用
 *       就该用本工具切回 HID。
 *
 * 前置: 该 exe 必须与 winSCard 代理同目录(如 .bin/e0shim/) 才能枚举到 CCID 设备;
 *       切换需要 **开发商PIN**(出厂缺省 = CONST_ADMINPIN "FFFFFFFFFFFFFFFF")。
 *       切换成功后设备会自动重启, 旧句柄失效(Close 返回 0xF0000002 属正常)。
 *
 * 用法:
 *   switch-protocol.exe [index] [target]
 *     index  枚举下标, 缺省 0
 *     target PROTOCOL_HID(0, 缺省) / PROTOCOL_CCID(1)
 *
 * 构建(MSVC):
 *   call vcvars64.bat
 *   cl /nologo /EHsc /std:c++17 /I third_party\RockeyARM\amd64-windows\include ^
 *      tools\rockey\LIMIT\e0\switch-protocol.cc ^
 *      /link /LIBPATH:third_party\RockeyARM\amd64-windows\lib Dongle_s.lib ^
 *      /OUT:.bin\e0shim\switch-protocol.exe
 */
#include <windows.h>
#include <RockeyARM/Dongle_API.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

static void Dump(int i, const DONGLE_INFO& v) {
  const unsigned char* raw = reinterpret_cast<const unsigned char*>(&v);
  std::printf("  dev[%d] ver=%04X type=%02X pid=%08X uid=%08X hid-raw=", i, v.m_Ver, v.m_Type, v.m_PID,
              v.m_UserID);
  for (int k = 0; k < (int)sizeof(DONGLE_INFO); ++k) std::printf("%02X", raw[k]);
  std::printf(" devType=%lu\n", (unsigned long)v.m_DevType);
}

int main(int argc, char** argv) {
  const int index = argc > 1 ? std::atoi(argv[1]) : 0;
  const int target = argc > 2 ? std::atoi(argv[2]) : PROTOCOL_HID;

  DONGLE_INFO info[64];
  std::memset(info, 0, sizeof(info));
  int count = 0;
  const int rc = (int)Dongle_Enum(info, &count);
  std::printf("Dongle_Enum: rc=%d count=%d\n", rc, count);
  for (int i = 0; i < count && i < 64; ++i) Dump(i, info[i]);
  if (rc != 0 || count <= 0) {
    std::printf("!! 没有枚举到设备(CCID 设备需与本 exe 同目录的 WinSCard 代理)\n");
    return 2;
  }
  if (index < 0 || index >= count) {
    std::printf("!! index %d 越界(0..%d)\n", index, count - 1);
    return 3;
  }

  DONGLE_HANDLE h = nullptr;
  const int open = (int)Dongle_Open(&h, index);
  std::printf("Dongle_Open(%d): rc=%d handle=%p\n", index, open, h);
  if (open != 0 || !h) return 4;

  int remain = -1;
  const int pin = (int)Dongle_VerifyPIN(h, FLAG_ADMINPIN, (char*)CONST_ADMINPIN, &remain);
  std::printf("Dongle_VerifyPIN(admin/default): rc=%d remain=%d\n", pin, remain);
  if (pin != 0) {
    std::printf("!! 开发商PIN 不是出厂缺省, 未切换(避免锁 PIN)\n");
    Dongle_Close(h);
    return 5;
  }

  std::printf("Dongle_SwitchProtocol(%d): ...\n", target);
  const int sw = (int)Dongle_SwitchProtocol(h, target);
  std::printf("Dongle_SwitchProtocol(%d): rc=%d\n", target, sw);
  Dongle_Close(h); /* 成功后设备重启 ⇒ 这里通常返回 0xF0000002, 正常 */
  return sw == 0 ? 0 : 6;
}
