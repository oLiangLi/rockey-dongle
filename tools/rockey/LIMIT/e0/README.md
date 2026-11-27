# e0 —— E0(CCID) 的枚举代理 + SESSION_KEY_SIGNATURE 工具

本目录服务 **E0（CCID）** 与"CCID 模式下的 ROCKEY-ARM"，三件东西：

| 文件 | 作用 |
| --- | --- |
| `winscard-proxy.c` | 进程内 `WinSCard.dll` 代理：把 CCID 读卡器名改写成 SDK 认识的 `FT ROCKEY ARM <n>`，其余全部转发 |
| `e0-sign.cjs` | 用 E0 的预签程序 `SignedCode-E0-SESSION-KEY-SIGNATURE.dongle.program` 的 `signedCode` 构 **LIMIT 帧**，设 `hash`/`type` 执行，并逐条验签 |
| `switch-protocol.cc` | 用 SDK 的 `Dongle_SwitchProtocol` 在 **HID ↔ CCID** 之间切换（出厂缺省开发商 PIN；非缺省则拒绝，不重试） |
| `build.ps1` | 用 mingw-w64 编 `WinSCard.dll`，并把 `dongle_entry.exe` / `__Testing__rsamrprobe__.exe` 摆到 `.bin/e0shim/` |

## 为什么需要代理（真因，2026-11-28 反汇编定位）

1. E0 的通讯协议是 **CCID**（用户裁定：不再切回 HID）。
2. Windows 报出来的 CCID 读卡器名是 **`"\x06 ROCKEY ARM 0"`**（`SCardListReadersA` 原始多字符串
   `06 20 52 4f 43 4b 45 59 20 41 52 4d 20 30 00 00`）——**缺 `FT ` 前缀、前面多一个控制字符**。
3. 飞天的 SDK（`Dongle_s.lib`，静态链 `WinSCard.dll`）里 `FT_CCID_Enum`（`0x14004B3E0`）的逻辑：
   - `SCardListReadersA(ctx, NULL, NULL, &len)` —— 只接受 **0** 或 **`0x8010001E`**（其他一律当通讯错误）；
   - `malloc(len)` 后再调一次取名字；
   - 把每个名字的**前 13 字节**与常量 **`FT ROCKEY ARM`** 逐字节比较；
   - 匹配才 `SCardConnectA(name, share=2, proto=2)` → `InitCommKey_CCID`。
4. ⇒ 名字对不上 ⇒ `Enum = -1 / 0xF0000001`（`DONGLE_NOT_FOUND`）⇒ E0 不可见，也就没法用
   `Dongle_SwitchProtocol` 切回 HID —— 这就是"死锁"。

代理做的事：`SCardListReadersA` 返回 `FT ROCKEY ARM 0/1/...`（并按 Windows 语义在 NULL 查询时返回 SUCCESS），
`SCardConnectA` 再把假名映射回真名。**设备侧零改动，不需要任何 PIN**（项目不信任 ukey 的 PIN）。

## 构建

```powershell
pwsh -File tools/rockey/LIMIT/e0/build.ps1
```

前置：`.bin/amd64-windows-release/{dongle_entry.exe,__Testing__rsamrprobe__.exe}` 已构建；本机有 mingw-w64 gcc
（默认找 `C:\Strawberry\c\bin\x86_64-w64-mingw32-gcc.exe` / `C:\msys64\mingw64\bin\gcc.exe`，可用 `-Gcc` 指定）。

## 用法

```powershell
# 0) 自检枚举（build.ps1 已跑一次）
.bin\e0shim\__Testing__rsamrprobe__.exe -info
#   => rockey.Enum return 1
#   => dev[0] ver=00000222 type=ff pid=a6403823 uid=000000e0 hid=00000000f66a164b4c024842

# 1) 只构帧（不碰设备）
node tools/rockey/LIMIT/e0/e0-sign.cjs --dry

# 2) 立刻签 4 条（Type1..4）
node tools/rockey/LIMIT/e0/e0-sign.cjs --hid 00000000-f66a164b4c024842

# 3) 等窗口：轮询枚举，E0 一出现就签
node tools/rockey/LIMIT/e0/e0-sign.cjs --watch 3
```

签名语义（与 `Web/Agent/Tests/Tests/SESSION_KEY_SIGNATURE.dongle` 一致）：

```
INPUT  = SHA512(utf8(text))             # 必须恰 64 字节（程序 data 段 sizeMin=sizeMax=64）
设备内 = ExDigestSHA512(INPUT,64)       # 再 SHA512 一次
输出   = Ed25519.Sign(该 Type 的会话私钥, SHA512(INPUT))
验签   = Ed25519.Verify(E0 README 里对应 Type 的 SESSION_Pubkey, SHA512(INPUT), sig)
```

## 切回 HID（`switch-protocol.cc`）

CCID 模式在 Windows 上可用（靠上面的代理），但如果想回到 HID（无需代理），用：

```powershell
# 构建（MSVC；advapi32.lib / legacy_stdio_definitions.lib 是 SDK 静态库的必需依赖）
#   call vcvars64.bat
#   cl /nologo /EHsc /std:c++17 /I third_party\RockeyARM\amd64-windows\include ^
#      tools\rockey\LIMIT\e0\switch-protocol.cc /link ^
#      /LIBPATH:third_party\RockeyARM\amd64-windows\lib Dongle_s.lib advapi32.lib legacy_stdio_definitions.lib ^
#      /OUT:.bin\e0shim\switch-protocol.exe

.bin\e0shim\switch-protocol.exe 0 0     # index=0, target=0(HID) / 1(CCID, 可切回)
```

- 必须与 `WinSCard.dll` 同目录（否则 CCID 模式枚举不到）；
- 先 `Dongle_VerifyPIN(FLAG_ADMINPIN, CONST_ADMINPIN)`，**PIN 不是出厂缺省就直接退出**（不重试，避免锁 PIN）；
- 成功后设备自动重启、旧句柄失效（`Close` 返回 `0xF0000002` 属正常）。

实测（2026-11-28，`pid=1D9343F2 uid=C8C04E1F devType=1`）：`VerifyPIN rc=0` → `SwitchProtocol(HID) rc=0`
→ PnP 变 `VID_096E&PID_0209`，**不带代理**的 `__Testing__rsamrprobe__.exe -info` 也返回 1 台。

## 实测结果（2026-11-28）

四条签名（EC 确定性，两次运行逐字节相同），与 `atomic/op_GATE/hyper/hyper.h` 的门一一对应：

| 门 | Type | 文本 |
| --- | --- | --- |
| `rLANG_IRET_ATOMIC_HYPER_GATE` (-511) | Type1 | 爸爸对不起 |
| `rLANG_START_ATOMIC_HYPER_GATE` (-512) | Type2 | 妈妈我害怕 |
| `rLANG_ARGV_ATOMIC_HYPER_GATE` (-510) | Type3 | 佩佩你已经长大了, 需要努力了 |
| `rLANG_WFIX_ATOMIC_HYPER_GATE` (-509) | Type4 | 沅沅,想我没有 |

完整签名与输入摘要见 `mkey/E0-00000000-f66a164b4c024842/ATOMIC-SIGNATURES.json`；
根因/过程/复现见 `ai-doc/e0-atomic-signatures-2026-11-28.md`。

## 局限

- 仅 Windows 宿主（CCID 走 `WinSCard`）；Linux 侧 SDK 走 libusb/CCID，理论上不需要本代理（**未验证**）。
- 依赖 `.bin/amd64-windows-release/` 的宿主产物；换机器/换固件后若厂商把 CCID 名字修正，本代理可以直接去掉。
- 代理只做名字翻译，不碰 APDU；每次调用记录在 `.bin/e0shim/winscard-proxy.log`。
