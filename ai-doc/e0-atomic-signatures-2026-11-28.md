# E0(CCID) 的枚举死锁与 Type1..4 原子签名 — 2026-11-28

> 结论：E0 保持 **CCID** 协议，用**进程内 `WinSCard.dll` 名字代理**即可被飞天 SDK 枚举；
> 随后用 E0 自己的预签程序对它自己的 `Type1..4` 会话密钥做了四条签名（`SHA512(文本)` 64B 输入），
> 全部通过 E0 README 的 `SESSION_Pubkey` 验签。**设备侧零改动、不需要任何 PIN。**

## 1. 现象与死锁

- 两把 ukey 被设成 **CCID** 协议后，`rockey.Enum` 返回 `-1/0xF0000001`（`DONGLE_NOT_FOUND`）。
- 想切回 HID 需先 `Dongle_SwitchProtocol`，而它要求先能枚举/打开设备 ⇒ **死锁**。
- 但 PC/SC 层完全正常：`SCardEstablishContext=0`、`SCardConnect=0`（T=1）、ATR 正常；
  Windows 的「智能卡」服务 `SCardSvr` 也在跑。

## 2. 真因（反汇编坐实）

`dongle_entry.exe` 的 CCID 枚举函数 `FT_CCID_Enum`（`0x14004B3E0`）流程：

1. `SCardEstablishContext(0, NULL, NULL, &ctx)`；
2. `SCardListReadersA(ctx, NULL, NULL, &len)` —— **只接受 `0` 或 `0x8010001E`（NO_READERS）**，其余直接当通讯错误；
3. `malloc(len)` 后**再调一次**取多字符串；
4. 遍历读卡器名，把**前 13 字节**与常量 **`FT ROCKEY ARM`** 逐字节比较（`cmp qword` + `cmp dword` + `cmp byte`，常量在 `0x1402864B0`）；
5. 匹配才 `SCardConnectA(name, share=2, proto=2)` → `InitCommKey_CCID`。

而设备侧报出来的 CCID 读卡器名是：

```
SCardListReadersA 原始多字符串: 06 20 52 4f 43 4b 45 59 20 41 52 4d 20 30 00 00
即 " \x06 ROCKEY ARM 0"（实际首字节是 0x06，缺 "FT " 前缀）
```

⇒ 第 4 步必然失败 ⇒ `DONGLE_NOT_FOUND`。这不是"服务没起/驱动没装"，而是**设备固件的 CCID 接口字符串不规范 + SDK 硬编码前缀**两者叠加。

## 3. 解决：进程内 WinSCard 代理

`tools/rockey/LIMIT/e0/winscard-proxy.c` → `WinSCard.dll`（mingw-w64 编，60KB）：

- 与 `dongle_entry.exe` 同目录（`app 目录优先` 的 DLL 搜索顺序）⇒ 被优先加载；
- `SCardListReadersA`：把真实名字改写成 `FT ROCKEY ARM 0/1/...`；NULL 查询按 Windows 语义返回 **SUCCESS**；
- `SCardConnectA`：假名 → 真名映射后再转发；
- 其余 6 个导出（`SCardEstablishContext/ReleaseContext/Transmit/Disconnect/Reconnect`）与数据符号 `g_rgSCardT1Pci` 原样转发；
- **不碰任何 APDU**，只做名字翻译。

构建：`pwsh -File tools/rockey/LIMIT/e0/build.ps1`（产出 `.bin/e0shim/`）。

> 过程中踩到的第二个坑：代理第一版在 NULL 查询时返回 `SCARD_E_INSUFFICIENT_BUFFER`，
> 而 SDK 只认 `0`/`0x8010001E` ⇒ 仍然失败。**必须与真实 Windows 的返回码一致**。

## 4. 枚举结果

```
rockey.Enum return 1
dev[0] ver=00000222 type=ff(standard/no-clock) pid=a6403823 uid=000000e0 hid=00000000f66a164b4c024842
```

与 `mkey/E0-.../README.md` 的档案一致（`pid=0xa6403823`、`uid=0xe0`、`type=ff`、`ver=0x222`）。

## 5. 四条签名

帧 = `LIMIT` 帧（RSA2048 加密 240B `ScriptText` + ChaCha20Poly 封装 768B data）：

- `signedCode` 取自 `SignedCode-E0-SESSION-KEY-SIGNATURE.dongle.program`（`magic=LIMIT`、`ver=1.1`、`size_public=244`、`code[136]`、`sign64`）；
- data 段：`rLANG_INPUT_Message`(offset 256, 恰 64B) = `SHA512(utf8(text))`；`rLANG_INPUT_Type`(offset 320) = TypeN；
- 设备内：`ExDigestSHA512(INPUT,64)` 后再 `Ed25519.Sign`（会话私钥按 Type 取）；
- 验签：`Ed25519.Verify(E0 README 对应 Type 的 SESSION_Pubkey, SHA512(INPUT), sig)`。

| 门 | Type | 文本 | 签名（hex） |
| --- | --- | --- | --- |
| `rLANG_IRET_ATOMIC_HYPER_GATE` (-511) | Type1 | 爸爸对不起 | `c3bf047e2ee5feb307353cf01badc5d1e368eb772e2986e6f8e08b16567a8fcfcf0103de8a61312b714140c952bc64d5856e69a03aaaa786aed9dabdf1ac8a00` |
| `rLANG_START_ATOMIC_HYPER_GATE` (-512) | Type2 | 妈妈我害怕 | `d5783f834a9fd47a2bd84b084a83b1c2cd82d9ca18900fe49dd1d11f5b22b9db533939d1d6b89be1f9983c4c9899ca093606d09e439069e01ee45ce4e62b020e` |
| `rLANG_ARGV_ATOMIC_HYPER_GATE` (-510) | Type3 | 佩佩你已经长大了, 需要努力了 | `1129296728a25ad2d0b5d6ffbeafed0a58177d3f38601f8f1a071dba8d23b2aa7191cbdbda775ee74e6d266f1223f163b0203b59802d504454f556cd62880d01` |
| `rLANG_WFIX_ATOMIC_HYPER_GATE` (-509) | Type4 | 沅沅,想我没有 | `c875bfacd500ecfbe55f42696822beb4c987bffdfd945534abc49d4e94782c268efea864101534be82c0d2427a960628ed0550617f4e25c8140e439749110b0f` |

- Ed25519 是确定性的 ⇒ 两次运行逐字节相同；
- 机器可读记录：`mkey/E0-00000000-f66a164b4c024842/ATOMIC-SIGNATURES.json`（含 program/`signedCode` 的 SHA256）。

## 6. 复现

```powershell
pwsh -File tools/rockey/LIMIT/e0/build.ps1                 # 编代理 + 摆 exe + 自检枚举
node tools/rockey/LIMIT/e0/e0-sign.cjs --dry               # 只构帧
node tools/rockey/LIMIT/e0/e0-sign.cjs --hid 00000000-f66a164b4c024842
node tools/rockey/LIMIT/e0/e0-sign.cjs --watch 3           # 等设备出现再签
```

日志：`.bin/e0-sign.log`（签名/验签逐条）、`.bin/e0shim/winscard-proxy.log`（每次 SCard 调用）。

## 7. 注意 / 限制

1. **不需要 PIN**：`dongle_entry - <hid>` 不带第 4 个参数即不 `VerifyPIN`；LIMIT 帧验签通过后由设备自行授予 `kAdministrator`（`Interface/execute.cc` LIMIT 分支）。
2. 代理只用于 **Windows 宿主**；Linux 侧 SDK 走 libusb/CCID（理论上不需要，**未验证**）。
3. 读卡器名不规范属**固件问题**（`\x06 ROCKEY ARM 0`）；换固件/换机器后若名字恢复正常，代理可直接去掉。
4. 代理与工具都在 `tools/rockey/LIMIT/e0/`；`.bin/e0shim/` 是构建产物（`.*` 被 `.gitignore` 忽略），不入库。
5. 签名只覆盖 `SHA512(INPUT)`，**不含 gate 编号与 type**；门↔Type 的绑定靠 `atomic/op_GATE/hyper/hyper.h` 的注释与本文件的表维持。
