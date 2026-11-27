﻿# 构建 E0 的 CCID 枚举代理(WinSCard.dll)并把宿主工具摆到它旁边。
#
# 为什么要摆在一起: Windows 的 DLL 搜索顺序是 **exe 所在目录优先**,
# 所以 .bin/e0shim/ 下同时放 dongle_entry.exe 与 WinSCard.dll ⇒ 该目录里的进程会加载我们的代理。
#
# 用法(仓库根或任意目录):
#   pwsh -File tools/rockey/LIMIT/e0/build.ps1
#   pwsh -File tools/rockey/LIMIT/e0/build.ps1 -Gcc "C:\msys64\mingw64\bin\gcc.exe"
param(
  [string]$Gcc = ""
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $here "..\..\..\..")
$out = Join-Path $root ".bin\e0shim"
$release = Join-Path $root ".bin\amd64-windows-release"

if (-not $Gcc) {
  $candidates = @(
    "C:\Strawberry\c\bin\x86_64-w64-mingw32-gcc.exe",
    "C:\msys64\mingw64\bin\gcc.exe",
    "x86_64-w64-mingw32-gcc"
  )
  foreach ($c in $candidates) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { $Gcc = $cmd.Source; break }
  }
}
if (-not $Gcc -or -not (Test-Path $Gcc) -and -not (Get-Command $Gcc -ErrorAction SilentlyContinue)) {
  throw "找不到 mingw-w64 gcc; 用 -Gcc <path> 指定(它只需能产出 x64 DLL)"
}

New-Item -ItemType Directory -Force $out | Out-Null
Write-Host "[e0] gcc   = $Gcc"
Write-Host "[e0] out   = $out"

& $Gcc -shared -O2 -o (Join-Path $out "WinSCard.dll") (Join-Path $here "winscard-proxy.c")
if ($LASTEXITCODE -ne 0) { throw "编译 WinSCard.dll 失败" }

foreach ($exe in @("dongle_entry.exe", "__Testing__rsamrprobe__.exe")) {
  $src = Join-Path $release $exe
  if (-not (Test-Path $src)) { throw "缺少 $src (先构建宿主工具: make windows 或对应目标)" }
  Copy-Item $src $out -Force
}

Write-Host "[e0] 自检:"
& (Join-Path $out "__Testing__rsamrprobe__.exe") -info
if ($LASTEXITCODE -ne 0) {
  Write-Warning "枚举失败: 看 $(Join-Path $out 'winscard-proxy.log'), 或设备不在/服务未起"
} else {
  Write-Host "[e0] OK —— 下一步: node tools/rockey/LIMIT/e0/e0-sign.cjs --hid 00000000-f66a164b4c024842"
}
