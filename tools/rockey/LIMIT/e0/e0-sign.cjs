#!/usr/bin/env node
/*
 * e0-sign.cjs —— 用 E0 的预签程序(SignedCode-E0-SESSION-KEY-SIGNATURE.dongle.program)
 * 对它自己的 Type1..4 会话密钥做 SESSION_KEY_SIGNATURE, 并把四条签名逐条验签。
 *
 * 背景(2026-11-28, 详见 ai-doc/e0-atomic-signatures-2026-11-28.md):
 *   E0 的通讯协议是 **CCID**, 而 Windows 报告的 CCID 读卡器名是 "\x06 ROCKEY ARM 0"
 *   (少了 "FT " 前缀), 飞天的 SDK 只按 "FT ROCKEY ARM" 前 13 字节匹配 ⇒ 枚举不到(E0 不可见)。
 *   ⇒ 用本目录的 WinSCard 代理(见 winscard-proxy.c)把名字改写成 "FT ROCKEY ARM <n>" 后即可枚举;
 *     设备侧零改动, **不需要任何 PIN**(项目不信任 ukey 的 PIN)。
 *
 * 帧格式依据(源码):
 *   Interface/execute.cc: kLimitFileMagic 分支 —— RSA2048 解密 240B ScriptText, ChaCha20Poly 解 768B data
 *     key = SM3(ScriptText[0..224)), nonce = nonce_[0..12), tag -> check_[0..16);
 *     LIMIT 的签名覆盖 ScriptText[0..144)(magic/ver/size + code[136]), 用设备自身 SM2ECIES 公钥验签;
 *   Web/Agent/Tests/Tests/SESSION_KEY_SIGNATURE.dongle: INPUT[64] -> SHA512(INPUT) -> Ed25519.Sign;
 *   程序 data 段: rLANG_INPUT_Message @256(必须 64B)、rLANG_INPUT_Type @320(1..4)。
 *
 * 用法(在仓库根执行):
 *   node tools/rockey/LIMIT/e0/e0-sign.cjs --dry            只构造 4 个帧并打印(不碰设备)
 *   node tools/rockey/LIMIT/e0/e0-sign.cjs --hid <hid>      对指定设备立刻签 4 条
 *   node tools/rockey/LIMIT/e0/e0-sign.cjs --watch [秒]     轮询枚举, E0 一出现就签(默认 2s)
 *
 * 前置: 先跑本目录 build.ps1 生成 .bin/e0shim/{WinSCard.dll, dongle_entry.exe, __Testing__rsamrprobe__.exe}。
 */
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const cp = require("child_process");

let ROOT = __dirname;
while (!fs.existsSync(path.join(ROOT, "AGENTS.md")) && path.dirname(ROOT) !== ROOT) ROOT = path.dirname(ROOT);

const EXECV = process.env.RKEY_EXECV || path.join(ROOT, ".bin", "e0shim", "dongle_entry.exe");
const PROGRAM = path.join(
  ROOT,
  "mkey/E0-00000000-f66a164b4c024842/signed-script/SignedCode-E0-SESSION-KEY-SIGNATURE.dongle.program",
);
const LOG = path.join(ROOT, ".bin", "e0-sign.log");
const E0_HID = "00000000-f66a164b4c024842";

const TEXTS = [
  { type: 1, text: "爸爸对不起" },
  { type: 2, text: "妈妈我害怕" },
  { type: 3, text: "佩佩你已经长大了, 需要努力了" },
  { type: 4, text: "沅沅,想我没有" },
];

/* E0 README 里 4 组会话公钥 (base64) */
const SESSION_PUB = {
  1: "cKPuM+04+fXnDg0jozVm+eQGyGdDFNzjT++P0RSZ4IE=",
  2: "+T8dALASOLy5tJYD921XVWUm2L3LZ7+No+r8a5SqYDg=",
  3: "jEEtSGTK4XgbDsy2huZvuMyyCy3njtwQcFthy13X478=",
  4: "Cr5bs8uaE7+aHDMoEOvF9b8JZa6Ndpd+tsVj+jMeocg=",
};

const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const sha512 = (b) => crypto.createHash("sha512").update(b).digest();
const sm3 = (b) => crypto.createHash("sm3").update(b).digest();

function log(line) {
  const s = `[${new Date().toISOString()}] ${line}`;
  console.log(s);
  try {
    fs.mkdirSync(path.dirname(LOG), { recursive: true });
    fs.appendFileSync(LOG, s + "\n");
  } catch (e) {
    /* ignore */
  }
}

function loadProgram() {
  return JSON.parse(fs.readFileSync(PROGRAM, "utf8"));
}

/* README 的 RSA2048 = [e:u32LE][N:256B]; 32 位大端 e -> base64url(去前导 0) */
function eToB64u(e) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(e >>> 0, 0);
  let i = 0;
  while (i < 3 && b[i] === 0) ++i;
  return b.subarray(i).toString("base64url");
}

function rsaKeyOfE0() {
  const readme = fs.readFileSync(
    path.join(ROOT, "mkey/E0-00000000-f66a164b4c024842/README.md"),
    "utf8",
  );
  const m = readme.match(/"RSA2048"\s*:\s*"([^"]+)"/);
  if (!m) throw Error("README 里找不到 RSA2048");
  const blob = Buffer.from(m[1], "base64");
  if (blob.length !== 260) throw Error(`RSA2048 blob 长度 ${blob.length} != 260`);
  const e = blob.readUInt32LE(0);
  return crypto.createPublicKey({
    key: { kty: "RSA", n: blob.subarray(4).toString("base64url"), e: eToB64u(e) },
    format: "jwk",
  });
}

/* 帧 = RSA(240B ScriptText) || ChaCha20Poly(768B data) */
function buildFrame(program, pub, hash64, type) {
  const sc = Buffer.from(program.signedCode, "base64");
  if (sc.length !== 208) throw Error(`signedCode 长度 ${sc.length} != 208`);
  if (sc.readUInt32LE(0) !== 0x30934953) throw Error("signedCode magic != LIMIT");
  if (sc[4] !== 1 || sc[5] !== 1) throw Error(`signedCode ver ${sc[4]}.${sc[5]} != 1.1`);

  const header = Buffer.alloc(240);
  sc.copy(header, 0);
  crypto.randomBytes(16).copy(header, 208);
  const key = sm3(header.subarray(0, 224));

  const data = Buffer.alloc(768);
  if (hash64.length !== 64) throw Error(`hash 长度 ${hash64.length} != 64`);
  hash64.copy(data, 0);
  data.writeUInt32LE(type >>> 0, 64);

  const c = crypto.createCipheriv("chacha20-poly1305", key, header.subarray(208, 220), {
    authTagLength: 16,
  });
  const ct = Buffer.concat([c.update(data), c.final()]);
  if (ct.length !== 768) throw Error(`cipher 长度 ${ct.length} != 768`);
  c.getAuthTag().copy(header, 224);

  const enc = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, header);
  if (enc.length !== 256) throw Error(`RSA 长度 ${enc.length} != 256`);
  return Buffer.concat([enc, ct]);
}

function spawnExe(args, stdinB64, timeoutMs = 120000) {
  return new Promise((resolve) => {
    const child = cp.spawn(EXECV, args, { stdio: ["pipe", "pipe", "pipe"] });
    const out = [];
    const err = [];
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(v);
    };
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      finish({ error: "timeout" });
    }, timeoutMs);
    child.stdout.on("data", (c) => out.push(c.toString()));
    child.stderr.on("data", (c) => err.push(c.toString()));
    child.on("error", (e) => finish({ error: String((e && e.message) || e) }));
    child.on("exit", (code) => finish({ code, stdout: out.join(""), stderr: err.join("") }));
    if (stdinB64) child.stdin.end(`${stdinB64}\n\n`);
    else child.stdin.end();
  });
}

async function listDevices() {
  const r = await spawnExe(["--list"], null, 30000);
  if (r.error) throw Error(`list: ${r.error}`);
  const line0 = (r.stdout || "").split(/\r?\n/)[0];
  const buf = Buffer.from(line0, "base64");
  const n = buf.length - 32;
  if (n <= 0 || n % 40 !== 0) return { devices: [], raw: buf.length };
  if (Buffer.compare(sha256(buf.subarray(0, n)), buf.subarray(n)) !== 0)
    throw Error("list: sha256 不匹配");
  const devices = [];
  for (let i = 0; i < n; i += 40) {
    const info = buf.subarray(i, i + 40);
    const hid = info.subarray(28, 40); /* DONGLE_INFO: 末尾 12B = HID */
    const id = `${hid.subarray(0, 4).toString("hex")}-${hid.subarray(4).toString("hex")}`;
    devices.push({
      id,
      uid: info.readUInt32LE(20),
      type: info.readUInt32LE(4),
      ver: info.readUInt32LE(0),
      info: info.toString("base64"),
    });
  }
  return { devices, raw: buf.length };
}

async function execFrame(hid, frame) {
  const r = await spawnExe(["-", hid], frame.toString("base64"), 120000);
  if (r.error) throw Error(`exec: ${r.error}`);
  if (r.code !== 0)
    throw Error(`exec exit ${r.code}: ${(r.stderr || "").split("\n").slice(-3).join(" | ")}`);
  const line0 = (r.stdout || "").split(/\r?\n/)[0];
  const buf = Buffer.from(line0, "base64");
  if (buf.length !== 1024 + 32) throw Error(`exec: 输出长度 ${buf.length} != 1056`);
  if (Buffer.compare(sha256(buf.subarray(0, 1024)), buf.subarray(1024)) !== 0)
    throw Error("exec: 输出 sha256 不匹配");
  return buf.subarray(0, 1024);
}

/* 验签: Ed25519(SHA512(INPUT64)) 用该 Type 的 SESSION_Pubkey */
function verifyAll(program, results) {
  const out = [];
  for (const { type, text, inout } of results) {
    const item = (program.output || []).find((o) => /SESSION_Signature/.test(o.name));
    if (!item) throw Error("程序没有 rLANG_SESSION_Signature 输出");
    const sig = inout.subarray(item.offset, item.offset + item.size);
    const pub = crypto.createPublicKey({
      key: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        Buffer.from(SESSION_PUB[type], "base64"),
      ]),
      format: "der",
      type: "spki",
    });
    const input = sha512(Buffer.from(text, "utf8"));
    const ok = crypto.verify(null, sha512(input), pub, sig);
    out.push({ type, text, sig: sig.toString("hex"), ok });
  }
  return out;
}

async function fetchWorldPub(hid) {
  const r = await spawnExe(["--dashboard", hid], null, 60000);
  if (r.error) throw Error(`dashboard: ${r.error}`);
  if (r.code !== 0) throw Error(`dashboard exit ${r.code}`);
  const line0 = (r.stdout || "").split(/\r?\n/)[0];
  const buf = Buffer.from(line0, "base64");
  if (buf.length !== 8192 + 32) throw Error(`dashboard: 输出长度 ${buf.length} != 8224`);
  if (Buffer.compare(sha256(buf.subarray(0, 8192)), buf.subarray(8192)) !== 0)
    throw Error("dashboard: sha256 不匹配");
  const blob = buf.subarray(7 * 1024 + 148, 7 * 1024 + 148 + 260); /* WorldPublic.dongle_rsa2048_pubkey_ */
  return crypto.createPublicKey({
    key: { kty: "RSA", n: blob.subarray(4).toString("base64url"), e: eToB64u(blob.readUInt32LE(0)) },
    format: "jwk",
  });
}

async function signOn(hid, program, fallbackPub) {
  let pub = fallbackPub;
  try {
    const live = await fetchWorldPub(hid);
    const a = live.export({ format: "jwk" });
    const b = fallbackPub.export({ format: "jwk" });
    log(`sign: 设备 WorldPublic.RSA2048 与 README ${a.n === b.n && a.e === b.e ? "一致" : "不一致(以设备为准)"}`);
    pub = live;
  } catch (e) {
    log(`sign: 读 dashboard 失败(${(e && e.message) || e})；用 README 的 RSA2048`);
  }

  const results = [];
  for (const t of TEXTS) {
    const hash = sha512(Buffer.from(t.text, "utf8"));
    const frame = buildFrame(program, pub, hash, t.type);
    log(`sign: Type${t.type} "${t.text}" hash=${hash.toString("hex")} -> ${hid}`);
    const inout = await execFrame(hid, frame);
    results.push({ type: t.type, text: t.text, inout });
    const v = verifyAll(program, results.slice(-1))[0];
    log(`verify: Type${v.type} "${v.text}" sig=${v.sig} => ${v.ok ? "OK" : "FAIL"}`);
    if (!v.ok) throw Error(`Type${t.type} 验签失败`);
  }
  return results.map((r) => ({ type: r.type, text: r.text }));
}

async function main() {
  const argv = process.argv.slice(2);
  const program = loadProgram();
  const pub = rsaKeyOfE0();

  if (argv.includes("--dry")) {
    log(`dry: program=${path.basename(PROGRAM)} signedCode=208B rsa=${pub.asymmetricKeyDetails.modulusLength}bit`);
    for (const t of TEXTS) {
      const frame = buildFrame(program, pub, sha512(Buffer.from(t.text, "utf8")), t.type);
      log(`dry: Type${t.type} frame=${frame.length}B head=${frame.subarray(0, 4).toString("hex")}`);
    }
    return 0;
  }

  const hidIdx = argv.indexOf("--hid");
  if (hidIdx >= 0) {
    const hid = argv[hidIdx + 1] || E0_HID;
    try {
      const done = await signOn(hid, program, pub);
      log(`done: ${done.length}/4 条签名验签通过`);
      return done.length === 4 ? 0 : 1;
    } catch (e) {
      log(`fail: ${(e && e.message) || e}`);
      return 1;
    }
  }

  const wIdx = argv.indexOf("--watch");
  const interval = (wIdx >= 0 && Number(argv[wIdx + 1]) > 0 ? Number(argv[wIdx + 1]) : 2) * 1000;
  const minutes = Number(process.env.E0_WATCH_MINUTES || "20");
  const maxCycles = Math.max(1, Math.floor((minutes * 60 * 1000) / interval));
  for (let cycle = 0; cycle < maxCycles; ++cycle) {
    let listed;
    try {
      listed = await listDevices();
    } catch (e) {
      log(`watch: 枚举失败(${(e && e.message) || e})`);
      await new Promise((r) => setTimeout(r, interval));
      continue;
    }
    if (listed.devices.length)
      log(
        `watch: 枚举到 ${listed.devices
          .map((d) => `${d.id}#uid=0x${d.uid.toString(16)}#type=0x${d.type.toString(16)}`)
          .join(", ")}`,
      );
    const dev = listed.devices.find((d) => d.id === E0_HID || d.uid === 0xe0);
    if (!dev) {
      log(`watch: 未看到 E0 (devices=${listed.devices.length})`);
      await new Promise((r) => setTimeout(r, interval));
      continue;
    }
    log(`watch: E0 出现 ${dev.id} ver=${dev.ver} ⇒ 开始签 4 条`);
    try {
      const done = await signOn(dev.id, program, pub);
      log(`watch: 四条全部验签通过 ✔ (${done.length}/4)`);
      return 0;
    } catch (e) {
      log(`watch: 签名失败(${(e && e.message) || e})，继续等窗口`);
    }
    await new Promise((r) => setTimeout(r, interval));
  }
  log(`watch: ${minutes} 分钟没等到可用窗口，退出`);
  return 2;
}

main().then(
  (rc) => process.exit(rc),
  (e) => {
    log(`ERROR ${(e && e.stack) || e}`);
    process.exit(3);
  },
);
