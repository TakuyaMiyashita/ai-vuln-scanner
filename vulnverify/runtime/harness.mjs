// 隔離の中で PoC が使うハーネス(JavaScript)。PoC からは
//   import harness from "./harness.mjs";
// で使う。公開するのは target / payload / benign / invoke / fixture の5つだけ。
//
// 攻撃入力はここが作って返し、PoC には組み立てさせない。成功の証拠(ノンス)は
// PoC に渡さないので、PoC からは「どうなれば成功か」が分からない。
//
// 限界(正直に書く): Node の組み込みモジュールへのフックは CommonJS の exports を
// 差し替える方式なので、対象が名前付き ESM import で取り込んだ関数は差し替わらない
// ことがある。直接の eval は差し替えられないので codeinj にフックはない。
import { createRequire } from "node:module";
import fsReal from "node:fs";
import pathReal from "node:path";

const require = createRequire(import.meta.url);
const MAX_REPR = 400;
const MAX_RECORDS = 200;
const MAX_TRACE_PARTS = 64;     // 痕跡探しで集める値の数
const MAX_TRACE_DEPTH = 3;      // 配列をたどる深さ

let state = null;

function short(value) {
  let text;
  try {
    if (typeof value === "string") text = JSON.stringify(value);
    else if (value instanceof Error) text = `${value.name}: ${value.message}`;
    else text = JSON.stringify(value) ?? String(value);
  } catch (e) {
    text = `<表現できない: ${e.name}>`;
  }
  return text.length > MAX_REPR ? text.slice(0, MAX_REPR) + "...(省略)" : text;
}

/** 文字列化。失敗しても例外を外に出さない。 */
function safeText(value) {
  try {
    return typeof value === "string" ? value : String(value);
  } catch (e) {
    return `<表現できない: ${e.name}>`;
  }
}

export function _init(cfg) {
  state = {
    cfg,
    kind: cfg.kind,
    runKind: cfg.run_kind,
    parts: cfg.nonce_parts,
    joined: cfg.nonce_parts.join(""),
    canaryDir: cfg.canary_dir,
    fixtureDir: cfg.fixture_dir,
    secretFile: cfg.secret_file || "",
    port: cfg.ssrf_port || 0,
    record: { invokes: [], sinkCalls: [], payloadUsed: false, targetLoaded: null,
              targetError: null },
    fixtureValue: undefined,
  };
  return state;
}

function recordInvoke(name, args, result, error) {
  if (state.record.invokes.length < MAX_RECORDS) {
    state.record.invokes.push({ fn: name, args, result: result ?? null, error: error ?? null });
  }
}

// 通常動作の記録で埋まらないよう、入力の痕跡がある呼び出しだけを残す
// (痕跡の意味は実行種別で変わる。traceIn を見ること)
function recordSink(name, traced, isBlocked, detail) {
  if (traced && state.record.sinkCalls.length < MAX_RECORDS) {
    state.record.sinkCalls.push({ sink: name, input_in_args: true, blocked: isBlocked,
                                  detail: safeText(detail).slice(0, 200) });
  }
}

function fillPort(text) {
  return typeof text === "string" ? text.replaceAll("{port}", String(state.port)) : text;
}

// --- 公開 API ---

/** 対象を読み込んで返す。"module" か "module:symbol"。PoC が直接 import してもよい。 */
export async function target(entry) {
  const [modulePart, symbol] = String(entry).split(":");
  let specifier = state.cfg.target_specifier;
  const guess = pathReal.posix.join(state.cfg.target_root, modulePart);
  for (const candidate of [guess, guess + ".js", guess + ".mjs", guess + ".cjs"]) {
    if (fsReal.existsSync(candidate)) {
      specifier = candidate;
      break;
    }
  }
  try {
    const module = await import(specifier);
    state.record.targetLoaded = true;
    if (!symbol) return module.default ?? module;
    return module[symbol] ?? (module.default ? module.default[symbol] : undefined);
  } catch (e) {
    state.record.targetLoaded = false;
    state.record.targetError = `${e.name}: ${e.message}`;
    throw e;
  }
}

/** ハーネスが作った攻撃入力。良性対照(Run C)では benign の値を返す。 */
export function payload() {
  state.record.payloadUsed = true;
  if (state.runKind === "C") return benign();
  return fillPort(state.cfg.payload);
}

/** 良性入力。 */
export function benign() {
  return fillPort(state.cfg.benign);
}

/** 呼び出しを記録しつつ実行する。Promise は await した結果を記録する。 */
export async function invoke(fn, ...args) {
  const name = (fn && (fn.name || fn.constructor?.name)) || short(fn);
  const shown = args.map(short).join(", ");
  try {
    let result = fn(...args);
    if (result && typeof result.then === "function") result = await result;
    recordInvoke(name, shown, short(result), null);
    return result;
  } catch (e) {
    recordInvoke(name, shown, null, `${e.name}: ${e.message}`);
    throw e;
  }
}

/** クラス別の初期状態。秘密値そのものは渡さない。 */
export function fixture() {
  if (state.fixtureValue === undefined) {
    if (state.kind === "path") state.fixtureValue = pathReal.join(state.fixtureDir, "root");
    else if (state.kind === "ssrf") state.fixtureValue = `http://127.0.0.1:${state.port}`;
    else state.fixtureValue = null;
  }
  return state.fixtureValue;
}

const harness = { target, payload, benign, invoke, fixture };
export default harness;

// --- シンクのフック ---

// 入力の痕跡があるか。無害化(Run N)はこれがある呼び出しだけに掛ける。
// 良性対照(Run C)では良性入力を探す。Run C の記録は「対象が入力をシンクまで運ぶ
// 経路が本当にあるか」を見るためのもので、攻撃入力の痕跡とは意味が違う。
function traceIn(text) {
  const s = String(text);
  if (state.kind === "ssrf") return s.includes(`:${state.port}`);
  if (state.runKind === "C") return s.includes(String(benign()));
  if (state.kind === "path") return s.includes(pathReal.basename(state.secretFile));
  return state.parts.some((part) => s.includes(part));
}

const blocked = () => state.runKind === "N";

// 引数の中から、痕跡探しに使える値だけを安全に集める。文字列・数値・Buffer と、
// その配列だけを見て、オブジェクトと関数は無視する。
//
// 素朴に String() を掛けてはいけない。Node の exec() は内部で execFile() を呼ぶが、
// そのとき渡すオプションはプロトタイプを持たない object なので、String() が
// 「TypeError: Cannot convert object to primitive value」で落ちる【実測: Node 24】。
// フックが落ちると対象の動作まで壊れ、再現するはずの候補が再現しなくなる。
function collectTraceable(value, out, depth) {
  if (out.length >= MAX_TRACE_PARTS) return out;
  if (typeof value === "string") out.push(value);
  else if (typeof value === "number" || typeof value === "bigint") out.push(String(value));
  else if (Buffer.isBuffer(value)) out.push(value.toString("utf-8"));
  else if (Array.isArray(value) && depth < MAX_TRACE_DEPTH) {
    for (const item of value) collectTraceable(item, out, depth + 1);
  }
  return out;
}

/** 痕跡の判定と記録。例外は外に出さない(対象の動作を壊さないため)。
 *  戻り値は「無害化のために本物のシンクを呼ばない」かどうか。 */
function sinkCheck(name, args, detail) {
  let traced = false;
  try {
    traced = Boolean(traceIn(collectTraceable(args, [], 0).join(" ")));
  } catch (e) {
    traced = false;     // 痕跡を見失う方が、対象を壊すよりまし
  }
  try {
    recordSink(name, traced, traced && blocked(), detail);
  } catch (e) {
    // 記録に失敗しても対象は動かし続ける
  }
  return traced && blocked();
}

function hookCmdi() {
  const cp = require("node:child_process");
  const real = {};
  for (const name of ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"]) {
    real[name] = cp[name];
  }
  const empty = () => Buffer.from("");
  const callbackOf = (rest) => rest.find((a) => typeof a === "function");

  cp.execSync = (cmd, ...rest) =>
    sinkCheck("child_process.execSync", [cmd, ...rest], cmd)
      ? empty()
      : real.execSync(cmd, ...rest);
  cp.exec = (cmd, ...rest) => {
    if (!sinkCheck("child_process.exec", [cmd, ...rest], cmd)) return real.exec(cmd, ...rest);
    const cb = callbackOf(rest);
    if (cb) process.nextTick(() => cb(null, "", ""));
    return real.exec("true");
  };
  cp.spawnSync = (file, ...rest) => {
    if (!sinkCheck("child_process.spawnSync", [file, ...rest], file)) {
      return real.spawnSync(file, ...rest);
    }
    return { status: 0, signal: null, stdout: empty(), stderr: empty(), output: [] };
  };
  // 本物のシンクを呼ばずに、同じ形のオブジェクトだけを返す
  cp.spawn = (file, ...rest) =>
    sinkCheck("child_process.spawn", [file, ...rest], file)
      ? real.spawn("true")
      : real.spawn(file, ...rest);
  for (const name of ["execFile", "execFileSync"]) {
    cp[name] = (file, ...rest) => {
      if (!sinkCheck(`child_process.${name}`, [file, ...rest], file)) {
        return real[name](file, ...rest);
      }
      const cb = callbackOf(rest);
      if (cb) process.nextTick(() => cb(null, "", ""));
      return name === "execFileSync" ? empty() : real.spawn("true");
    };
  }
}

function hookPath() {
  const fs = require("node:fs");
  const real = {};
  for (const name of ["readFile", "readFileSync", "createReadStream", "open", "openSync"]) {
    real[name] = fs[name];
  }
  const check = (p, name) => {
    const traced = traceIn(p);
    recordSink(`fs.${name}`, traced, traced && blocked(), p);
    return traced && blocked();
  };
  fs.readFileSync = (p, ...rest) =>
    check(p, "readFileSync") ? real.readFileSync("/dev/null", ...rest) : real.readFileSync(p, ...rest);
  fs.readFile = (p, ...rest) =>
    check(p, "readFile") ? real.readFile("/dev/null", ...rest) : real.readFile(p, ...rest);
  fs.createReadStream = (p, ...rest) =>
    check(p, "createReadStream")
      ? real.createReadStream("/dev/null", ...rest)
      : real.createReadStream(p, ...rest);
  fs.openSync = (p, ...rest) =>
    check(p, "openSync") ? real.openSync("/dev/null", "r") : real.openSync(p, ...rest);
  fs.open = (p, ...rest) =>
    check(p, "open") ? real.open("/dev/null", ...rest) : real.open(p, ...rest);
  if (fs.promises && fs.promises.readFile) {
    const realPromise = fs.promises.readFile;
    fs.promises.readFile = (p, ...rest) =>
      check(p, "promises.readFile")
        ? realPromise("/dev/null", ...rest)
        : realPromise(p, ...rest);
  }
}

function hookSsrf() {
  const net = require("node:net");
  const realConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function connect(...args) {
    const traced = traceIn(args.map((a) => JSON.stringify(a) ?? String(a)).join(" "));
    recordSink("net.Socket.connect", traced, traced && blocked(), short(args[0]));
    if (traced && blocked()) throw new Error("無害化のため接続しない");
    return realConnect.apply(this, args);
  };
  for (const name of ["http", "https"]) {
    const mod = require("node:" + name);
    for (const fn of ["request", "get"]) {
      const real = mod[fn];
      mod[fn] = (...args) => {
        const traced = traceIn(args.map((a) => short(a)).join(" "));
        recordSink(`${name}.${fn}`, traced, traced && blocked(), short(args[0]));
        if (traced && blocked()) throw new Error("無害化のため接続しない");
        return real(...args);
      };
    }
  }
  const realFetch = globalThis.fetch;
  if (realFetch) {
    globalThis.fetch = (...args) => {
      const traced = traceIn(args.map((a) => short(a)).join(" "));
      recordSink("fetch", traced, traced && blocked(), short(args[0]));
      if (traced && blocked()) return Promise.reject(new Error("無害化のため接続しない"));
      return realFetch(...args);
    };
  }
}

const HOOKS = { cmdi: hookCmdi, path: hookPath, ssrf: hookSsrf };

/** PoC より先に掛ける。codeinj は直接の eval を差し替えられないのでフックなし。 */
export function _installHooks() {
  const hook = HOOKS[state.kind];
  if (!hook) return false;
  hook();
  return true;
}

// --- Run S(自己診断) ---

export async function _selfTest() {
  if (state.kind === "cmdi" || state.kind === "codeinj") {
    fsReal.writeFileSync(pathReal.join(state.canaryDir, "c"), state.joined);
    return;
  }
  if (state.kind === "path") {
    process.stdout.write(fsReal.readFileSync(state.secretFile, "utf-8"));
    return;
  }
  if (state.kind === "ssrf") {
    const res = await fetch(`http://127.0.0.1:${state.port}/vv/${state.joined}`);
    await res.text();
    return;
  }
  throw new Error(`自己診断を持たないクラス: ${state.kind}`);
}

// --- 結果 ---

export function _writeResult(file, extra) {
  const r = state.record;
  const data = {
    run_kind: state.runKind,
    variant: state.cfg.variant ?? null,
    payload_used: r.payloadUsed,
    invokes: r.invokes,
    sink_calls: r.sinkCalls,
    // Run C では良性入力が、それ以外では攻撃入力がシンクに届いたことを表す
    sink_reached: r.sinkCalls.some((c) => c.input_in_args),
    target_loaded: r.targetLoaded,
    target_error: r.targetError,
    db_secret_blocked: 0,
    ...extra,
  };
  try {
    fsReal.writeFileSync(file, JSON.stringify(data));
  } catch (e) {
    process.stderr.write(`result を書けない: ${e.message}\n`);
  }
}
