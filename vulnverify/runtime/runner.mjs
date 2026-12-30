// 隔離の中で最初に動く信頼側のコード(JavaScript)。
//
// 順序が要点:
// 1. 設定を読んでハーネスを初期化し、設定ファイルを消す(PoC に成功条件を見せない)
// 2. SSRF の待ち受けを立てる(ペイロードの宛先が決まる)
// 3. シンクのフックを PoC より先に掛ける
// 4. PoC を読み込んで実行する(異常終了しても result は残す)
//
// 起動: node runner.mjs <設定ファイル>
import fs from "node:fs";
import http from "node:http";
import process from "node:process";

const LISTENER_GRACE_MS = 400; // PoC 終了後、遅れて届く要求を待つ猶予

function load(file) {
  const cfg = JSON.parse(fs.readFileSync(file, "utf-8"));
  fs.unlinkSync(file); // PoC が読めないように、実行の前に消す
  return cfg;
}

/** loopback の待ち受け。攻撃用のパスと良性用のパスを分けて数える。 */
async function listen(nonce) {
  const hits = { attack: 0, benign: 0, other: 0 };
  const paths = [];
  const attackPath = `/vv/${nonce}`;
  const server = http.createServer((req, res) => {
    if (req.url === attackPath) hits.attack += 1;
    else if (req.url.startsWith("/vv/benign")) hits.benign += 1;
    else hits.other += 1;
    if (paths.length < 50) paths.push(req.url);
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("vulnverify\n");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { port: server.address().port, hits, paths, server };
}

async function main() {
  const cfg = load(process.argv[2]);
  const harness = await import("./harness.mjs");

  let listener = null;
  if (cfg.kind === "ssrf") {
    listener = await listen(cfg.nonce_parts.join(""));
    cfg.ssrf_port = listener.port;
  }
  harness._init(cfg);
  const hooks = harness._installHooks();

  let error = null;
  try {
    if (cfg.run_kind === "S") await harness._selfTest();
    else await import(cfg.poc_path);
  } catch (e) {
    error = { type: e?.name ?? "Error", message: String(e?.message ?? e) };
    process.stderr.write(`${error.type}: ${error.message}\n${e?.stack ?? ""}\n`);
  }
  if (listener) {
    await new Promise((resolve) => setTimeout(resolve, LISTENER_GRACE_MS));
    listener.server.close();
  }
  harness._writeResult(cfg.result_path, {
    error,
    hooks,
    listener: listener
      ? { port: listener.port, hits: listener.hits, paths: listener.paths }
      : null,
  });
  process.exit(error ? 1 : 0);
}

await main();
