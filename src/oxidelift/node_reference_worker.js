"use strict";

const fs = require("fs");
const readline = require("readline");
const vm = require("vm");

function matchingBrace(text, start) {
  let depth = 0;
  let quote = null;
  let escaped = false;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === "`") quote = char;
    else if (char === "{") depth += 1;
    else if (char === "}") {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  throw new Error("unclosed TypeScript function body");
}

function loadFunction(path, symbol) {
  const source = fs.readFileSync(path, "utf8");
  const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(?:export\\s+)?function\\s+${escaped}\\s*\\(([^)]*)\\)\\s*:\\s*[^\\s{]+(?:\\s*\\[\\])?\\s*\\{`, "m");
  const match = pattern.exec(source);
  if (!match) throw new Error(`typed function '${symbol}' was not found`);
  const brace = source.indexOf("{", match.index + match[0].length - 1);
  const end = matchingBrace(source, brace);
  const rawParameters = match[1];
  const parameters = rawParameters.trim() === "" ? [] : rawParameters.split(",").map((entry) => {
    const name = entry.split(":", 1)[0].trim();
    if (!/^[A-Za-z_$][\w$]*$/.test(name)) throw new Error("unsupported parameter syntax");
    return name;
  });
  let body = source.slice(brace + 1, end);
  body = body.replace(/\b(const|let)\s+([A-Za-z_$][\w$]*)\s*:\s*[^=;]+=/g, "$1 $2 =");
  const script = new vm.Script(`(function(${parameters.join(",")}) { "use strict"; ${body}\n})`, {
    filename: path,
    timeout: 1000,
  });
  const context = vm.createContext(Object.freeze({ Math, JSON }));
  return { fn: script.runInContext(context, { timeout: 1000 }), parameters };
}

function execute(reference, input) {
  const started = process.hrtime.bigint();
  try {
    if (input === null || Array.isArray(input) || typeof input !== "object") throw new TypeError("case must be an object");
    const args = Array.isArray(input.args) ? input.args.slice() : [];
    const kwargs = input.kwargs && typeof input.kwargs === "object" && !Array.isArray(input.kwargs) ? input.kwargs : {};
    reference.parameters.forEach((name, index) => {
      if (Object.prototype.hasOwnProperty.call(kwargs, name)) {
        if (index < args.length) throw new TypeError(`argument '${name}' was supplied twice`);
        args[index] = kwargs[name];
      }
    });
    const value = reference.fn(...args);
    JSON.stringify(value);
    return { ok: true, value, elapsed_ns: Number(process.hrtime.bigint() - started) };
  } catch (error) {
    return {
      ok: false,
      exception: { type: error && error.name ? error.name : "Error", message: String(error && error.message ? error.message : error) },
      elapsed_ns: Number(process.hrtime.bigint() - started),
    };
  }
}

if (process.argv.length !== 4) {
  console.error("usage: node_reference_worker.js SOURCE SYMBOL");
  process.exit(64);
}

let reference;
try {
  reference = loadFunction(process.argv[2], process.argv[3]);
} catch (error) {
  console.error(error.stack || String(error));
  process.exit(65);
}

const input = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
input.on("line", (line) => {
  let result;
  try {
    result = execute(reference, JSON.parse(line));
  } catch (error) {
    result = { ok: false, exception: { type: "OxideLiftProtocolError", message: String(error.message || error) }, elapsed_ns: 0 };
  }
  process.stdout.write(`${JSON.stringify(result)}\n`);
});
