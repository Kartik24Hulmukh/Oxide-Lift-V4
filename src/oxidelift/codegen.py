from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from oxidelift.errors import UnsupportedSourceError

Runtime = Literal["python", "typescript"]

# PyO3 < 0.29.0 is affected by RUSTSEC-2026-0176 (GHSA-36hh-v3qg-5jq4) and
# RUSTSEC-2026-0177 (GHSA-chgr-c6px-7xpp). Earlier floors also covered
# RUSTSEC-2025-0020 (fixed in 0.24.1).
# Generated crates must never request a release below the patched floor.
PYO3_VERSION = "0.29"
PYO3_MINIMUM_PATCHED = (0, 29, 0)


@dataclass(frozen=True, slots=True)
class TypeSpec:
    source: str
    rust: str


@dataclass(frozen=True, slots=True)
class Argument:
    name: str
    type_spec: TypeSpec


@dataclass(frozen=True, slots=True)
class GeneratedFunction:
    source_name: str
    rust_name: str
    module_name: str
    runtime: Runtime
    arguments: tuple[Argument, ...]
    return_type: TypeSpec
    rust_function: str


def safe_identifier(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", value)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_").lower()
    if not cleaned:
        raise UnsupportedSourceError("symbol has no usable identifier", symbol=value)
    if cleaned[0].isdigit():
        cleaned = f"fn_{cleaned}"
    return cleaned


def parse_type(annotation: str | None, runtime: Runtime) -> TypeSpec:
    if annotation is None:
        raise UnsupportedSourceError("all arguments and returns require explicit types")
    compact = re.sub(r"\s+", "", annotation).replace("typing.", "")
    if runtime == "python":
        aliases = {
            "int": "i64",
            "float": "f64",
            "bool": "bool",
            "str": "String",
            "list[int]": "Vec<i64>",
            "List[int]": "Vec<i64>",
            "list[float]": "Vec<f64>",
            "List[float]": "Vec<f64>",
            "list[bool]": "Vec<bool>",
            "List[bool]": "Vec<bool>",
            "list[str]": "Vec<String>",
            "List[str]": "Vec<String>",
        }
    else:
        aliases = {
            "number": "f64",
            "boolean": "bool",
            "string": "String",
            "number[]": "Vec<f64>",
            "Array<number>": "Vec<f64>",
            "boolean[]": "Vec<bool>",
            "Array<boolean>": "Vec<bool>",
            "string[]": "Vec<String>",
            "Array<string>": "Vec<String>",
        }
    rust = aliases.get(compact)
    if rust is None:
        raise UnsupportedSourceError(
            f"unsupported {runtime} type annotation: {annotation}", annotation=annotation
        )
    return TypeSpec(annotation, rust)


def extension_source(function: GeneratedFunction) -> str:
    args = ", ".join(f"{arg.name}: {arg.type_spec.rust}" for arg in function.arguments)
    names = ", ".join(arg.name for arg in function.arguments)
    if function.runtime == "python":
        wrapper = f'''#[cfg(feature = "python-extension")]
use pyo3::types::PyModuleMethods;

#[cfg(feature = "python-extension")]
#[pyo3::pyfunction(name = "{function.source_name}")]
fn {function.rust_name}_python({args}) -> {function.return_type.rust} {{
    {function.rust_name}_core({names})
}}

#[cfg(feature = "python-extension")]
#[pyo3::pymodule]
fn {function.module_name}(module: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {{
    module.add_function(pyo3::wrap_pyfunction!({function.rust_name}_python, module)?)?;
    Ok(())
}}
'''
    else:
        wrapper = ""
    support = ""
    if function.runtime == "typescript":
        support = """pub(crate) mod oxidelift_runtime {
pub fn js_round(value: f64) -> f64 {
    let floor = value.floor();
    let fraction = value - floor;
    let rounded = if fraction >= 0.5 { floor + 1.0 } else { floor };
    if rounded == 0.0 && value.is_sign_negative() {
        -0.0
    } else {
        rounded
    }
}
}
"""
    return f'''#![forbid(unsafe_code)]

{support}
{function.rust_function}

{wrapper}'''


def napi_extension_toml(function: GeneratedFunction, crate_name: str) -> str:
    extension_name = f"oxidelift_{function.rust_name}_napi"
    return f'''[package]
name = "{extension_name}"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
crate-type = ["cdylib"]

[dependencies]
{crate_name} = {{ path = ".." }}
napi = {{ version = "3", default-features = false, features = ["napi8"] }}
napi-derive = "3"
'''


def napi_extension_source(function: GeneratedFunction, crate_name: str) -> str:
    args = ", ".join(f"{arg.name}: {arg.type_spec.rust}" for arg in function.arguments)
    names = ", ".join(arg.name for arg in function.arguments)
    return f'''use napi_derive::napi;

#[napi(js_name = "{function.source_name}")]
pub fn {function.rust_name}_javascript({args}) -> {function.return_type.rust} {{
    {crate_name}::{function.rust_name}_core({names})
}}
'''


def runner_source(function: GeneratedFunction, crate_name: str) -> str:
    conversions = []
    for index, argument in enumerate(function.arguments):
        conversions.append(
            f'''        let {argument.name}: {argument.type_spec.rust} = serde_json::from_value(
            take_argument(&args, &kwargs, {index}, "{argument.name}")?
        ).map_err(|error| format!("invalid argument {argument.name}: {{error}}"))?;'''
        )
    names = ", ".join(argument.name for argument in function.arguments)
    return f'''#![forbid(unsafe_code)]

use serde_json::{{json, Map, Value}};
use std::io::{{self, BufRead, Write}};
use std::time::Instant;

fn take_argument(
    args: &[Value],
    kwargs: &Map<String, Value>,
    index: usize,
    name: &str,
) -> Result<Value, String> {{
    match (args.get(index), kwargs.get(name)) {{
        (Some(_), Some(_)) => Err(format!("argument '{{name}}' was supplied twice")),
        (Some(value), None) | (None, Some(value)) => Ok(value.clone()),
        (None, None) => Err(format!("missing argument '{{name}}'")),
    }}
}}

fn execute(input: Value) -> Value {{
    let started = Instant::now();
    let result = (|| -> Result<Value, String> {{
        let object = input.as_object().ok_or_else(|| "case must be an object".to_owned())?;
        let args = object.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
        let kwargs = object.get("kwargs").and_then(Value::as_object).cloned().unwrap_or_default();
{chr(10).join(conversions)}
        let output = {crate_name}::{function.rust_name}_core({names});
        serde_json::to_value(output)
            .map_err(|error| format!("output serialization failed: {{error}}"))
    }})();
    let elapsed_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    match result {{
        Ok(value) => json!({{"ok": true, "value": value, "elapsed_ns": elapsed_ns}}),
        Err(message) => json!({{
            "ok": false,
            "exception": {{"type": "OxideLiftInputError", "message": message}},
            "elapsed_ns": elapsed_ns
        }}),
    }}
}}

fn main() {{
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {{
        let response = match line {{
            Ok(text) => match serde_json::from_str::<Value>(&text) {{
                Ok(value) => execute(value),
                Err(error) => json!({{"ok": false, "exception": {{
                    "type": "OxideLiftProtocolError", "message": error.to_string()
                }}, "elapsed_ns": 0}}),
            }},
            Err(error) => json!({{"ok": false, "exception": {{
                "type": "OxideLiftProtocolError", "message": error.to_string()
            }}, "elapsed_ns": 0}}),
        }};
        if serde_json::to_writer(&mut stdout, &response).is_err() {{
            std::process::exit(70);
        }}
        if writeln!(&mut stdout).is_err() || stdout.flush().is_err() {{
            std::process::exit(70);
        }}
    }}
}}
'''


def cargo_toml(function: GeneratedFunction, crate_name: str) -> str:
    extension_feature = "python-extension" if function.runtime == "python" else "napi-extension"
    if function.runtime == "python":
        dependencies = (
            f'pyo3 = {{ version = "{PYO3_VERSION}", optional = true, '
            'features = ["extension-module"] }'
        )
    else:
        dependencies = ""
    feature_deps = '["dep:pyo3"]' if function.runtime == "python" else "[]"
    crate_types = '["cdylib", "rlib"]' if function.runtime == "python" else '["rlib"]'
    return f'''[package]
name = "{crate_name}"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
name = "{crate_name}"
crate-type = {crate_types}

[[bin]]
name = "oxidelift-runner"
path = "src/bin/runner.rs"

[features]
default = []
{extension_feature} = {feature_deps}

[dependencies]
serde_json = "1.0"
{dependencies}

[profile.release]
lto = "thin"
codegen-units = 1
panic = "abort"
strip = "symbols"
'''
