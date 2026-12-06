from __future__ import annotations

import re
from pathlib import Path

from oxidelift.codegen import Argument, GeneratedFunction, parse_type, safe_identifier
from oxidelift.errors import UnsupportedSourceError

_FUNCTION = re.compile(
    r"(?:export\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*:\s*([^\s{]+(?:\s*\[\])?)\s*\{",
    re.MULTILINE,
)


def _matching_brace(text: str, start: int) -> int:
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in {'"', "'", "`"}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    raise UnsupportedSourceError("unclosed TypeScript function body")


def _number_literal(match: re.Match[str]) -> str:
    value = match.group(0)
    return value if "." in value or "e" in value.lower() else f"{value}.0"


def _expression(value: str) -> str:
    value = value.strip()
    forbidden = re.search(r"\b(await|yield|new|this|eval|fetch|require|import)\b|\?\.|=>", value)
    if forbidden:
        raise UnsupportedSourceError(
            f"unsupported TypeScript expression token: {forbidden.group(0)}"
        )
    if re.search(r"[^A-Za-z0-9_.$+\-*/%<>=!&|()[\], \"']", value):
        raise UnsupportedSourceError("TypeScript expression contains unsupported syntax")
    value = value.replace("===", "==").replace("!==", "!=")
    value = re.sub(r"Math\.abs\(([^()]+)\)", r"(\1).abs()", value)
    value = re.sub(
        r"Math\.round\(([^()]+)\)", r"crate::oxidelift_runtime::js_round(\1)", value
    )
    value = re.sub(r"([A-Za-z_$][\w$]*)\.length\b", r"(\1.len() as f64)", value)
    value = re.sub(
        r"(?<![A-Za-z_$])(?:\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![A-Za-z_$])",
        _number_literal,
        value,
    )
    return value


def translate_typescript(path: Path, symbol: str) -> GeneratedFunction:
    text = path.read_text(encoding="utf-8")
    matches = [match for match in _FUNCTION.finditer(text) if match.group(1) == symbol]
    if len(matches) != 1:
        raise UnsupportedSourceError(
            f"expected exactly one typed function declaration named '{symbol}'", path=str(path)
        )
    match = matches[0]
    brace = text.find("{", match.start(), match.end())
    end = _matching_brace(text, brace)
    body = text[brace + 1 : end]
    arguments: list[Argument] = []
    if match.group(2).strip():
        for raw in match.group(2).split(","):
            name, separator, annotation = raw.partition(":")
            if not separator or not re.fullmatch(r"[A-Za-z_$][\w$]*", name.strip()):
                raise UnsupportedSourceError(
                    "all TypeScript parameters require simple names and types"
                )
            arguments.append(Argument(name.strip(), parse_type(annotation.strip(), "typescript")))
    return_type = parse_type(match.group(3).strip(), "typescript")
    statements = [statement.strip() for statement in body.split(";") if statement.strip()]
    mutable_names = {
        augmented.group(1)
        for statement in statements
        if (
            augmented := re.fullmatch(
                r"([A-Za-z_$][\w$]*)\s*[+\-*/]=\s*(.+)", statement, re.DOTALL
            )
        )
    }
    rust_lines: list[str] = []
    for statement in statements:
        if statement.startswith("return "):
            rust_lines.append(f"    return {_expression(statement[7:])};")
            continue
        assignment = re.fullmatch(
            r"(?:const|let)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*([^=]+))?\s*=\s*(.+)",
            statement,
            re.DOTALL,
        )
        if assignment:
            name, annotation, expression = assignment.groups()
            if assignment.group(0).startswith("const ") and name in mutable_names:
                raise UnsupportedSourceError(f"cannot assign to TypeScript const '{name}'")
            mutable = "mut " if name in mutable_names else ""
            rust_type = (
                f": {parse_type(annotation.strip(), 'typescript').rust}" if annotation else ""
            )
            rust_lines.append(f"    let {mutable}{name}{rust_type} = {_expression(expression)};")
            continue
        augmented = re.fullmatch(
            r"([A-Za-z_$][\w$]*)\s*([+\-*/])=\s*(.+)", statement, re.DOTALL
        )
        if augmented:
            rust_lines.append(
                f"    {augmented.group(1)} {augmented.group(2)}= "
                f"{_expression(augmented.group(3))};"
            )
            continue
        raise UnsupportedSourceError(
            "Phase 1 TypeScript functions support local assignments and a return expression; "
            f"unsupported statement: {statement[:80]}",
            path=str(path),
        )
    if not rust_lines or not any(line.lstrip().startswith("return ") for line in rust_lines):
        raise UnsupportedSourceError("TypeScript target requires an explicit return statement")
    if statements[-1].startswith("return "):
        rust_lines[-1] = rust_lines[-1].replace("return ", "", 1).removesuffix(";")
    rust_name = safe_identifier(symbol)
    rust_arguments = ", ".join(
        f"{'mut ' if arg.name in mutable_names else ''}{arg.name}: {arg.type_spec.rust}"
        for arg in arguments
    )
    rust_function = (
        f"pub fn {rust_name}_core({rust_arguments}) -> {return_type.rust} {{\n"
        + "\n".join(rust_lines)
        + "\n}"
    )
    return GeneratedFunction(
        symbol,
        rust_name,
        f"oxidelift_{rust_name}",
        "typescript",
        tuple(arguments),
        return_type,
        rust_function,
    )
