from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

Runtime = Literal["python", "typescript"]


@dataclass(frozen=True, slots=True)
class SourceSymbol:
    name: str
    qualified_name: str
    path: Path
    line: int
    end_line: int
    runtime: Runtime
    parameter_types: tuple[str, ...]
    return_type: str | None
    hazards: tuple[str, ...]
    source_lines: int

    @property
    def ffi_payload_weight(self) -> float:
        weight = 0.0
        for annotation in self.parameter_types:
            if annotation.startswith("list[") or annotation.endswith("[]"):
                weight += 4.0
            elif annotation in {"str", "string"}:
                weight += 2.0
            else:
                weight += 1.0
        return max(weight, 1.0)


_PY_HAZARDS: dict[type[ast.AST], str] = {
    ast.AsyncFunctionDef: "async-function",
    ast.Await: "await",
    ast.Yield: "generator",
    ast.YieldFrom: "generator",
    ast.Global: "global-mutation",
    ast.Nonlocal: "nonlocal-mutation",
    ast.With: "context-manager",
    ast.Try: "exception-control-flow",
    ast.Lambda: "dynamic-lambda",
}


def _annotation(node: ast.expr | None) -> str | None:
    if node is None:
        return None
    try:
        return ast.unparse(node)
    except (AttributeError, ValueError):
        return None


def _python_symbols(path: Path) -> list[SourceSymbol]:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    results: list[SourceSymbol] = []

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.scope: list[str] = []

        def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            hazards: set[str] = set()
            for child in ast.walk(node):
                for node_type, label in _PY_HAZARDS.items():
                    if isinstance(child, node_type):
                        hazards.add(label)
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Name)
                    and child.func.id in {"eval", "exec", "compile", "open", "__import__"}
                ):
                    hazards.add(f"dynamic-or-io:{child.func.id}")
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and child.func.attr in {"send", "request", "connect", "execute", "commit"}
                ):
                    hazards.add(f"side-effect:{child.func.attr}")
            qualified = ".".join((*self.scope, node.name))
            parameters = tuple(
                _annotation(argument.annotation) or "unknown"
                for argument in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
            )
            end_line = getattr(node, "end_lineno", node.lineno)
            results.append(
                SourceSymbol(
                    node.name,
                    qualified,
                    path,
                    node.lineno,
                    end_line,
                    "python",
                    parameters,
                    _annotation(node.returns),
                    tuple(sorted(hazards)),
                    end_line - node.lineno + 1,
                )
            )
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._function(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._function(node)

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

    Visitor().visit(tree)
    return results


_TS_FUNCTION = re.compile(
    r"(?m)^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*"
    r"\(([^)]*)\)\s*(?::\s*([^\s{]+(?:\s*\[\])?))?\s*\{"
)
_TS_ARROW = re.compile(
    r"(?m)^(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*="
    r"\s*(?:async\s+)?\(([^)]*)\)\s*(?::\s*([^=]+?))?\s*=>\s*\{"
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
            continue
        if char in {'"', "'", "`"}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(text) - 1


def _ts_parameter_types(parameters: str) -> tuple[str, ...]:
    if not parameters.strip():
        return ()
    result: list[str] = []
    for parameter in parameters.split(","):
        _, separator, annotation = parameter.partition(":")
        result.append(annotation.strip() if separator else "unknown")
    return tuple(result)


def _typescript_symbols(path: Path) -> list[SourceSymbol]:
    text = path.read_text(encoding="utf-8")
    results: list[SourceSymbol] = []
    matches = sorted(
        [*_TS_FUNCTION.finditer(text), *_TS_ARROW.finditer(text)], key=lambda item: item.start()
    )
    for match in matches:
        brace = text.find("{", match.start(), match.end())
        end = _matching_brace(text, brace)
        body = text[brace : end + 1]
        hazards: set[str] = set()
        for pattern, label in (
            (r"\b(eval|Function)\s*\(", "dynamic-evaluation"),
            (r"\b(fetch|XMLHttpRequest|WebSocket)\b", "network-io"),
            (r"\b(fs\.|process\.|Deno\.)", "host-io"),
            (r"\bawait\b", "await"),
            (r"\byield\b", "generator"),
        ):
            if re.search(pattern, body):
                hazards.add(label)
        line = text.count("\n", 0, match.start()) + 1
        end_line = text.count("\n", 0, end) + 1
        results.append(
            SourceSymbol(
                match.group(1),
                match.group(1),
                path,
                line,
                end_line,
                "typescript",
                _ts_parameter_types(match.group(2)),
                match.group(3).strip() if match.group(3) else None,
                tuple(sorted(hazards)),
                end_line - line + 1,
            )
        )
    return results


def discover_symbols(path: Path, runtime: Runtime | None = None) -> list[SourceSymbol]:
    selected = runtime
    if selected is None:
        selected = "python" if path.suffix == ".py" else "typescript"
    if selected == "python":
        return _python_symbols(path)
    return _typescript_symbols(path)


def find_symbol(path: Path, symbol: str, runtime: Runtime) -> SourceSymbol:
    matches = [
        item
        for item in discover_symbols(path, runtime)
        if item.qualified_name == symbol or item.name == symbol
    ]
    if not matches:
        raise ValueError(f"symbol '{symbol}' not found in {path}")
    if len(matches) > 1:
        exact = [item for item in matches if item.qualified_name == symbol]
        if len(exact) != 1:
            raise ValueError(f"symbol '{symbol}' is ambiguous in {path}; use its qualified name")
        return exact[0]
    return matches[0]
