from __future__ import annotations

import ast
from pathlib import Path

from oxidelift.codegen import Argument, GeneratedFunction, TypeSpec, parse_type, safe_identifier
from oxidelift.errors import UnsupportedSourceError

_BIN_OPS: dict[type[ast.operator], str] = {
    ast.Add: "+",
    ast.Sub: "-",
    ast.Mult: "*",
    ast.Div: "/",
    ast.FloorDiv: "/",
    ast.Mod: "%",
}
_COMPARE_OPS: dict[type[ast.cmpop], str] = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
}


class PythonTranslator:
    def __init__(self, function: ast.FunctionDef, path: Path) -> None:
        self.function = function
        self.path = path
        self.variables: dict[str, TypeSpec] = {}
        self.mutated = {
            node.target.id
            for node in ast.walk(function)
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
        }
        self.mutated.update(
            node.value.func.value.id
            for node in ast.walk(function)
            if isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "append"
            and isinstance(node.value.func.value, ast.Name)
        )

    def fail(self, node: ast.AST, message: str) -> UnsupportedSourceError:
        return UnsupportedSourceError(
            message,
            path=str(self.path),
            line=getattr(node, "lineno", self.function.lineno),
            column=getattr(node, "col_offset", 0),
        )

    def expression(self, node: ast.expr) -> str:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return f"{node.value!r}.to_owned()".replace("'", '"')
            if node.value is True:
                return "true"
            if node.value is False:
                return "false"
            if isinstance(node.value, int | float):
                return repr(node.value)
            raise self.fail(
                node, "only string, boolean, integer, and float constants are supported"
            )
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.BinOp):
            operator = _BIN_OPS.get(type(node.op))
            if operator is None:
                raise self.fail(node, f"unsupported binary operator: {type(node.op).__name__}")
            if isinstance(node.op, ast.FloorDiv):
                return f"({self.expression(node.left)}).div_euclid({self.expression(node.right)})"
            return f"({self.expression(node.left)} {operator} {self.expression(node.right)})"
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                return f"(!{self.expression(node.operand)})"
            if isinstance(node.op, ast.USub):
                return f"(-{self.expression(node.operand)})"
            if isinstance(node.op, ast.UAdd):
                return f"({self.expression(node.operand)})"
            raise self.fail(node, "unsupported unary operator")
        if isinstance(node, ast.BoolOp):
            operator = " && " if isinstance(node.op, ast.And) else " || "
            return "(" + operator.join(self.expression(value) for value in node.values) + ")"
        if isinstance(node, ast.Compare):
            expressions: list[str] = []
            left = node.left
            for operator_node, right in zip(node.ops, node.comparators, strict=True):
                operator = _COMPARE_OPS.get(type(operator_node))
                if operator is None:
                    raise self.fail(
                        node, "only scalar equality and ordering comparisons are supported"
                    )
                expressions.append(f"({self.expression(left)} {operator} {self.expression(right)})")
                left = right
            return "(" + " && ".join(expressions) + ")"
        if isinstance(node, ast.IfExp):
            return (
                f"(if {self.expression(node.test)} {{ {self.expression(node.body)} }} "
                f"else {{ {self.expression(node.orelse)} }})"
            )
        if isinstance(node, ast.List):
            return "vec![" + ", ".join(self.expression(item) for item in node.elts) + "]"
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
            return f"{self.expression(node.value)}[({self.expression(node.slice)}) as usize]"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            name = node.func.id
            arguments = [self.expression(argument) for argument in node.args]
            if node.keywords:
                raise self.fail(
                    node, "keyword arguments are not supported inside compiled functions"
                )
            if name == "abs" and len(arguments) == 1:
                return f"({arguments[0]}).abs()"
            if name == "len" and len(arguments) == 1:
                return f"(({arguments[0]}).len() as i64)"
            if name == "sum" and len(arguments) == 1:
                return f"({arguments[0]}).iter().cloned().sum()"
            if name in {"min", "max"} and len(arguments) == 2:
                return f"({arguments[0]}).{name}({arguments[1]})"
            if name == "round" and len(arguments) == 1:
                return f"({arguments[0]}).round()"
            if name == "int" and len(arguments) == 1:
                return f"(({arguments[0]}) as i64)"
            if name == "float" and len(arguments) == 1:
                return f"(({arguments[0]}) as f64)"
            if name == "bool" and len(arguments) == 1:
                return f"(({arguments[0]}) != 0)"
            raise self.fail(node, f"unsupported function call: {name}")
        raise self.fail(node, f"unsupported expression: {type(node).__name__}")

    @staticmethod
    def statement_expression(expression: str) -> str:
        while expression.startswith("(") and expression.endswith(")"):
            depth = 0
            encloses_all = True
            quote: str | None = None
            escaped = False
            for index, character in enumerate(expression):
                if quote is not None:
                    if escaped:
                        escaped = False
                    elif character == "\\":
                        escaped = True
                    elif character == quote:
                        quote = None
                elif character in {"'", '"'}:
                    quote = character
                elif character == "(":
                    depth += 1
                elif character == ")":
                    depth -= 1
                    if depth == 0 and index != len(expression) - 1:
                        encloses_all = False
                        break
            if not encloses_all:
                break
            expression = expression[1:-1]
        return expression

    def statements(self, nodes: list[ast.stmt], indent: int = 1) -> list[str]:
        prefix = "    " * indent
        output: list[str] = []
        for node in nodes:
            if isinstance(node, ast.Return):
                if node.value is None:
                    raise self.fail(node, "bare return is unsupported")
                output.append(
                    f"{prefix}return {self.statement_expression(self.expression(node.value))};"
                )
            elif isinstance(node, ast.Assign):
                if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                    raise self.fail(node, "assignments require one local name")
                name = node.targets[0].id
                mutable = "mut " if name in self.mutated else ""
                expression = self.statement_expression(self.expression(node.value))
                output.append(f"{prefix}let {mutable}{name} = {expression};")
            elif isinstance(node, ast.AnnAssign):
                if not isinstance(node.target, ast.Name) or node.value is None:
                    raise self.fail(node, "annotated assignment requires a local name and value")
                type_spec = parse_type(ast.unparse(node.annotation), "python")
                self.variables[node.target.id] = type_spec
                mutable = "mut " if node.target.id in self.mutated else ""
                expression = self.statement_expression(self.expression(node.value))
                output.append(
                    f"{prefix}let {mutable}{node.target.id}: {type_spec.rust} = {expression};"
                )
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                operator = _BIN_OPS.get(type(node.op))
                if operator not in {"+", "-", "*", "/", "%"}:
                    raise self.fail(node, "unsupported augmented assignment")
                expression = self.statement_expression(self.expression(node.value))
                output.append(f"{prefix}{node.target.id} {operator}= {expression};")
            elif isinstance(node, ast.If):
                condition = self.statement_expression(self.expression(node.test))
                output.append(f"{prefix}if {condition} {{")
                output.extend(self.statements(node.body, indent + 1))
                if node.orelse:
                    output.append(f"{prefix}}} else {{")
                    output.extend(self.statements(node.orelse, indent + 1))
                output.append(f"{prefix}}}")
            elif isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                target = node.target.id
                if (
                    isinstance(node.iter, ast.Call)
                    and isinstance(node.iter.func, ast.Name)
                    and node.iter.func.id == "range"
                ):
                    arguments = [self.expression(argument) for argument in node.iter.args]
                    if len(arguments) == 1:
                        iterator = f"0..{arguments[0]}"
                    elif len(arguments) == 2:
                        iterator = f"{arguments[0]}..{arguments[1]}"
                    elif (
                        len(arguments) == 3
                        and isinstance(node.iter.args[2], ast.Constant)
                        and isinstance(node.iter.args[2].value, int)
                        and node.iter.args[2].value > 0
                    ):
                        iterator = (
                            f"({arguments[0]}..{arguments[1]}).step_by({arguments[2]} as usize)"
                        )
                    else:
                        raise self.fail(
                            node, "range supports one or two arguments, or a positive constant step"
                        )
                elif isinstance(node.iter, ast.Name):
                    iterator = node.iter.id
                else:
                    raise self.fail(node, "for loops support range(...) or a local list")
                output.append(f"{prefix}for {target} in {iterator} {{")
                output.extend(self.statements(node.body, indent + 1))
                output.append(f"{prefix}}}")
            elif (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "append"
                and len(node.value.args) == 1
            ):
                output.append(
                    f"{prefix}{self.expression(node.value.func.value)}.push({self.expression(node.value.args[0])});"
                )
            elif isinstance(node, ast.Pass):
                continue
            else:
                raise self.fail(node, f"unsupported statement: {type(node).__name__}")
        return output


def translate_python(path: Path, symbol: str) -> GeneratedFunction:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == symbol.rsplit(".", 1)[-1]
    ]
    if len(matches) != 1:
        raise UnsupportedSourceError(
            f"expected exactly one synchronous function named '{symbol}'", path=str(path)
        )
    function = matches[0]
    if (
        function.decorator_list
        or function.args.vararg
        or function.args.kwarg
        or function.args.defaults
        or function.args.kw_defaults
    ):
        raise UnsupportedSourceError(
            "decorators, variadic arguments, and defaults are outside the Phase 1 compiler subset",
            path=str(path),
            line=function.lineno,
        )
    raw_arguments = (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)
    arguments = tuple(
        Argument(
            argument.arg,
            parse_type(ast.unparse(argument.annotation) if argument.annotation else None, "python"),
        )
        for argument in raw_arguments
    )
    return_type = parse_type(ast.unparse(function.returns) if function.returns else None, "python")
    translator = PythonTranslator(function, path)
    translator.variables.update({argument.name: argument.type_spec for argument in arguments})
    rust_name = safe_identifier(function.name)
    rust_arguments = ", ".join(
        f"{'mut ' if arg.name in translator.mutated else ''}{arg.name}: {arg.type_spec.rust}"
        for arg in arguments
    )
    body_lines = translator.statements(function.body)
    if function.body and isinstance(function.body[-1], ast.Return):
        body_lines[-1] = body_lines[-1].replace("return ", "", 1).removesuffix(";")
    body = "\n".join(body_lines)
    rust_function = f'''pub fn {rust_name}_core({rust_arguments}) -> {return_type.rust} {{
{body}
}}'''
    return GeneratedFunction(
        function.name,
        rust_name,
        f"oxidelift_{rust_name}",
        "python",
        arguments,
        return_type,
        rust_function,
    )
