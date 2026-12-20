import argparse
import ast
import io
import sys
import tokenize
from pathlib import Path


def newline_of(line):
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    if line.endswith("\r"):
        return "\r"
    return ""


def strip_comments(source):
    comments = {}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            comments[token.start[0]] = token.start[1]

    output = []
    for lineno, line in enumerate(source.splitlines(keepends=True), start=1):
        column = comments.get(lineno)
        if column is None:
            output.append(line)
        elif line[:column].strip():
            output.append(line[:column].rstrip() + newline_of(line))
        else:
            output.append(newline_of(line))
    return "".join(output)


def find_docstrings(tree):
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.append((first, node))
    return found


def strip_docstrings(source):
    tree = ast.parse(source)
    docstrings = find_docstrings(tree)
    if not docstrings:
        return source

    starts = []
    offset = 0
    for line in source.splitlines(keepends=True):
        starts.append(offset)
        offset += len(line)

    lines = source.splitlines(keepends=True)
    replacements = []
    for node, parent in docstrings:
        start = starts[node.lineno - 1] + node.col_offset
        end = starts[node.end_lineno - 1] + node.end_col_offset
        first_line = lines[node.lineno - 1]
        last_line = lines[node.end_lineno - 1]
        prefix = first_line[: node.col_offset]
        suffix = last_line[node.end_col_offset :]
        standalone = not prefix.strip() and not suffix.strip()
        line_count = node.end_lineno - node.lineno + 1
        newline = newline_of(first_line) or "\n"

        if standalone:
            if isinstance(parent, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and len(parent.body) == 1:
                replacement = prefix + "pass" + newline + newline * (line_count - 1)
            else:
                replacement = newline * line_count
        else:
            replacement = "pass"
        replacements.append((start, end, replacement))

    for start, end, replacement in sorted(replacements, reverse=True):
        source = source[:start] + replacement + source[end:]
    return source


def main():
    base_dir = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Remove comments and docstrings from Python samples.")
    parser.add_argument("-i", "--input", type=Path, default=base_dir / "data" / "original")
    parser.add_argument("-o", "--output", type=Path, default=base_dir / "data" / "comments_removed")
    args = parser.parse_args()

    if not args.input.is_dir():
        print(f"error: input directory not found: {args.input}", file=sys.stderr)
        return 2
    sources = sorted(args.input.glob("*.py"))
    if not sources:
        print(f"error: no .py files found in {args.input}", file=sys.stderr)
        return 2

    args.output.mkdir(parents=True, exist_ok=True)
    for path in sources:
        source = path.read_text(encoding="utf-8")
        output = strip_docstrings(strip_comments(source))
        (args.output / path.name).write_text(output, encoding="utf-8")
    print(f"Wrote {len(sources)} files to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
