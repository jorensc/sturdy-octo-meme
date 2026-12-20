import ast
import io
import re
import tokenize
from pathlib import Path


FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPES = (ast.Module, ast.ClassDef, *FUNCTIONS)
BENCHMARK_MARKER = re.compile(
    r"BenchmarkTest|/benchmark/|(?:^|[/\"'])(?:"
    r"pathtraver|xpathi|weakrand|hash|securecookie|xss|sqli|cmdi|codeinj|"
    r"deserialization|xxe|trustbound|ldapi|redirect"
    r")-\d+(?=[/\"']|$)",
    re.IGNORECASE,
)


def docstring_scopes(tree):
    return [
        node for node in ast.walk(tree)
        if isinstance(node, SCOPES) and ast.get_docstring(node, clean=False) is not None
    ]


def read_clean(path):
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    compile(tree, str(path), "exec")
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    if docstring_scopes(tree) or any(token.type == tokenize.COMMENT for token in tokens):
        raise ValueError(f"{path}: comments or docstrings remain")
    return text, tree


def validate_sample(original, redacted, obfuscated):
    original_tree = ast.parse(original.read_text(encoding="utf-8"), filename=str(original))
    for node in docstring_scopes(original_tree):
        del node.body[0]

    _, redacted_tree = read_clean(redacted)
    if ast.dump(original_tree) != ast.dump(redacted_tree):
        raise ValueError(f"{redacted}: code differs from the original beyond docstrings")

    text, obfuscated_tree = read_clean(obfuscated)
    if BENCHMARK_MARKER.search(text):
        raise ValueError(f"{obfuscated}: benchmark ID or labelled path remains")
    for node in ast.walk(original_tree):
        if isinstance(node, FUNCTIONS) and node.name != "init":
            if re.search(rf"\b{re.escape(node.name)}\b", text):
                raise ValueError(f"{obfuscated}: original function name remains")
    init_count = sum(
        isinstance(node, ast.FunctionDef) and node.name == "init"
        for node in ast.walk(obfuscated_tree)
    )
    if init_count != 1:
        raise ValueError(f"{obfuscated}: expected exactly one init()")


def main():
    data = Path(__file__).resolve().parents[1] / "data"
    originals = sorted((data / "original").glob("*.py"))
    if len(originals) != 200:
        raise ValueError(f"Expected 200 original samples, found {len(originals)}")

    names = {path.name for path in originals}
    redacted = data / "comments_removed"
    obfuscated = data / "obfuscated"
    for folder in (redacted, obfuscated):
        if not folder.is_dir():
            raise ValueError(f"Missing {folder}; generate both datasets first")
        if {path.name for path in folder.glob("*.py")} != names:
            raise ValueError(f"{folder}: sample filenames do not match data/original/")

    for path in originals:
        validate_sample(path, redacted / path.name, obfuscated / path.name)
    print("Validation passed: 200 redacted and 200 obfuscated files.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, SyntaxError, ValueError, tokenize.TokenError) as error:
        raise SystemExit(f"Validation failed: {error}") from None
