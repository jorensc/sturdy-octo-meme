import argparse
import ast
import builtins
import re
import string
import sys
from collections import defaultdict
from pathlib import Path


ALPHABET = string.digits + string.ascii_lowercase + string.ascii_uppercase
LOWER_CIPHER = "oaxsgfhkwuecvdrltjzpqibnym"
UPPER_CIPHER = "QBYZTFMJSAEOUHIGWNLDRPKVCX"
DIGIT_CIPHER = "8264107935"

SAFE_LITERALS = frozenset({
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    "utf-8", "utf8", "UTF-8", "UTF8", "ascii", "latin-1", "iso-8859-1",
    "r", "rb", "rt", "r+", "rb+", "w", "wb", "wt", "w+", "wb+",
    "a", "ab", "at", "a+", "ab+",
    "Windows", "Linux", "Darwin",
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
    "blake2b", "blake2s",
    "http", "https", "ftp",
    "Referer", "User-Agent", "Cookie", "Content-Type", "Host",
    "uid", "street",
})

CATEGORY_NAMES = (
    "pathtraver", "xpathi", "weakrand", "hash", "securecookie", "xss",
    "sqli", "cmdi", "codeinj", "deserialization", "xxe", "trustbound",
    "ldapi", "redirect",
)

BENCHMARK_PATH_RE = re.compile(r"/benchmark/", re.IGNORECASE)
BENCHMARK_ID_RE = re.compile(r"BenchmarkTest\d+", re.IGNORECASE)
CATEGORY_PATH_RE = re.compile(
    r"(?:^|/)(?:" + "|".join(map(re.escape, CATEGORY_NAMES)) + r")-\d+(?:/|$)"
)
ROUTE_VALUE_RE = re.compile(r"^/route_\d+$")
TEMPLATE_VALUE_RE = re.compile(r"^tpl_\d+$")
HTML_TAG_RE = re.compile(r"^<[^<>]*>$")
HTML_ENTITY_RE = re.compile(r"^&[A-Za-z]+;$")
RESOURCE_PATH_RE = re.compile(
    r"^[A-Za-z0-9_./~-]+\.(?:xml|txt|html?|json|ya?ml|db|sqlite3?|csv|log|ini|cfg)$"
)
PERCENT_FORMAT_RE = re.compile(
    r"%(?:\([^)]*\))?[#0\- +]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlL]?[diouxXeEfFgGcrsa%]"
)
TOKEN_RE = re.compile(
    r"(?P<pct>" + PERCENT_FORMAT_RE.pattern + r")|(?P<word>[A-Za-z0-9]+)"
)


def _base62(number, width):
    if number < 0:
        return None
    chars = []
    while number:
        number, rem = divmod(number, len(ALPHABET))
        chars.append(ALPHABET[rem])
    if len(chars) > width:
        return None
    return "".join(reversed(chars)).rjust(width, ALPHABET[0])


def _collect_used_names(tree):
    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.arg):
            used.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            used.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            used.add(node.name)
        elif isinstance(node, ast.alias):
            used.add(node.asname or node.name.split(".")[0])
        elif isinstance(node, ast.MatchAs) and node.name:
            used.add(node.name)
    return used


def _bound_names(tree):
    bound = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.MatchAs) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name != "*":
                    bound.add(alias.asname or alias.name.split(".")[0])
    return bound


class NameAllocator:
    def __init__(self, used):
        self.used = set(used)
        self.counters = defaultdict(int)

    def fresh(self, prefix):
        while True:
            self.counters[prefix] += 1
            candidate = f"{prefix}_{self.counters[prefix]}"
            if candidate not in self.used:
                self.used.add(candidate)
                return candidate


class GlobalFunctionAllocator:
    def __init__(self):
        self.counter = 0

    def fresh(self, used):
        while True:
            self.counter += 1
            candidate = f"func_{self.counter}"
            if candidate not in used:
                used.add(candidate)
                return candidate


class DocstringStripper(ast.NodeTransformer):
    def visit_Expr(self, node):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return None
        return self.generic_visit(node)


class RouteAndTemplateRewriter(ast.NodeTransformer):
    def __init__(self, route_counter, template_counter):
        self._route_counter = route_counter
        self._template_counter = template_counter
        self.routes = {}
        self.templates = {}

    def visit_FunctionDef(self, node):
        for decorator in node.decorator_list:
            if (
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr == "route"
                and decorator.args
                and isinstance(decorator.args[0], ast.Constant)
                and isinstance(decorator.args[0].value, str)
            ):
                original = decorator.args[0].value
                if original not in self.routes:
                    self._route_counter[0] += 1
                    self.routes[original] = f"/route_{self._route_counter[0]}"
                decorator.args[0].value = self.routes[original]
        return self.generic_visit(node)

    def visit_Call(self, node):
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "render_template"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            original = node.args[0].value
            if original not in self.templates:
                self._template_counter[0] += 1
                self.templates[original] = f"tpl_{self._template_counter[0]}"
            node.args[0].value = self.templates[original]
        return self.generic_visit(node)


class ImportAliaser:
    def __init__(self, allocator):
        self._allocator = allocator
        self.from_names = {}
        self.simple_names = {}
        self.alias_names = set()
        self.protected_import_names = set()

    def apply(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    if alias.asname is None and "." in alias.name:
                        self.protected_import_names.add(alias.name.split(".")[0])
                        continue
                    bound = alias.asname or alias.name
                    new_name = self.simple_names.get(bound)
                    if new_name is None:
                        new_name = self._allocator.fresh("mod")
                        self.simple_names[bound] = new_name
                        self.alias_names.add(new_name)
                    alias.asname = new_name
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    bound = alias.asname or alias.name
                    new_name = self.from_names.get(bound)
                    if new_name is None:
                        new_name = self._allocator.fresh("mod")
                        self.from_names[bound] = new_name
                        self.alias_names.add(new_name)
                    alias.asname = new_name
        ast.fix_missing_locations(tree)


class NameRenamer(ast.NodeTransformer):
    def __init__(self, allocator, function_map, import_names, protected):
        self._allocator = allocator
        self._function_map = function_map
        self._import_names = import_names
        self._protected = protected
        self.var_map = {}

    def _rename(self, name):
        if name in self._function_map:
            return self._function_map[name]
        if name in self._import_names:
            return self._import_names[name]
        if name in self._protected or name in self.var_map:
            return self.var_map.get(name, name)
        generated = self._allocator.fresh("var")
        self.var_map[name] = generated
        return generated

    def visit_Name(self, node):
        node.id = self._rename(node.id)
        return node

    def visit_arg(self, node):
        node.arg = self._rename(node.arg)
        return node

    def visit_FunctionDef(self, node):
        node.name = self._function_map.get(node.name, node.name)
        return self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.name:
            node.name = self._rename(node.name)
        return self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            node.name = self._rename(node.name)
        return self.generic_visit(node)


class StringTokenGenerator:
    def __init__(self):
        self._cipher = {
            **dict(zip(string.ascii_lowercase, LOWER_CIPHER)),
            **dict(zip(string.ascii_uppercase, UPPER_CIPHER)),
            **dict(zip(string.digits, DIGIT_CIPHER)),
        }
        self._word_codes = {}
        self._next_code = defaultdict(int)

    def _cipher_word(self, word):
        return "".join(self._cipher[ch] for ch in word)

    def _code_word(self, word):
        if word in self._word_codes:
            return self._word_codes[word]
        length = len(word)
        if length <= 3:
            code = self._cipher_word(word)
        else:
            prefix = "m" if length == 4 else "msg"
            encoded = _base62(self._next_code[length], length - len(prefix))
            if encoded is None:
                code = self._cipher_word(word)
            else:
                self._next_code[length] += 1
                code = prefix + encoded
        self._word_codes[word] = code
        return code

    def encode(self, value):
        if self._is_preserved(value):
            return value
        pieces = []
        last = 0
        for match in TOKEN_RE.finditer(value):
            pieces.append(value[last:match.start()])
            if match.group("pct"):
                pieces.append(match.group("pct"))
            else:
                word = match.group("word")
                pieces.append(word if word.isdigit() else self._code_word(word))
            last = match.end()
        pieces.append(value[last:])
        return "".join(pieces)

    @staticmethod
    def _is_preserved(value):
        if value in SAFE_LITERALS or value == "":
            return True
        if ROUTE_VALUE_RE.fullmatch(value) or TEMPLATE_VALUE_RE.fullmatch(value):
            return True
        if BENCHMARK_ID_RE.search(value) or BENCHMARK_PATH_RE.search(value) or CATEGORY_PATH_RE.search(value):
            return False
        if not any(ch.isalnum() for ch in value) or value.isdigit():
            return True
        if HTML_TAG_RE.fullmatch(value) or HTML_ENTITY_RE.fullmatch(value):
            return True
        if RESOURCE_PATH_RE.fullmatch(value):
            return True
        if not any(ch.isspace() for ch in value):
            if "://" in value or "/" in value or "\\" in value:
                return True
            if value.startswith(("ou=", "cn=", "dc=", "(")) and "=" in value:
                return True
        return False


class StringLiteralObfuscator(ast.NodeTransformer):
    def __init__(self, generator):
        self._generator = generator

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            node.value = self._generator.encode(node.value)
        return node


class DatasetObfuscator:
    def __init__(self):
        self.string_generator = StringTokenGenerator()
        self.function_allocator = GlobalFunctionAllocator()
        self.route_counter = [0]
        self.template_counter = [0]

    def obfuscate(self, source_code):
        tree = ast.parse(source_code)
        tree = DocstringStripper().visit(tree)
        ast.fix_missing_locations(tree)

        route_rewriter = RouteAndTemplateRewriter(self.route_counter, self.template_counter)
        tree = route_rewriter.visit(tree)
        ast.fix_missing_locations(tree)

        used_names = _collect_used_names(tree)
        allocator = NameAllocator(used_names)
        import_aliaser = ImportAliaser(allocator)
        import_aliaser.apply(tree)
        ast.fix_missing_locations(tree)

        function_map = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                if node.name == "init" or node.name in function_map:
                    continue
                function_map[node.name] = self.function_allocator.fresh(used_names)

        protected = (
            set(dir(builtins))
            - _bound_names(tree)
        ) | import_aliaser.alias_names | import_aliaser.protected_import_names | {"init", "self", "cls"}
        used_names.update(function_map.values())
        import_names = {**import_aliaser.simple_names, **import_aliaser.from_names}
        tree = NameRenamer(allocator, function_map, import_names, protected).visit(tree)
        ast.fix_missing_locations(tree)

        tree = StringLiteralObfuscator(self.string_generator).visit(tree)
        ast.fix_missing_locations(tree)
        return ast.unparse(tree) + "\n"


def main():
    base_dir = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Obfuscate OWASP BenchmarkPython samples.")
    parser.add_argument("-i", "--input", type=Path, default=base_dir / "data" / "original")
    parser.add_argument("-o", "--output", type=Path, default=base_dir / "data" / "obfuscated")
    args = parser.parse_args()

    if not args.input.is_dir():
        print(f"error: input directory not found: {args.input}", file=sys.stderr)
        return 2
    sources = sorted(args.input.glob("*.py"))
    if not sources:
        print(f"error: no .py files found in {args.input}", file=sys.stderr)
        return 2

    args.output.mkdir(parents=True, exist_ok=True)
    obfuscator = DatasetObfuscator()
    for path in sources:
        output = obfuscator.obfuscate(path.read_text(encoding="utf-8"))
        (args.output / path.name).write_text(output, encoding="utf-8")
    print(f"Wrote {len(sources)} files to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
