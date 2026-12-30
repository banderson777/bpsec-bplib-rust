# SPDX-License-Identifier: Apache-2.0
"""Flag missing introductory comments in tracked C and Rust code in the selected repositories."""
from collections import Counter
from pathlib import Path
import subprocess
import sys

from tree_sitter import Language, Parser
import tree_sitter_rust
import tree_sitter_c

PARSERS = {ext: Parser(Language(module.language())) for ext, module in
           [(".rs", tree_sitter_rust), (".c", tree_sitter_c)]}
ITEMS = {"function_item", "function_signature_item", "function_definition",
         "struct_item", "enum_item", "trait_item", "type_definition", "union_item", "declaration"}


def entries(node):
    """Resolve definition names including pointer-returning C functions and Rust methods."""
    if node.type in ITEMS:
        name = node.child_by_field_name("name")
        if name is None and node.type in {"function_definition", "type_definition", "declaration"}:
            name = node.child_by_field_name("declarator")
            if node.type == "declaration" and (not name or name.type != "function_declarator"):
                return
            while name and name.child_by_field_name("declarator"):
                name = name.child_by_field_name("declarator")
        # The C grammar can interpret a conditional spanning #if arms as a function.
        # Function-pointer variables are not callable definitions.
        if name and name.text not in {b"if", b"enum"} and not name.text.startswith(b"(*"):
            yield node, name.text.decode()
    for child in node.named_children:
        yield from entries(child)


def check(path, counts):
    """Look before leading Rust attributes and ignore declarations embedded in one line."""
    data = path.read_bytes()
    tree = PARSERS[".rs" if path.suffix == ".rs" else ".c"].parse(data)
    for item, name in entries(tree.root_node):
        node = item
        while node.prev_named_sibling and node.prev_named_sibling.type in ("attribute_item", "preproc_call"):
            node = node.prev_named_sibling
        prefix = data[:node.start_byte]
        if prefix.rsplit(b"\n", 1)[-1].strip():
            counts["inline"] += 1
            continue
        counts["checked"] += 1
        if b"#[test]" in data[node.start_byte:item.start_byte]:
            counts["tests"] += 1
        preceding = prefix.rstrip()
        if preceding.endswith(b"*/") or preceding.rsplit(b"\n", 1)[-1].lstrip().startswith(b"//"):
            continue
        print(f"{path}:{node.start_point.row+1} {name}")
        counts["missing"] += 1


def audit(repo):
    """Exclude historical evidence files and nested repositories unless selected separately."""
    counts = Counter()
    files = subprocess.check_output(["git", "ls-files", "-z", "*.rs", "*.c", "*.h", "*.inc"], cwd=repo)
    for name in files.decode().split("\0"):
        if name and not name.startswith("docs/"):
            check(repo / name, counts)
    if not counts["checked"]:
        raise ValueError(f"No C or Rust definitions found in {repo}")
    print(repo, dict(counts))
    return counts["missing"]


if __name__ == "__main__":
    sys.exit(int(bool(sum(audit(Path(arg)) for arg in sys.argv[1:] or ["."]))))
