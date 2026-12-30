# SPDX-License-Identifier: Apache-2.0
"""Use a separate Rust grammar to verify recorded spans and census direct branches."""
from collections import Counter, defaultdict
from pathlib import Path
import re
import sys
import tree_sitter
import tree_sitter_rust
from oracle import read, save, require

PARSER=tree_sitter.Parser(tree_sitter.Language(tree_sitter_rust.language()))


def shape(node):
    """Group Rust Boolean operators independently of syn's visitor."""
    if node.type=='parenthesized_expression':
        return shape(node.named_children[0])
    if node.type=='unary_expression' and node.children[0].type=='!':
        return '!'+shape(node.named_children[-1])
    if node.type=='binary_expression':
        op=node.child_by_field_name('operator').type
        if op in ('&&','||'):
            return op[0]+shape(node.child_by_field_name('left'))+shape(node.child_by_field_name('right'))
    return 'x'


def excludes(node):
    """Identify explicit test gates without using the inventory's exclusion ranges."""
    item=node.prev_named_sibling
    while item and item.type in ('attribute_item','line_comment','block_comment'):
        if item.type=='attribute_item':
            attr=re.sub(r'\s+','',item.text.decode())
            if attr=='#[test]' or attr=='#[cfg(test)]' or (
                attr.startswith('#[cfg(all(') and re.search(r'[(,]test[,)]',attr)):
                return True
        item=item.prev_named_sibling
    return False


def inspect(src,sites,out):
    """Check every reported span and identify direct if/while conditions omitted by the probe."""
    files=defaultdict(list)
    for row in sites:
        files[row['file']].append(row)
    errors=[]
    omitted=[]
    data=[]
    for file,rows in sorted(files.items()):
        source=(src/file).read_bytes()
        root=PARSER.parse(source).root_node
        stack=[root]
        while stack:
            n=stack.pop()
            stack.extend(c for c in n.children if c.has_error)
            if n.is_error or n.is_missing:
                # Preserve recovery diagnostics even when outside the measured expressions.
                errors.append([file,n.start_point.row+1,n.type,n.start_byte,n.end_byte])
                require(not any(int(r['start'])<=n.end_byte and n.start_byte<int(r['end'])
                                for r in rows),('parse recovery touches site',errors[-1]))
        known=set()
        for r in rows:
            span=(int(r['start']),int(r['end']))
            n=root.descendant_for_byte_range(*span)
            require((n.start_byte,n.end_byte)==span,(r['id'],file,n.type))
            if r['kind']!='pattern':
                require(shape(n)==r['shape'],('structure',r['id'],shape(n),r['shape']))
            known.add(span)
        stack=[root]
        counts=Counter()
        while stack:
            n=stack.pop()
            if n.type in ('function_item','mod_item','impl_item','trait_item') and excludes(n):
                continue
            stack.extend(reversed(n.named_children))
            if n.type=='macro_invocation':
                counts['macro']+=1
            if n.type not in ('if_expression','while_expression'):
                continue
            cond=n.child_by_field_name('condition')
            if (cond.start_byte,cond.end_byte) in known:
                counts['mapped']+=1
            else:
                counts['outside']+=1
                omitted.append([file,cond.start_point.row+1,n.type,cond.start_byte,cond.end_byte])
        data.append([file,len(known),counts['mapped'],counts['outside'],counts['macro']])
    save(out/'parse-recovery.csv','file line kind start end',errors)
    save(out/'syntax.csv','file spans direct_mapped direct_outside macro_invocations',data)
    save(out/'outside.csv','file line kind start end',omitted)
    print('Syntax census',len(files),[sum(r[i] for r in data) for i in range(1,5)])


if __name__=='__main__':
    inspect(Path(sys.argv[1]),read(Path(sys.argv[2])),Path(sys.argv[3]))
