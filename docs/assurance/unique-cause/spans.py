# SPDX-License-Identifier: Apache-2.0
"""Regenerate the operand coordinates for the pinned short-circuit population."""
from pathlib import Path
import sys

from prepare import inventory, raw_sources, require, write, HERE

sys.path.insert(0,str(HERE.parent/'flight-mcdc'))
from syntax import PARSER


def split(node):
    """Locate predicate inputs before Boolean negation, retaining opaque leaves."""
    if node.type=='parenthesized_expression':
        return split(node.named_children[0])
    if node.type=='unary_expression' and node.children[0].type=='!':
        shape,leaves=split(node.named_children[-1])
        return '!'+shape,leaves
    if node.type=='binary_expression':
        op=node.child_by_field_name('operator').type
        if op in ('&&','||'):
            a,x=split(node.child_by_field_name('left'))
            b,y=split(node.child_by_field_name('right'))
            return op[0]+a+b,x+y
    return 'x',[(node.start_byte,node.end_byte)]


def extract(output):
    """Refuse any difference in expression boundaries, grouping or operand order."""
    roots={}
    rows=[]
    raw=raw_sources()
    for k,r in inventory().items():
        file=r['file']
        if file not in roots:
            roots[file]=PARSER.parse(raw[file]).root_node
        a,b=int(r['start']),int(r['end'])
        node=roots[file].descendant_for_byte_range(a,b)
        shape,parts=split(node)
        require((node.start_byte,node.end_byte,shape)==(a,b,r['shape']),k)
        for n,(start,end) in enumerate(parts,1):
            rows.append((k,n,start,end))
    write(output,'site operand start end',rows)


if __name__=='__main__':
    extract(Path(sys.argv[1]))
