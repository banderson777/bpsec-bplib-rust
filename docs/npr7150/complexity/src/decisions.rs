// SPDX-License-Identifier: Apache-2.0
//! Annotate a private copy only. Leave skipped operands unevaluated.
use super::Scan;
use proc_macro2::Span;
use std::{collections::BTreeMap, fs, path::Path};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
    *,
};

#[derive(Default)]
struct Plan {
    sites: Vec<(String, Span, String)>,
    // At a shared boundary inner suffixes close first, outer prefixes open first.
    edits: BTreeMap<usize, (String, String)>,
    tests: Vec<(usize, usize)>,
    base: usize,
}
impl Plan {
    fn wrap(&mut self, s: Span, before: String, after: String) {
        let r = s.byte_range();
        self.edits.entry(r.start).or_default().1.push_str(&before);
        self.edits.entry(r.end).or_default().0.insert_str(0, &after);
    }
    fn decision(&mut self, kind: &str, e: &Expr) {
        let mut leaves = vec![];
        let mut shape = String::new();
        if !tree(e, &mut leaves, &mut shape) {
            // Pattern bindings have to stay in their original scope.
            self.sites.push(("pattern".into(), e.span(), "-".into()));
            visit::visit_expr(self, e);
            return;
        }
        assert!(leaves.len() <= 31);
        let id = self.base + self.sites.len();
        self.sites.push((kind.into(), e.span(), shape));
        self.wrap(
            e.span(),
            format!("({{let mut __bits{id}=0u64; let __result{id}:bool="),
            format!(";crate::__decision_log::save({id},__bits{id},__result{id});__result{id}}})"),
        );
        for (i, leaf) in leaves.into_iter().enumerate() {
            self.wrap(
                leaf.span(),
                "({let __value:bool=".into(),
                format!(";__bits{id}|=(1+__value as u64)<<{};__value}})", 2 * i),
            );
            visit::visit_expr(self, leaf);
        }
    }
}
fn tree<'a>(e: &'a Expr, leaves: &mut Vec<&'a Expr>, shape: &mut String) -> bool {
    match e {
        Expr::Paren(p) => tree(&p.expr, leaves, shape),
        Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
            shape.push(if matches!(b.op, BinOp::And(_)) {
                '&'
            } else {
                '|'
            });
            tree(&b.left, leaves, shape) && tree(&b.right, leaves, shape)
        }
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
            shape.push('!');
            tree(&u.expr, leaves, shape)
        }
        Expr::Let(_) => false,
        _ => {
            leaves.push(e);
            shape.push('x');
            true
        }
    }
}
impl<'ast> Visit<'ast> for Plan {
    fn visit_expr(&mut self, e: &'ast Expr) {
        let line = e.span().start().line;
        if self.tests.iter().any(|&(a, b)| a <= line && line <= b) {
            return;
        }
        match e {
            Expr::If(s) => {
                self.decision("if", &s.cond);
                self.visit_block(&s.then_branch);
                if let Some((_, other)) = &s.else_branch {
                    self.visit_expr(other)
                }
            }
            Expr::While(s) => {
                self.decision("while", &s.cond);
                self.visit_block(&s.body)
            }
            Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
                self.decision("logic", e)
            }
            Expr::Binary(b)
                if matches!(
                    b.op,
                    BinOp::Eq(_)
                        | BinOp::Ne(_)
                        | BinOp::Lt(_)
                        | BinOp::Le(_)
                        | BinOp::Gt(_)
                        | BinOp::Ge(_)
                ) =>
            {
                self.decision("comparison", e)
            }
            Expr::Const(_) => (),
            _ => visit::visit_expr(self, e),
        }
    }
    fn visit_arm(&mut self, arm: &'ast Arm) {
        if let Some((_, e)) = &arm.guard {
            self.decision("guard", e)
        }
        self.visit_expr(&arm.body)
    }
    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        if f.sig.constness.is_none() {
            self.visit_block(&f.block)
        }
    }
    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        if f.sig.constness.is_none() {
            self.visit_block(&f.block)
        }
    }
    fn visit_item_const(&mut self, _: &ItemConst) {}
    fn visit_item_static(&mut self, _: &ItemStatic) {}
}

pub fn run(paths: impl Iterator<Item = String>) {
    assert!(
        Path::new(".probe-copy").is_file(),
        "requires disposable source copy"
    );
    println!("id,file,line,column,start,end,kind,shape");
    let mut base = 0;
    for path in paths {
        assert!(!path.contains([',', '"', '\n']));
        let mut text = fs::read_to_string(&path).unwrap();
        let file = syn::parse_file(&text).unwrap();
        let mut scan = Scan::default();
        scan.visit_file(&file);
        let tests = scan
            .rows
            .into_iter()
            .filter(|r| r.3 == "<test>")
            .map(|r| (r.0, r.2))
            .collect();
        let mut plan = Plan {
            base,
            tests,
            ..Default::default()
        };
        plan.visit_file(&file);
        for (kind, span, shape) in plan.sites {
            let pos = span.start();
            let range = span.byte_range();
            println!(
                "{base},{path},{},{},{},{},{kind},{shape}",
                pos.line,
                pos.column + 1,
                range.start,
                range.end
            );
            base += 1;
        }
        for (offset, (suffix, prefix)) in plan.edits.into_iter().rev() {
            text.insert_str(offset, &format!("{suffix}{prefix}"));
        }
        if path.ends_with("/lib.rs")
            || path.starts_with("src/bin/")
            || Path::new(&path).parent() == Some(Path::new("examples"))
        {
            text.push_str(include_str!("runtime.in"));
        }
        fs::write(path, text).unwrap();
    }
}

#[test]
fn nested_and_short_circuit() {
    let mut p = Plan::default();
    p.visit_file(
        &syn::parse_quote! {fn f(){if a && !(b || c) {while ok() {}} if let Some(v)=val{} }},
    );
    assert_eq!(
        p.sites.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(),
        ["&x!|xx", "x", "-"]
    );
}
