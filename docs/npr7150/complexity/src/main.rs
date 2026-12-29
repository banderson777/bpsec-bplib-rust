// SPDX-License-Identifier: Apache-2.0
//! Syntactic risk screen. Do not infer safety classification from the score.
use std::{env, fs};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
    *,
};

#[derive(Default)]
struct Scan {
    rows: Vec<(usize, usize, usize, String, usize, usize)>,
    decisions: usize,
    macros: usize,
}

impl Scan {
    fn test_cfg(meta: &Meta) -> bool {
        meta.path().is_ident("test")
            || (matches!(meta,Meta::List(list) if list.path.is_ident("all"))
                && meta
                    .require_list()
                    .unwrap()
                    .parse_args_with(punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)
                    .is_ok_and(|entries| entries.iter().any(Self::test_cfg)))
    }
    fn excluded(&mut self, attrs: &[Attribute], span: proc_macro2::Span) -> bool {
        // Exact cfg(test), conjunctive test gates and tests. Retain conditional code unless explicitly test-only.
        let test = attrs.iter().any(|a| {
            a.path().is_ident("test")
                || (a.path().is_ident("cfg")
                    && a.parse_args::<Meta>().is_ok_and(|m| Self::test_cfg(&m)))
        });
        if test {
            self.record(span, "<test>".into(), 0, 0);
        }
        test
    }
    fn record(&mut self, span: proc_macro2::Span, name: String, score: usize, macros: usize) {
        self.rows.push((
            span.start().line,
            span.start().column + 1,
            span.end().line,
            name,
            score,
            macros,
        ));
    }
    fn score(&mut self, span: proc_macro2::Span, name: String, f: impl FnOnce(&mut Self)) {
        let parent = (self.decisions, self.macros);
        (self.decisions, self.macros) = (0, 0);
        f(self);
        self.record(span, name, 1 + self.decisions, self.macros);
        (self.decisions, self.macros) = parent;
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        if !self.excluded(&m.attrs, m.span()) {
            visit::visit_item_mod(self, m);
        }
    }
    fn visit_item_impl(&mut self, m: &'ast ItemImpl) {
        if !self.excluded(&m.attrs, m.span()) {
            visit::visit_item_impl(self, m);
        }
    }
    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        if !self.excluded(&f.attrs, f.span()) {
            self.score(f.span(), f.sig.ident.to_string(), |s| {
                s.visit_block(&f.block)
            });
        }
    }
    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        if !self.excluded(&f.attrs, f.span()) {
            self.score(f.span(), f.sig.ident.to_string(), |s| {
                s.visit_block(&f.block)
            });
        }
    }
    fn visit_trait_item_fn(&mut self, f: &'ast TraitItemFn) {
        if let Some(body) = &f.default {
            self.score(f.span(), f.sig.ident.to_string(), |s| s.visit_block(body));
        }
    }
    fn visit_expr_closure(&mut self, e: &'ast ExprClosure) {
        self.score(e.span(), "<closure>".into(), |s| s.visit_expr(&e.body));
    }
    fn visit_expr(&mut self, e: &'ast Expr) {
        self.decisions += match e {
            Expr::If(_) | Expr::While(_) | Expr::ForLoop(_) | Expr::Try(_) => 1,
            Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => 1,
            Expr::Match(m) => {
                m.arms.len().saturating_sub(1) + m.arms.iter().filter(|a| a.guard.is_some()).count()
            }
            _ => 0,
        };
        visit::visit_expr(self, e)
    }
    fn visit_local(&mut self, local: &'ast Local) {
        self.decisions += usize::from(local.init.as_ref().is_some_and(|i| i.diverge.is_some()));
        visit::visit_local(self, local)
    }
    fn visit_macro(&mut self, _: &'ast Macro) {
        self.macros += 1;
    }
}

mod decisions;

fn main() {
    if env::args().nth(1).as_deref() == Some("--probe") {
        return decisions::run(env::args().skip(2));
    }
    println!("file,start,column,end,symbol,score,macros");
    for path in env::args().skip(1) {
        assert!(!path.contains([',', '"', '\n']));
        let mut scan = Scan::default();
        scan.visit_file(&syn::parse_file(&fs::read_to_string(&path).unwrap()).expect(&path));
        scan.rows.sort();
        for (line, col, end, name, score, macros) in scan.rows {
            println!("{path},{line},{col},{end},{name},{score},{macros}");
        }
    }
}

#[test]
fn counts() {
    let file = syn::parse_file(
        r#"
        fn outer() { if a && b || c { step()?; } let Some(x)=x else {return};
            let f=|| if ok {1} else {0}; log!(if opaque {}); }
        impl T { fn method() { match x { 0 if y => (),1=>(),_=>() } } }
        trait T { fn default() {for i in v {while x {}}} }
        #[cfg(all(test,feature="tcpcl"))] mod tests {fn skip() {}}
        #[test] fn also_skip() {}
    "#,
    )
    .unwrap();
    let mut scan = Scan::default();
    scan.visit_file(&file);
    let rows: Vec<_> = scan.rows.iter().map(|r| (r.3.as_str(), r.4, r.5)).collect();
    assert_eq!(
        rows,
        [
            ("<closure>", 2, 0),
            ("outer", 6, 1),
            ("method", 4, 0),
            ("default", 3, 0),
            ("<test>", 0, 0),
            ("<test>", 0, 0)
        ]
    );
}
