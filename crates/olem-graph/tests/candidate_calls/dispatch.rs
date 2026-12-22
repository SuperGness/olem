use super::*;

fn check(python: bool, cases: &[(&str, bool)]) {
    let ws = tempfile::tempdir().unwrap();
    let (definition, src, client, import) = if python {
        (
            "api.py",
            "def shared(x): return x + 1\ndef other(x): return x - 1\n",
            "user.py",
            "import api\nfrom api import shared, other\n",
        )
    } else {
        (
            "api.ts",
            "export function shared(x){return x + 1} export function other(x){return x - 1}",
            "user.ts",
            "import * as api from './api'; import {shared, other} from './api';\n",
        )
    };
    for (body, expected) in cases {
        let source = format!("{import}{body}\n");
        let edges =
            resolve_candidate_calls(ws.path(), &[(definition, src), (client, &source)], &[])
                .unwrap()
                .edges;
        let calls: Vec<_> = edges.iter().map(|edge| edge.to_symbol.as_str()).collect();
        let want: &[&str] = if *expected { &["shared"] } else { &[] };
        assert_eq!(calls, want, "{body}");
    }
}

#[test]
fn folds_only_static_member_names_and_convergent_branches() {
    check(
        true,
        &[
            ("getattr(api, 'sha' + 'red')(1)", true),
            ("getattr(api, 'sha' 'red')(1)", true),
            (
                "prefix='sh'\nkey = prefix + ('ared' if ok else 'ar'+'ed')\ngetattr(api,key)(1)",
                true,
            ),
            ("fn = shared if enabled else shared\nfn(2)", true),
            ("getattr(api, 'shared' if ok else 'other')(1)", false),
            (
                "def call(prefix): return getattr(api, prefix+'red')(1)",
                false,
            ),
            (
                "prefix='sha'\nprefix='oth'\ngetattr(api,prefix+'red')(1)",
                false,
            ),
            ("fn = shared if ok else other\nfn(2)", false),
            ("getattr(api,'sha'+'red')", false),
        ],
    );
    check(
        false,
        &[
            ("const prefix = 'sha'; api[prefix + 'red'](2);", true),
            ("api[flag?'shared':'sha'+'red'](2);", true),
            ("const fn = flag ? shared : shared; fn(2);", true),
            ("let key='sha'; key='oth'; api[key+'red'](2)", false),
            ("api[flag?'shared':'other'](2)", false),
            ("api[key+'red'](2)", false),
            ("const fn = flag ? shared : other; fn(2);", false),
            ("const key = 'sha'+'red'; const fn = api[key];", false),
        ],
    );
}

#[test]
fn copied_methods_can_be_called_without_exposing_the_table() {
    check(
        true,
        &[
            ("ops = {'a':shared}\nrun=ops['a']\nrun(1)", true),
            (
                "ops = {'a':shared}\nops['a']=other\nrun=ops['a']\nrun(1)",
                false,
            ),
            ("ops = {'a':shared}\nrun=ops['a']\nrun=other\nrun(1)", false),
            ("ops = {'a':shared}\nrun=ops['a']", false),
        ],
    );
    check(
        false,
        &[
            ("const ops={a:shared}; const run=ops.a; run(2);", true),
            ("const ops={a:shared}; const {a:run}=ops; run(2);", true),
            ("const ops={shared}; const {shared:run}=ops; run(2);", true),
            (
                "const ops={a:shared}; ops.a=other; const {a:run}=ops; run(2);",
                false,
            ),
            (
                "const ops={a:shared}; let {a:run}=ops; run=()=>0; run(2);",
                false,
            ),
            ("const ops={a:shared}; const {a:run}=ops;", false),
        ],
    );
}

#[test]
fn tuple_subscripts_do_not_match_a_string_key() {
    check(
        true,
        &[
            ("ops = {'a':shared}\nops['a','b'](2)", false),
            ("ops = {'a':shared}\nops['a',](2)", false),
        ],
    );
}

#[test]
fn tables_and_destructuring_preserve_ownership_and_reject_mutable_sources() {
    check(
        true,
        &[
            (
                "{'a':api.shared, 'b':api.shared}['a' if flag else 'b'](1)",
                true,
            ),
            (
                "ops = {'a':shared,'b':shared,'unused':other}\nkey='b' if flag else 'a'\nops[key](2)",
                true,
            ),
            ("one, two = api.shared, api.other\none(1)", true),
            ("one, two = [other, shared]\ntwo(1)", true),
            (
                "ops = {'a':shared, 'b':other}\nops['a' if flag else 'b'](2)",
                false,
            ),
            ("ops = {'a':shared}\nops[key](2)", false),
            ("ops = {'a':shared}\nops['a']=other\nops['a'](2)", false),
            (
                "ops = {'a':shared}\nops.update(changes)\nops['a'](2)",
                false,
            ),
            (
                "ops = {'a':shared}\nalias=ops\nalias['a']=other\nops['a'](2)",
                false,
            ),
            ("ops = {'a':shared}\nreplace(ops)\nops['a'](2)", false),
            ("{'a':shared, **extra}['a'](1)", false),
            ("{'a':shared, 'a':other}['a'](1)", false),
            (
                "one, two = api.shared, api.other\none = external\none(1)",
                false,
            ),
        ],
    );
    check(
        false,
        &[
            ("({a:api.shared, b:api.shared})[flag?'a':'b'](1);", true),
            (
                "const ops = {a:shared,b:shared,rest:other} as const; ops[flag?'a':'b'](2);",
                true,
            ),
            ("const map = {shared}; map.shared(2);", true),
            ("const {shared:run} = api; run(2);", true),
            ("const [a,b]=[other,shared]; b(2);", true),
            ("const {a: run} = {a: api.shared}; run(2);", true),
            ("const ops={a: shared}; ops[key](2);", false),
            (
                "const ops={a:shared, b:other}; ops[flag?'a':'b'](2);",
                false,
            ),
            ("const ops={a:shared}; ops.a=other; ops.a(2);", false),
            ("const ops={a:shared}; ops[key]=other; ops['a'](2);", false),
            (
                "const ops={a:shared}; const x=ops; x.a=other; ops.a(2);",
                false,
            ),
            ("const ops={a:shared}; rewrite(ops); ops['a'](2);", false),
            ("({a:shared, ...extra})['a'](1);", false),
            ("({a:shared, a:other})['a'](1);", false),
            (
                "const {shared:run} = api; function f(run){return run(2)}",
                false,
            ),
            ("const {shared:run = other} = api; run(2);", false),
        ],
    );
}
