use super::*;

#[tokio::test]
async fn resolves_computed_names_even_without_the_complete_identifier() {
    for (ext, target, client, unknown) in [
        (
            "py",
            PY,
            "import calc\npart = 'sha'\ngetattr(calc, part + 'red')(2)\n",
            "import calc\ngetattr(calc, name)(2)\n",
        ),
        (
            "ts",
            TS,
            "import * as calc from './calc'; const part = 'sha'; calc[part + 'red'](2);",
            "import * as calc from './calc'; calc[name](2);",
        ),
    ] {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let path = format!("calc.{ext}");
        fs::write(root.join(&path), target).unwrap();
        for i in 0..3 {
            fs::write(root.join(format!("u{i}.{ext}")), client).unwrap();
        }
        let mut lite = request(&path);
        lite.mode = Some(olem_proto::OlemMode::Lite);
        assert!(
            run_verify(root, &lite, None)
                .await
                .unwrap()
                .mutation_report
                .is_none()
        );
        assert_eq!(selected(root, &path).await, Some(1), "{ext}");
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        assert_eq!(
            olem_proto::with_request_disk_io(io.clone(), selected(root, &path)).await,
            Some(1)
        );
        assert!(io.snapshot().read_files <= 5);
        fs::write(root.join(format!("u2.{ext}")), unknown).unwrap();
        assert_eq!(selected(root, &path).await, None);
    }
}

#[tokio::test]
async fn dispatch_tables_require_one_stable_target_for_all_reachable_keys() {
    let ws = tempdir().unwrap();
    let root = ws.path();
    for (ext, target, clients, ambiguous) in [
        (
            "py",
            PY,
            [
                "import calc\ndef call(flag): return {'a': calc.shared, 'b': calc.shared}['a' if flag else 'b'](2)\n",
                "import calc\nops = {'a':calc.shared, 'b':calc.shared}\ndef call(flag): return ops['a' if flag else 'b'](2)\n",
                "import calc\nfn, alt = calc.shared, print\nfn(2)\n",
            ],
            "import calc\ndef call(flag): return {'a': calc.shared, 'b': print}['a' if flag else 'b'](2)\n",
        ),
        (
            "ts",
            TS,
            [
                "import * as calc from './calc'; ({a:calc.shared,b:calc.shared})[flag?'a':'b'](2);",
                "import {shared} from './calc'; const ops = {a:shared,b:shared} as const; ops[flag?'a':'b'](2);",
                "import * as calc from './calc'; const {shared: fn} = calc; fn(2);",
            ],
            "import * as calc from './calc'; ({a:calc.shared,b:other})[flag?'a':'b'](2);",
        ),
    ] {
        let path = format!("calc.{ext}");
        fs::write(root.join(&path), target).unwrap();
        for (i, code) in clients.iter().enumerate() {
            fs::write(root.join(format!("u{i}.{ext}")), code).unwrap();
        }
        assert_eq!(selected(root, &path).await, Some(1), "{ext}");
        fs::write(root.join(format!("u0.{ext}")), ambiguous).unwrap();
        assert_eq!(selected(root, &path).await, None);
    }
}
