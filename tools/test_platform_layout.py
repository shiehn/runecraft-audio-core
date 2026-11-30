import runpy
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

CHECK = runpy.run_path(str(Path(__file__).with_name("platform-layout.py")))
inventory = CHECK["inventory"]
additions = CHECK["additions"]
load = CHECK["load"]
IPC = "crates/runecraft-ipc/"


def paths(sources):
    return {IPC + p: source for p, source in sources.items()}


class PlatformLayoutTests(unittest.TestCase):
    def test_selected_modules_aliases_and_extensions(self):
        sources = paths({
            "src/lib.rs": '''
#[cfg(target_os = "macos")] pub mod digest;
#[cfg(unix)] pub mod dirfd;
#[cfg(windows)] #[path = "dirfd/windows.rs"] pub mod dirfd;
#[cfg(windows)] pub mod windows;
#[cfg(windows)] pub use windows::{ChanRx, ChanTx};
#[cfg(windows)] use windows as os;
#[cfg_attr(windows, path = "adapter/windows.rs")] mod adapter;
''',
            "src/digest.rs": '#[cfg(target_os = "macos")] fn helper() {}',
            "src/dirfd.rs": '#[cfg(unix)] fn helper() {}',
            "src/dirfd/windows.rs": '#[cfg(windows)] fn helper() {}',
            "src/windows.rs": '#[cfg(windows)] pub trait ChildEndExt {}',
            "src/adapter.rs": 'fn helper() {}',
            "src/adapter/windows.rs": '#[cfg(windows)] fn helper() {}',
            "tests/windows_fixture.rs": '#![cfg(all(windows, not(loom)))] fn test() {}',
            "tests/macos_fixture.rs": '#![cfg(target_os = "macos")] fn test() {}',
        })
        self.assertEqual(inventory(sources), [])

    def test_inline_module_and_shared_unix_darwin_drift(self):
        sources = paths({
            "src/lib.rs": '''
#[cfg(unix)] pub mod unix;
#[cfg(all(target_os = "macos", not(loom)))] pub mod macos { fn native() {} }
#[cfg(windows)] use std::os::windows;
fn body() { if cfg!(windows) {} }
#[cfg_attr(windows, allow(dead_code))] fn covered() {}
''',
            "src/unix.rs": '''
#[cfg(
    any(target_os = "macos", loom)
)] fn accidentally_darwin() {}
#[cfg(not(loom))] fn good() {}
''',
        })
        findings = inventory(sources)
        self.assertEqual([(p, line) for p, line, *_ in findings], [
            (IPC + "src/lib.rs", line) for line in (3, 4, 5, 6)
        ] + [(IPC + "src/unix.rs", 2)])

    def test_platform_tokens_in_literals_comments_and_independent_cfg(self):
        sources = paths({"src/lib.rs": r'''
/* nested /* #[cfg(windows)] */ cfg!(unix) */
// #[cfg(target_os = "macos")]
const TEXT: &str = r###" #[cfg(unix)] " cfg!(windows) "###;
const ESCAPED: &str = "\"#[cfg(windows)]";
const LIT: char = '[';
#[cfg(not(loom))] fn loom_only() {}
fn mutant() { if cfg!(mutant_spawn_outside_job) {} }
#[cfg(feature = "windows")] fn feature_only() {}
#[cfg_attr(loom, cfg(any(windows, mutant_target)))] fn composite() {}
'''})
        self.assertEqual([line for _, line, *_ in inventory(sources)], [10])

    def test_missing_and_out_of_boundary_module_cannot_buy_exemption(self):
        sources = paths({
            "src/lib.rs": '''
#[cfg(windows)] mod missing;
#[cfg(any(windows, loom))] mod maybe;
#[cfg_attr(windows, path = "../../wrong/src/windows.rs")] mod adapter;
''',
            "src/maybe.rs": '#[cfg(windows)] fn helper() {}',
            "src/adapter.rs": '',
        })
        sources["crates/wrong/src/lib.rs"] = '#[cfg(windows)] mod windows;'
        sources["crates/wrong/src/windows.rs"] = '#[cfg(windows)] fn helper() {}'
        self.assertEqual(len(inventory(sources)), 6)

    def test_removing_old_debt_does_not_hide_new_site(self):
        before = inventory(paths({"src/lib.rs": '#[cfg(windows)] fn old() {}'}))
        after = inventory(paths({"src/lib.rs": '#[cfg(windows)] fn new() {}'}))
        self.assertEqual(list(additions(before, before)), [])
        self.assertEqual(list(additions(after, before)), [
            (IPC + "src/lib.rs", 1, "cfg ( windows )"),
        ])
        self.assertEqual(list(additions(before, [])), [
            (IPC + "src/lib.rs", 1, "cfg ( windows )"),
        ])

    def test_pure_production_occurrence_cannot_be_baselined(self):
        findings = inventory({"crates/runecraft-contracts/src/lib.rs": "#[cfg(unix)] fn bad() {}"})
        self.assertEqual(len(list(additions(findings, findings))), 1)


class SourceDomainTests(unittest.TestCase):
    def setUp(self):
        self.scratch = TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.git("init", "--quiet")
        self.write("Cargo.toml", '[package]\nname = "runecraft-ipc"\n')

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def write(self, name, contents):
        path = self.root / IPC / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        return path

    def reference(self, *paths):
        self.git("add", "--", IPC + "Cargo.toml", *(IPC + p for p in paths))
        return self.git("write-tree")

    def scan(self, *args):
        return subprocess.run(
            [sys.executable, str(Path(__file__).with_name("platform-layout.py")),
             "--root", str(self.root), *args],
            capture_output=True, text=True, check=False,
        )

    def test_candidate_revision_ignores_dirty_worktree_and_uses_selected_tree(self):
        self.write("examples/witness.rs", "fn main() {}")
        baseline = self.reference("examples/witness.rs")
        self.write("examples/witness.rs", "fn main() { if cfg!(windows) {} }")
        candidate = self.reference("examples/witness.rs")
        self.write("examples/witness.rs", 'fn main() { if cfg!(target_os = "macos") {} }')

        tracked = self.scan("--baseline-ref", baseline, "--candidate-ref", candidate)
        self.assertEqual(tracked.returncode, 1, tracked.stderr)
        self.assertIn("cfg ! ( windows )", tracked.stdout)
        self.assertNotIn("macos", tracked.stdout)

        working = self.scan("--baseline-ref", baseline)
        self.assertEqual(working.returncode, 1, working.stderr)
        self.assertIn('cfg ! ( target_os = "macos" )', working.stdout)
        self.assertNotIn("windows", working.stdout)

        clean = self.scan("--baseline-ref", baseline, "--candidate-ref", baseline)
        self.assertEqual(clean.returncode, 0, clean.stderr)

    def test_candidate_revision_refuses_tracking_symlink_instead_of_using_worktree(self):
        original = self.write("examples/witness.rs", "fn main() {}")
        baseline = self.reference("examples/witness.rs")
        outside = self.root / "outside.rs"
        original.rename(outside)
        original.symlink_to(outside)
        candidate = self.reference("examples/witness.rs")
        original.unlink()
        original.write_text("fn replacement() {}")

        tracked = self.scan("--baseline-ref", baseline, "--candidate-ref", candidate)
        self.assertEqual(tracked.returncode, 2, tracked.stderr)
        self.assertIn("examples/witness.rs: tracked source is not a regular file", tracked.stderr)
        self.assertIn("Git mode 120000", tracked.stderr)
        self.assertEqual(self.scan("--baseline-ref", baseline).returncode, 0)

    def test_candidate_revision_does_not_fall_back_on_invalid_ref(self):
        self.write("examples/witness.rs", "fn main() {}")
        baseline = self.reference("examples/witness.rs")
        tracked = self.scan("--baseline-ref", baseline, "--candidate-ref=--option")
        self.assertEqual(tracked.returncode, 2)
        self.assertIn("cannot resolve Git tree for '--option'", tracked.stderr)

    def test_same_domain_for_examples_benches_and_declared_roots(self):
        self.write("Cargo.toml", """
[package]
name = "runecraft-ipc"
build = "scripts/native_build.rs"

[[bench]]
name = "latency"
path = "profiles/latency.rs"
""")
        names = ("examples/windows_demo.rs", "benches/native.rs", "profiles/latency.rs", "scripts/native_build.rs")
        for name in names:
            self.write(name, '#[cfg(windows)] mod windows;')
        self.write("examples/windows.rs", "fn no_platform_logic() {}")
        ref = self.reference(*names, "examples/windows.rs")
        worktree = inventory(*load(self.root))
        self.assertEqual(worktree, inventory(*load(self.root, ref)))
        self.assertEqual({p for p, *_ in worktree}, {IPC + name for name in names})
        self.write("examples/new.rs", 'fn new() { if cfg!(windows) {} }')
        self.assertEqual(
            [p for p, *_ in additions(inventory(*load(self.root)), worktree)],
            [IPC + "examples/new.rs"],
        )

    def test_conventional_build_script_and_no_example_module_envelope(self):
        self.write("build.rs", 'fn build() { if cfg!(windows) {} }')
        self.write("examples/macos_demo.rs", '#![cfg(target_os = "macos")] fn main() {}')
        ref = self.reference("build.rs", "examples/macos_demo.rs")
        findings = inventory(*load(self.root, ref))
        self.assertEqual(findings, inventory(*load(self.root)))
        self.assertEqual(len(findings), 2)

    def test_symlink_in_tree_and_checkout_is_refused(self):
        external = self.root / "external.rs"
        external.write_text("the scanner must not read this sentinel")
        link = self.root / IPC / "examples/device.rs"
        link.parent.mkdir(parents=True)
        link.symlink_to(external)
        ref = self.reference("examples/device.rs")
        with self.assertRaisesRegex(ValueError, r"examples/device\.rs.*Git mode 120000"):
            load(self.root, ref)
        with self.assertRaisesRegex(ValueError, r"examples/device\.rs.*without following links"):
            load(self.root)

    def test_replaced_parent_directory_cannot_be_followed(self):
        path = self.write("examples/nested/fixture.rs", "fn main() {}")
        self.reference("examples/nested/fixture.rs")
        moved = self.root / "elsewhere"
        path.parent.rename(moved)
        path.parent.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, r"examples/nested/fixture\.rs.*without following links"):
            load(self.root)


if __name__ == "__main__":
    unittest.main()
