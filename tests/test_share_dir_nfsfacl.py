"""Tests for share-dir-nfsfacl.py.

The suite is intentionally safe to run as an ordinary user.  Filesystem tests
create their data below ``~/nfsacl-test/share-dir-nfsfacl-tests`` and all commands
which could contact an NFS server or modify ACLs are mocked.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "share-dir-nfsfacl.py"


def load_tool() -> types.ModuleType:
    """Load a script whose filename cannot be imported as a Python module."""
    spec = importlib.util.spec_from_file_location("share_dir_nfsfacl", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = load_tool()


class HomeDirectoryTestCase(unittest.TestCase):
    """Provide a private, disposable test tree in the invoking user's home."""

    @classmethod
    def setUpClass(cls) -> None:
        cache_root = Path(
            os.environ.get(
                "SHARE_DIR_TEST_BASE",
                Path.home() / "nfsacl-test" / "share-dir-nfsfacl-tests",
            )
        ).expanduser()
        cache_root.mkdir(parents=True, exist_ok=True)
        # NFS homes may be exposed through an alias such as /storage while
        # realpath() returns the autofs path under /auto.  The tool deliberately
        # canonicalizes paths, so fixtures and expected values must do the same.
        cls.cache_root = cache_root.resolve()

    def setUp(self) -> None:
        tool._allowed_roots_paths.cache_clear()
        self.addCleanup(tool._allowed_roots_paths.cache_clear)
        self.test_root = Path(
            tempfile.mkdtemp(prefix="case-", dir=self.cache_root)
        ).resolve()

    def tearDown(self) -> None:
        shutil.rmtree(self.test_root)


class PathMappingTests(HomeDirectoryTestCase):
    def test_longest_nfs_mount_wins(self) -> None:
        nested = self.test_root / "project"
        nested.mkdir()
        mounts = [
            tool.NfsMount(str(nested), "nested.example", "/exports/project"),
            tool.NfsMount(str(self.test_root), "home.example", "/exports/home"),
        ]

        mount = tool.find_nfs_mount_for_path(str(nested / "file"), mounts)

        self.assertEqual(mount, mounts[0])

    def test_local_path_is_mapped_below_export(self) -> None:
        target = self.test_root / "share" / "report.txt"
        mount = tool.NfsMount(str(self.test_root), "nfs.example", "/srv/users/test")

        remote = tool.local_to_remote_path(str(target), mount)

        self.assertEqual(remote, "/srv/users/test/share/report.txt")

    def test_allowed_root_rejects_root_itself_and_sibling_prefix(self) -> None:
        allowed = self.test_root / "allowed"
        allowed.mkdir()
        sibling = self.test_root / "allowed-elsewhere"
        sibling.mkdir()
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(allowed)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        self.assertFalse(tool.is_path_allowed(allowed))
        self.assertTrue(tool.is_path_allowed(allowed / "child"))
        self.assertFalse(tool.is_path_allowed(sibling / "child"))

    def test_deepest_allowed_root_is_selected(self) -> None:
        outer = self.test_root / "outer"
        inner = outer / "inner"
        inner.mkdir(parents=True)
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = f"{outer}:{inner}"
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        self.assertEqual(tool.find_allowed_root_for_path(inner / "x"), inner.resolve())


class StorageHomeTests(HomeDirectoryTestCase):
    def setUp(self):
        super().setUp()
        self.login = "alice"
        self.storage = self.test_root / "storage"
        self.storage.mkdir()
        self.primary = self.test_root / "auto/plzen1/home/alice"
        self.brno = self.test_root / "auto/brno12-cerit/nfs4/home/alice"
        self.budejovice = self.test_root / "auto/budejovice1/alice"
        for home in (self.primary, self.brno, self.budejovice):
            (home / "share").mkdir(parents=True)
        (self.storage / "plzen1").symlink_to(self.primary.parent.parent)
        (self.storage / "brno12-cerit").symlink_to(self.brno.parent.parent)
        (self.storage / "brno3-cerit").symlink_to(self.brno.parent.parent)
        (self.storage / "budejovice1").mkdir()
        (self.storage / "budejovice1/home").symlink_to(self.budejovice.parent)
        (self.storage / "missing").mkdir()
        original_iterdir = Path.iterdir

        def iterdir(path):
            return original_iterdir(self.storage if path == Path("/storage") else path)

        for patch in (
            mock.patch.object(tool, "SHARE_DIR_ALLOWED_ROOTS", None),
            mock.patch.object(Path, "home", return_value=self.primary),
            mock.patch.object(Path, "iterdir", iterdir),
            mock.patch.object(tool.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_name=self.login)),
            mock.patch.dict(os.environ, {"USER": "someone-else"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_discovers_resolved_owned_homes_and_deduplicates_aliases(self):
        roots = tool._allowed_roots_paths()
        self.assertEqual(set(roots), {self.primary, self.brno, self.budejovice, Path("/scratch").resolve()})
        self.assertEqual(len(roots), 4)
        for name, home in (("plzen1", self.primary), ("brno12-cerit", self.brno),
                           ("budejovice1", self.budejovice)):
            with self.subTest(storage=name):
                self.assertTrue(tool.is_path_allowed(self.storage / name / "home/alice/share"))
                self.assertTrue(tool.is_path_allowed(home / "share"))
                self.assertFalse(tool.is_path_allowed(home))
                self.assertTrue(tool.is_path_allowed(home, allow_root=True))

    def test_other_homes_projects_and_escape_symlinks_are_rejected(self):
        outside = self.brno.parent / "alice-other"
        outside.mkdir()
        link = self.brno / "escape"
        link.symlink_to(outside)
        for path in (outside, self.brno.parent / "bob", self.test_root / "auto/brno12-cerit/projects", link):
            self.assertFalse(tool.is_path_allowed(path))

    def test_homes_owned_by_another_uid_are_not_discovered(self):
        with mock.patch.object(tool.os, "getuid", return_value=os.getuid() + 1):
            roots = tool._allowed_roots_paths()
        self.assertNotIn(self.brno, roots)
        self.assertNotIn(self.budejovice, roots)

    def test_explicit_and_empty_configuration_replace_discovery(self):
        for config, expected in ((str(self.brno), [self.brno]), ("", [])):
            tool._allowed_roots_paths.cache_clear()
            with mock.patch.object(tool, "SHARE_DIR_ALLOWED_ROOTS", config), mock.patch.object(
                tool.pwd, "getpwuid"
            ) as passwd:
                self.assertEqual(tool._allowed_roots_paths(), expected)
                passwd.assert_not_called()

    def test_cli_root_policy_and_mount_boundary(self):
        root_mount = tool.NfsMount(str(self.brno.parent), "nfs.example", "/home")
        child_mount = tool.NfsMount(str(self.brno / "share"), "nested.example", "/nested")
        for action in ("show", "read", "readwrite", "undo"):
            argv = [str(SCRIPT), action, str(self.brno)]
            if action != "show":
                argv.append("bob")
            with self.subTest(action=action), mock.patch.object(sys, "argv", argv), mock.patch.object(
                tool, "parse_proc_mounts", return_value=[root_mount]
            ), mock.patch.object(tool, "handle_show", return_value=0), mock.patch.object(tool, "run_ssh") as ssh:
                self.assertEqual(tool.main(), 0 if action == "show" else 3)
                ssh.assert_not_called()
        for action in ("read", "readwrite", "undo"):
            argv = [str(SCRIPT), action, str(self.brno / "share"), "bob"]
            if action == "undo":
                argv.append("--parent")
            with self.subTest(action=action), mock.patch.object(sys, "argv", argv), mock.patch.object(
                tool, "parse_proc_mounts", return_value=[child_mount, root_mount]
            ), mock.patch.object(tool, "run_ssh") as ssh, mock.patch.object(tool, "log_action") as audit:
                self.assertEqual(tool.main(), 3)
                ssh.assert_not_called()
                audit.assert_not_called()

    def test_storage_operations_stop_parent_acls_at_home_and_preserve_dry_run(self):
        for home, mountpoint, export, remote_home in (
            (self.brno, self.brno.parent.parent, "/nfs4", "/nfs4/home/alice"),
            (self.budejovice, self.budejovice.parent, "/home", "/home/alice"),
        ):
            mount = tool.NfsMount(str(mountpoint), "nfs.example", export)
            for action in ("readwrite", "undo"):
                for dry_run in (False, True):
                    argv = [str(SCRIPT), action, str(home / "share"), "bob"]
                    if action == "undo":
                        argv.append("--parent")
                    if dry_run:
                        argv.append("-n")
                    with self.subTest(home=home, action=action, dry_run=dry_run), mock.patch.object(
                        sys, "argv", argv
                    ), mock.patch.object(tool, "parse_proc_mounts", return_value=[mount]), mock.patch.object(
                        tool, "resolve_subject", return_value=("user", "bob")
                    ), mock.patch.object(tool, "log_action"), mock.patch.object(
                        tool, "run_ssh", return_value=subprocess.CompletedProcess([], 0, "", "")
                    ) as ssh:
                        self.assertEqual(tool.main(), 0)
                    if dry_run:
                        ssh.assert_not_called()
                    else:
                        self.assertEqual(ssh.call_count, 3)
                        parent_call = ssh.call_args_list[0 if action == "readwrite" else -1]
                        operation = "-m u:bob:--x" if action == "readwrite" else "-x u:bob"
                        self.assertEqual(parent_call.args, ("nfs.example", f"setfacl {operation} {remote_home}"))


class SubjectResolutionTests(unittest.TestCase):
    @staticmethod
    def completed(returncode: int, stdout: str = "") -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess([], returncode, stdout, "")

    def test_explicit_group_only_queries_group_database(self) -> None:
        with mock.patch.object(
            tool, "run_local", return_value=self.completed(0, "research:x:1000:")
        ) as run_local:
            result = tool.resolve_subject("@research")

        self.assertEqual(result, ("group", "research"))
        run_local.assert_called_once_with(["getent", "group", "research"])

    def test_bare_name_prefers_user_over_group(self) -> None:
        with mock.patch.object(
            tool, "run_local", return_value=self.completed(0, "alex:x:1000:1000::/home/alex:/bin/bash")
        ) as run_local:
            result = tool.resolve_subject("alex")

        self.assertEqual(result, ("user", "alex"))
        run_local.assert_called_once_with(["getent", "passwd", "alex"])

    def test_missing_subject_exits_with_clear_message(self) -> None:
        with mock.patch.object(tool, "run_local", return_value=self.completed(2)):
            with self.assertRaisesRegex(SystemExit, "user or group 'missing' does not exist"):
                tool.resolve_subject("missing")


class TargetCollectionTests(HomeDirectoryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.share = self.test_root / "share"
        self.deep = self.share / "dir" / "deep"
        self.deep.mkdir(parents=True)
        (self.share / "top.txt").write_text("top", encoding="utf-8")
        (self.deep / "nested.txt").write_text("nested", encoding="utf-8")

    def test_non_recursive_collection_stops_after_immediate_children(self) -> None:
        targets, directories = tool.collect_local_targets(self.share, recurse=False)

        self.assertEqual(set(targets), {self.share, self.share / "dir", self.share / "top.txt"})
        self.assertEqual(set(directories), {self.share, self.share / "dir"})
        self.assertNotIn(self.deep, targets)

    def test_recursive_collection_includes_entire_tree(self) -> None:
        targets, directories = tool.collect_local_targets(self.share, recurse=True)

        self.assertIn(self.deep / "nested.txt", targets)
        self.assertIn(self.deep, directories)

    def test_file_has_no_default_acl_target(self) -> None:
        path = self.share / "top.txt"

        targets, directories = tool.collect_local_targets(path, recurse=False)

        self.assertEqual(targets, [path.resolve()])
        self.assertEqual(directories, [])


class CommandConstructionTests(unittest.TestCase):
    def test_readwrite_builds_access_and_default_commands(self) -> None:
        commands = tool.build_setfacl_commands(
            "readwrite",
            "group",
            "research",
            ["/srv/share", "/srv/share/file"],
            ["/srv/share"],
            owner_user="owner",
            recurse=True,
        )

        self.assertEqual(
            commands,
            [
                "setfacl -R -m g:research:rwX /srv/share /srv/share/file",
                "setfacl -R -m d:g:research:rwX,d:u:owner:rwX /srv/share",
            ],
        )

    def test_owner_is_not_duplicated_in_default_acl(self) -> None:
        commands = tool.build_setfacl_commands(
            "read", "user", "owner", ["/srv/share"], ["/srv/share"], owner_user="owner"
        )

        self.assertEqual(commands[-1], "setfacl -m d:u:owner:r-X /srv/share")

    def test_undo_builds_access_and_default_removals(self) -> None:
        commands = tool.build_remove_acl_commands(
            "user", "alex", ["/srv/share"], ["/srv/share"], recurse=False
        )

        self.assertEqual(
            commands,
            [
                "setfacl -x u:alex /srv/share",
                "setfacl -x d:u:alex /srv/share",
            ],
        )

    def test_chunking_keeps_every_item_once(self) -> None:
        items = ["aaaa", "bbbb", "cccc"]

        chunks = tool._chunk_by_argv_limit(items, base_len=5, max_len=10)

        self.assertEqual(chunks, [["aaaa"], ["bbbb"], ["cccc"]])


class ParentAclTests(unittest.TestCase):
    def test_traverse_acl_stays_inside_allowed_remote_root(self) -> None:
        with mock.patch.object(
            tool,
            "run_ssh",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as run_ssh:
            tool.apply_traverse_x(
                "nfs.example", "/srv/home/alice/share", "/srv/home/alice", "user", "bob", False
            )

        command = run_ssh.call_args.args[1]
        self.assertEqual(
            command,
            "setfacl -m u:bob:--x /srv/home/alice",
        )
        self.assertNotIn(" /srv/home ", f" {command} ")

    def test_unrelated_boundary_does_not_run_ssh(self) -> None:
        with mock.patch.object(tool, "run_ssh") as run_ssh:
            tool.apply_traverse_x(
                "nfs.example", "/srv/home/alice/share", "/different/root", "user", "bob", False
            )

        run_ssh.assert_not_called()


class ShowFormattingTests(unittest.TestCase):
    SAMPLE = """\
# file: /srv/share
# owner: alice
# group: staff
user::rwx
user:bob:r-x
group::r-x
group:research:rw-\t#effective:r--
mask::rwx
other::---
default:user:bob:rwx
"""

    def test_human_output_normalizes_and_sorts_principals(self) -> None:
        rendered = tool.format_show_output(self.SAMPLE)

        self.assertEqual(
            rendered,
            "# file: /srv/share\n"
            "read user:alice,user:bob,group:research,group:staff\n"
            "write user:alice,group:research\n"
            "execute user:alice,user:bob,group:staff\n",
        )

    def test_show_raw_passes_remote_output_through(self) -> None:
        args = types.SimpleNamespace(recurse=False, raw=True)
        result = subprocess.CompletedProcess([], 0, self.SAMPLE, "")

        with mock.patch.object(tool, "run_ssh", return_value=result), mock.patch(
            "sys.stdout", new_callable=lambda: __import__("io").StringIO()
        ) as stdout:
            status = tool.handle_show(args, "nfs.example", "/srv/share")

        self.assertEqual(status, 0)
        self.assertEqual(stdout.getvalue(), self.SAMPLE)


class RemoteFailureTests(unittest.TestCase):
    def checked(self, **kwargs):
        return tool.checked_ssh(
            "nfs.example", "setfacl -m u:bob:rwX /srv/share",
            phase="set access ACLs", local_target="/home/alice/share",
            subject="user:bob", modifying=True, **kwargs,
        )

    def test_failure_retains_status_context_and_both_output_streams(self):
        for stdout, stderr in (("", ""), ("out", ""), ("", "err"), ("out", "err")):
            with self.subTest(stdout=stdout, stderr=stderr), mock.patch.object(
                tool, "run_ssh", return_value=subprocess.CompletedProcess([], 255, stdout, stderr)
            ):
                with self.assertRaises(tool.RemoteCommandError) as caught:
                    self.checked()
                message = str(caught.exception)
                self.assertEqual(caught.exception.returncode, 255)
                for expected in ("set access ACLs", "nfs.example", "/home/alice/share",
                                 "user:bob", "setfacl -m", "Exit status: 255", "partially applied"):
                    self.assertIn(expected, message)
                if stdout:
                    self.assertIn("stdout:\nout", message)
                if stderr:
                    self.assertIn("stderr:\nerr", message)
                if not stdout and not stderr:
                    self.assertIn("no stdout or stderr", message)

    def test_signal_and_launch_failure_use_status_one(self):
        for result in (subprocess.CompletedProcess([], -15, "", ""), FileNotFoundError("ssh missing")):
            kwargs = {"side_effect": result} if isinstance(result, Exception) else {"return_value": result}
            with self.subTest(result=result), mock.patch.object(tool, "run_ssh", **kwargs):
                with self.assertRaises(tool.RemoteCommandError) as caught:
                    self.checked()
                self.assertEqual(caught.exception.returncode, 1)
                self.assertIn("signal: 15" if not isinstance(result, Exception) else "Could not start SSH",
                              str(caught.exception))

    def test_main_reports_expected_errors_with_traceback_only_in_debug(self):
        for level in (tool.logging.INFO, tool.logging.DEBUG):
            with self.subTest(level=level), mock.patch.object(
                tool, "_main", side_effect=tool.RemoteCommandError("diagnostic", 255)
            ), self.assertLogs(tool.log, level=level) as logs:
                self.assertEqual(tool.main(), 255)
            self.assertEqual(bool(logs.records[0].exc_info), level == tool.logging.DEBUG)

    def test_unexpected_error_is_not_hidden(self):
        with mock.patch.object(tool, "_main", side_effect=ValueError("bug")):
            with self.assertRaises(ValueError):
                tool.main()


class CliTests(HomeDirectoryTestCase):
    def test_remote_failure_stops_grants_but_undo_continues(self):
        share = self.test_root / "share"
        share.mkdir()
        mount = tool.NfsMount(str(self.test_root), "nfs.example", "/srv/test")
        for action, failed_call, expected_calls, expected_phase in (
            ("readwrite", 0, 1, "parent directories"),
            ("readwrite", 1, 2, "set access ACLs"),
            ("readwrite", 2, 3, "set default ACLs"),
            ("undo", 0, 3, "remove access ACLs"),
            ("undo", 1, 3, "remove default ACLs"),
            ("undo", 2, 3, "remove parent ACL entries"),
        ):
            results = [subprocess.CompletedProcess([], 0, "", "") for _ in range(3)]
            results[failed_call] = subprocess.CompletedProcess([], 7, "", "")
            argv = [str(SCRIPT), action, str(share), "bob"]
            if action == "undo":
                argv.append("--parent")
            with self.subTest(action=action, failed_call=failed_call), mock.patch.object(
                sys, "argv", argv
            ), mock.patch.object(tool, "SHARE_DIR_ALLOWED_ROOTS", str(self.test_root)), mock.patch.object(
                tool, "parse_proc_mounts", return_value=[mount]
            ), mock.patch.object(tool, "resolve_subject", return_value=("user", "bob")), mock.patch.object(
                tool, "run_ssh", side_effect=results
            ) as ssh, mock.patch.object(tool, "log_action") as audit, self.assertLogs(tool.log) as logs:
                self.assertEqual(tool.main(), 0 if action == "undo" else 7)
            self.assertEqual(ssh.call_count, expected_calls)
            self.assertIn(expected_phase, "\n".join(logs.output))
            self.assertEqual(audit.call_count, 1 if action == "undo" else 0)

    def test_show_failure_reports_raw_streams_without_formatting(self):
        args = types.SimpleNamespace(path="/home/alice/share", recurse=False, raw=False)
        with mock.patch.object(tool, "run_ssh", return_value=subprocess.CompletedProcess(
            [], 1, "partial output", "denied"
        )), mock.patch.object(tool, "format_show_output") as formatter:
            with self.assertRaises(tool.RemoteCommandError) as caught:
                tool.handle_show(args, "nfs.example", "/srv/share")
        formatter.assert_not_called()
        self.assertIn("stdout:\npartial output", str(caught.exception))
        self.assertIn("stderr:\ndenied", str(caught.exception))
        self.assertNotIn("partially applied", str(caught.exception))

    def test_help_runs_as_a_real_subprocess(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"],
            cwd=PROJECT_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("readwrite", result.stdout)
        self.assertIn("undo", result.stdout)

    def test_flags_work_before_and_after_action(self) -> None:
        parser = tool.build_arg_parser()

        before = parser.parse_args(["-r", "show", "/home/user/share"])
        after = parser.parse_args(["show", "-r", "/home/user/share"])

        self.assertTrue(before.recurse)
        self.assertTrue(after.recurse)

    def test_dry_run_readwrite_writes_audit_but_never_calls_ssh(self) -> None:
        share = self.test_root / "share"
        share.mkdir()
        (share / "file.txt").write_text("data", encoding="utf-8")
        mount = tool.NfsMount(str(self.test_root), "nfs.example", "/srv/test")
        audit = self.test_root / "audit.jsonl"

        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        old_log_path = tool.LOG_PATH
        tool.SHARE_DIR_ALLOWED_ROOTS = str(self.test_root)
        tool.LOG_PATH = audit
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)
        self.addCleanup(setattr, tool, "LOG_PATH", old_log_path)

        argv = [str(SCRIPT), "readwrite", "-n", "-r", str(share), "bob"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts", return_value=[mount]
        ), mock.patch.object(tool, "resolve_subject", return_value=("user", "bob")), mock.patch.object(
            tool, "run_ssh"
        ) as run_ssh, mock.patch.dict(os.environ, {"USER": "owner"}):
            status = tool.main()

        self.assertEqual(status, 0)
        run_ssh.assert_not_called()
        record = json.loads(audit.read_text(encoding="utf-8"))
        self.assertEqual(record["action"], "readwrite")
        self.assertEqual(record["remote_path"], "/srv/test/share")
        self.assertTrue(record["recurse"])
        self.assertTrue(record["dry_run"])

    def test_path_outside_allowed_root_stops_before_mount_detection(self) -> None:
        allowed = self.test_root / "allowed"
        allowed.mkdir()
        outside = self.test_root / "outside"
        outside.mkdir()
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(allowed)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        argv = [str(SCRIPT), "show", str(outside)]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts"
        ) as parse_mounts:
            status = tool.main()

        self.assertEqual(status, 3)
        parse_mounts.assert_not_called()

    def test_missing_path_stops_before_any_remote_processing(self) -> None:
        missing = self.test_root / "missing"
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(self.test_root)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        argv = [str(SCRIPT), "read", str(missing), "bob"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts"
        ) as parse_mounts, mock.patch.object(
            tool, "resolve_subject"
        ) as resolve_subject, mock.patch.object(
            tool, "run_ssh"
        ) as run_ssh:
            status = tool.main()

        self.assertEqual(status, 2)
        parse_mounts.assert_not_called()
        resolve_subject.assert_not_called()
        run_ssh.assert_not_called()

    def test_symlink_uses_canonical_target_path(self) -> None:
        target = self.test_root / "target"
        target.mkdir()
        link = self.test_root / "link"
        link.symlink_to(target, target_is_directory=True)
        mount = tool.NfsMount(str(self.test_root), "nfs.example", "/srv/test")
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(self.test_root)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        argv = [str(SCRIPT), "show", str(link)]
        result = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts", return_value=[mount]
        ), mock.patch.object(tool, "run_ssh", return_value=result) as run_ssh:
            status = tool.main()

        self.assertEqual(status, 0)
        run_ssh.assert_called_once_with("nfs.example", "getfacl -p /srv/test/target")

    def test_dangling_symlink_is_rejected_as_missing(self) -> None:
        link = self.test_root / "link"
        link.symlink_to(self.test_root / "missing", target_is_directory=True)
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(self.test_root)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        argv = [str(SCRIPT), "show", str(link)]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts"
        ) as parse_mounts, mock.patch.object(tool, "run_ssh") as run_ssh:
            status = tool.main()

        self.assertEqual(status, 2)
        parse_mounts.assert_not_called()
        run_ssh.assert_not_called()

    def test_symlink_cannot_escape_allowed_root(self) -> None:
        allowed = self.test_root / "allowed"
        allowed.mkdir()
        outside = self.test_root / "outside"
        outside.mkdir()
        link = allowed / "link"
        link.symlink_to(outside, target_is_directory=True)
        old_roots = tool.SHARE_DIR_ALLOWED_ROOTS
        tool.SHARE_DIR_ALLOWED_ROOTS = str(allowed)
        self.addCleanup(setattr, tool, "SHARE_DIR_ALLOWED_ROOTS", old_roots)

        argv = [str(SCRIPT), "show", str(link)]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            tool, "parse_proc_mounts"
        ) as parse_mounts, mock.patch.object(tool, "run_ssh") as run_ssh:
            status = tool.main()

        self.assertEqual(status, 3)
        parse_mounts.assert_not_called()
        run_ssh.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
