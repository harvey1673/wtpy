"""Offline watchdog regression tests; no native wtpy modules or real processes.

Run with: python -B -m unittest discover -s tests -p test_monitor_watchdog.py -v
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import Mock, patch

import psutil


def load_watchdog():
    source = Path(os.environ.get(
        "WTPY_WATCHDOG_SOURCE",
        str(Path(__file__).resolve().parents[1] / "wtpy" / "monitor" / "WatchDog.py")))
    wtpy = types.ModuleType("wtpy")
    wtpy.WtMsgQue = Mock()
    monitor = types.ModuleType("wtpy.monitor")
    receiver = types.ModuleType("wtpy.monitor.EventReceiver")
    receiver.EventSink = object
    receiver.EventReceiver = Mock()
    logger = types.ModuleType("wtpy.monitor.WtLogger")
    logger.WtLogger = object
    modules = {"wtpy": wtpy, "wtpy.monitor": monitor,
               receiver.__name__: receiver, logger.__name__: logger}
    spec = importlib.util.spec_from_file_location("wtpy.monitor.WatchDog", source)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, modules):
        spec.loader.exec_module(module)
    return module


watchdog = load_watchdog()


class WatchdogProcessIdentityTests(unittest.TestCase):
    def setUp(self):
        self.logger = Mock()
        self.sink = Mock()
        self.processes = {}
        self.process_factory = Mock(side_effect=lambda pid: self.processes[pid])
        # Replace the entire process API, including all launch and shell kill paths.
        self.fake_psutil = types.SimpleNamespace(
            Process=self.process_factory, Error=psutil.Error,
            NoSuchProcess=psutil.NoSuchProcess, AccessDenied=psutil.AccessDenied,
            pid_exists=Mock(side_effect=AssertionError("PID-only validation is unsafe")))
        self.fake_subprocess = types.SimpleNamespace(
            Popen=Mock(side_effect=AssertionError("Real process creation is forbidden")),
            CREATE_NEW_CONSOLE=getattr(subprocess, "CREATE_NEW_CONSOLE", 16))
        for patcher in (patch.object(watchdog, "psutil", self.fake_psutil),
                        patch.object(watchdog, "subprocess", self.fake_subprocess),
                        patch.object(watchdog.os, "system", side_effect=AssertionError(
                            "Shell process control is forbidden"))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = os.path.abspath(os.path.join(os.path.dirname(__file__), "deploy"))

    def app(self, appid="ctp_loader", param="run.py", folder=None):
        conf = dict(id=appid, path=sys.executable,
                    folder=folder or os.path.join(self.root, appid), param=param,
                    span=3, guard=False, redirect=False, mqurl="",
                    schedule=dict(active=False, weekflag="1111111", tasks=[]))
        return watchdog.AppInfo(conf, self.sink, self.logger)

    def process(self, pid, appid="ctp_loader", rss=111, args=None, folder=None):
        process = Mock(spec=psutil.Process)
        process.pid = pid
        process.is_running.return_value = True
        process.cmdline.return_value = [sys.executable] + (args if args is not None else ["run.py"])
        process.cwd.return_value = folder or os.path.join(self.root, appid)
        process.memory_info.return_value = types.SimpleNamespace(rss=rss)
        self.processes[pid] = process
        return process

    def attach(self, app, pid):
        app.update_state([pid])
        self.assertTrue(app.isRunning())

    def assert_detached(self, app):
        self.assertIsNone(app._procid)
        self.assertIsNone(app._process)
        self.assertEqual(app.memory, 0)

    def test_identical_commands_are_distinguished_by_folder_in_either_scan_order(self):
        self.process(100, "ctp_loader", rss=111)
        self.process(200, "pt_combo1", rss=222)
        for order in ([100, 200], [200, 100]):
            with self.subTest(order=order):
                loader, combo = self.app(), self.app("pt_combo1")
                loader.update_state(order)
                combo.update_state(order)
                self.assertEqual(loader._procid, 100)
                self.assertEqual(combo._procid, 200)
                self.assertEqual(loader.memory, 111)
                self.assertEqual(combo.memory, 222)

    def test_absent_loader_does_not_attach_to_combo(self):
        self.process(200, "pt_combo1")
        loader = self.app()
        self.assertFalse(loader.is_running([200]))
        self.assert_detached(loader)

    def test_relative_folder_matches_normalized_absolute_folder(self):
        folder = os.path.join(self.root, "ctp_loader")
        self.process(100, folder=os.path.join(folder, "."))
        loader = self.app(folder=os.path.relpath(folder))
        self.assertTrue(loader.is_running([100]))

    @unittest.skipUnless(os.name == "nt", "Windows path normalization")
    def test_windows_path_case_and_slashes_are_normalized(self):
        process = self.process(100)
        process.cmdline.return_value[0] = sys.executable.upper().replace("\\", "/")
        process.cwd.return_value = os.path.join(self.root, "ctp_loader").upper().replace("\\", "/")
        self.assertTrue(self.app().is_running([100]))

    def test_executable_arguments_case_and_boundaries_must_match(self):
        for command in (["other-python.exe", "run.py"],
                        [sys.executable, "RUN.py"],
                        [sys.executable, "run.py", "extra"],
                        [sys.executable, "run.py extra"], []):
            with self.subTest(command=command):
                process = self.process(100)
                process.cmdline.return_value = command
                self.assertFalse(self.app().is_running([100]))

    def test_no_argument_application_matches(self):
        self.process(100, args=[])
        self.assertTrue(self.app(param="").is_running([100]))

    def test_cached_process_refreshes_memory(self):
        process = self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        process.memory_info.return_value.rss = 333
        self.assertTrue(loader.is_running([]))
        self.assertEqual(loader.memory, 333)
        self.assertEqual(self.process_factory.call_count, 1)

    def test_cached_process_revalidates_command_and_folder(self):
        for changed in ("command", "folder"):
            with self.subTest(changed=changed):
                process = self.process(100)
                loader = self.app()
                self.attach(loader, 100)
                if changed == "command":
                    process.cmdline.return_value = [sys.executable, "other.py"]
                else:
                    process.cwd.return_value = self.root
                loader.update_state([100])
                self.assertFalse(loader.isRunning())
                self.assert_detached(loader)

    def test_reused_pid_is_not_accepted_as_cached_process(self):
        old = self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        old.is_running.return_value = False
        self.process(100, "pt_combo1", rss=999)
        loader.update_state([100])
        self.assertFalse(loader.isRunning())
        self.assert_detached(loader)
        old.kill.assert_not_called()

    def test_cached_process_can_discover_its_new_pid(self):
        old = self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        old.is_running.return_value = False
        new = self.process(200, rss=222)
        loader.update_state([100, 200])
        self.assertTrue(loader.isRunning())
        self.assertIs(loader._process, new)
        self.assertEqual(loader._procid, 200)

    def test_disappearing_or_inaccessible_candidates_are_skipped(self):
        for method in ("is_running", "cmdline", "cwd", "memory_info"):
            for error in (psutil.NoSuchProcess(100), psutil.AccessDenied(100)):
                with self.subTest(method=method, error=type(error).__name__):
                    candidate = self.process(100)
                    getattr(candidate, method).side_effect = error
                    loader = self.app()
                    self.assertFalse(loader.is_running([100]))
                    self.assert_detached(loader)

    def test_disappearing_or_inaccessible_cached_process_does_not_crash(self):
        for error in (psutil.NoSuchProcess(100), psutil.AccessDenied(100)):
            with self.subTest(error=type(error).__name__):
                process = self.process(100)
                loader = self.app()
                self.attach(loader, 100)
                process.memory_info.side_effect = error
                loader.update_state([100])
                self.assertFalse(loader.isRunning())
                self.assert_detached(loader)

    def test_stop_kills_only_retained_matching_process_and_clears_memory(self):
        loader_process = self.process(100)
        combo_process = self.process(200, "pt_combo1")
        loader = self.app()
        self.attach(loader, 100)
        self.assertTrue(loader.stop())
        loader_process.kill.assert_called_once_with()
        combo_process.kill.assert_not_called()
        self.assertEqual(loader._state, watchdog.AppState.AS_Closed)
        self.assert_detached(loader)
        self.sink.on_stop.assert_called_once_with("ctp_loader", False)

    def test_stop_refuses_reused_pid_even_with_identical_command_and_folder(self):
        old = self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        old.is_running.return_value = False
        replacement = self.process(100)
        self.assertFalse(loader.stop())
        old.kill.assert_not_called()
        replacement.kill.assert_not_called()
        self.assert_detached(loader)
        self.sink.on_stop.assert_not_called()

    def test_stop_revalidates_folder_and_command(self):
        for changed in ("command", "folder"):
            with self.subTest(changed=changed):
                process = self.process(100)
                loader = self.app()
                self.attach(loader, 100)
                if changed == "command":
                    process.cmdline.return_value = [sys.executable, "other.py"]
                else:
                    process.cwd.return_value = self.root
                self.assertFalse(loader.stop())
                process.kill.assert_not_called()

    def test_stop_without_retained_identity_does_not_kill_by_pid(self):
        process = self.process(100)
        loader = self.app()
        loader._state = watchdog.AppState.AS_Running
        loader._procid = 100
        self.assertFalse(loader.stop())
        process.kill.assert_not_called()
        self.process_factory.assert_not_called()

    def test_stop_handles_process_exit_during_validation_or_kill(self):
        for method in ("cmdline", "kill"):
            with self.subTest(method=method):
                process = self.process(100)
                loader = self.app()
                self.attach(loader, 100)
                getattr(process, method).side_effect = psutil.NoSuchProcess(100)
                self.assertTrue(loader.stop())
                self.assert_detached(loader)
                self.assertFalse(loader.isRunning())

    def test_failed_stop_preserves_identity_and_restart_does_not_launch_duplicate(self):
        for method in ("cmdline", "kill"):
            with self.subTest(method=method):
                process = self.process(100)
                loader = self.app()
                self.attach(loader, 100)
                getattr(process, method).side_effect = psutil.AccessDenied(100)
                loader.restart()
                self.assertTrue(loader.isRunning())
                self.assertIs(loader._process, process)
                self.fake_subprocess.Popen.assert_not_called()

    def test_mismatched_identity_also_aborts_restart(self):
        process = self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        process.is_running.return_value = False
        loader.restart()
        process.kill.assert_not_called()
        self.fake_subprocess.Popen.assert_not_called()

    def test_run_retains_process_identity_for_subsequent_stop(self):
        process = self.process(100)
        self.fake_subprocess.Popen.side_effect = None
        self.fake_subprocess.Popen.return_value.pid = 100
        loader = self.app()
        loader.run()
        self.assertTrue(loader.isRunning())
        self.assertIs(loader._process, process)
        self.sink.on_start.assert_called_once_with("ctp_loader")
        self.assertTrue(loader.stop())
        process.kill.assert_called_once_with()

    def test_failed_launch_or_exited_child_is_not_reported_running(self):
        for failure in ("launch", "identity"):
            with self.subTest(failure=failure):
                self.sink.reset_mock()
                if failure == "launch":
                    self.fake_subprocess.Popen.side_effect = OSError("launch failed")
                else:
                    self.fake_subprocess.Popen.side_effect = None
                    self.fake_subprocess.Popen.return_value.pid = 100
                    self.process_factory.side_effect = psutil.NoSuchProcess(100)
                loader = self.app()
                loader.run()
                self.assertFalse(loader.isRunning())
                self.assert_detached(loader)
                self.sink.on_start.assert_not_called()

    def test_configuration_update_invalidates_old_process_match_and_cached_command(self):
        self.process(100)
        loader = self.app()
        self.attach(loader, 100)
        old_command = loader.cmd_line
        conf = loader.getConf()
        conf["param"] = "new.py"
        loader.applyConf(conf)
        self.assertNotEqual(loader.cmd_line, old_command)
        self.assertFalse(loader.is_running([100]))
        self.assert_detached(loader)


if __name__ == "__main__":
    unittest.main()
