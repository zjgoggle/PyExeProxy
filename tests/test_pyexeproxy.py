import importlib
import io
import json
import contextlib
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import pyexeproxy
import pyexeproxy_client


class FrameTests(unittest.TestCase):
    def test_round_trip_unicode_message(self):
        message = {"type": "output", "data": "hello \u03bb"}
        self.assertEqual(pyexeproxy.read_frame(io.BytesIO(pyexeproxy.encode_frame(message))), message)

    def test_incomplete_frame_returns_none(self):
        frame = pyexeproxy.encode_frame({"type": "test"})
        for data in (b"", frame[:2], frame[:-1]):
            with self.subTest(data=data):
                self.assertIsNone(pyexeproxy.read_frame(io.BytesIO(data)))

    def test_rejects_non_object_and_oversized_frames(self):
        payload = json.dumps([1, 2]).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "JSON object"):
            pyexeproxy.read_frame(io.BytesIO(struct.pack(">I", len(payload)) + payload))
        with self.assertRaisesRegex(ValueError, "frame too large"):
            pyexeproxy.read_frame(io.BytesIO(struct.pack(">I", pyexeproxy.MAX_FRAME + 1)))


class MemoryImporterTests(unittest.TestCase):
    def setUp(self):
        self.importer = pyexeproxy.MemoryImporter()
        sys.meta_path.insert(0, self.importer)
        self.addCleanup(sys.meta_path.remove, self.importer)
        self.addCleanup(self.clear_modules)

    def clear_modules(self):
        for name in list(sys.modules):
            if name == "proxy_test_package" or name.startswith("proxy_test_package."):
                sys.modules.pop(name, None)

    def test_module_reloading_replaces_previous_version(self):
        name = "proxy_test_package"
        self.importer.add_module(name, b"value = 1\n")
        self.assertEqual(importlib.import_module(name).value, 1)
        self.importer.add_module(name, b"value = 2\n")
        self.assertEqual(importlib.import_module(name).value, 2)

    def test_zip_imports_package_and_resource(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as package:
            package.writestr("proxy_test_package/module.py", "value = 42\n")
            package.writestr("proxy_test_package/data.txt", "example")
        self.assertEqual(
            self.importer.add_zip("example.zip", archive.getvalue()),
            ["proxy_test_package", "proxy_test_package.module"],
        )
        self.assertEqual(importlib.import_module("proxy_test_package.module").value, 42)
        self.assertEqual(self.importer.get_data("mem://example.zip/proxy_test_package/data.txt"), b"example")

    def test_invalid_module_does_not_replace_installed_module(self):
        name = "proxy_test_package"
        self.importer.add_module(name, b"value = 1\n")
        with self.assertRaises(SyntaxError):
            self.importer.add_module(name, b"value =\n")
        self.assertEqual(importlib.import_module(name).value, 1)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = pyexeproxy.ProxyServer("127.0.0.1", 0, token="test-secret")
        cls.listener = socket.create_server((cls.server.host, cls.server.port))
        cls.listener.settimeout(0.1)
        cls.port = cls.listener.getsockname()[1]
        cls.stopped = threading.Event()

        def accept_connections():
            while not cls.stopped.is_set():
                try:
                    connection, address = cls.listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=cls.server.handle, args=(connection, address), daemon=True).start()

        cls.thread = threading.Thread(target=accept_connections, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.stopped.set()
        cls.listener.close()
        cls.thread.join(timeout=2)
        for session in list(cls.server.daemons.values()):
            session.terminate()

    def connect(self):
        client = pyexeproxy_client.ProxyClient("127.0.0.1", self.port, token="test-secret")
        self.addCleanup(client.close)
        timer = threading.Timer(15, client.close)
        timer.daemon = True
        timer.start()
        self.addCleanup(timer.cancel)
        return client

    def test_authentication_rejects_wrong_token(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as connection:
            connection.sendall(pyexeproxy.encode_frame({"type": "auth", "token": "wrong"}))
            with connection.makefile("rb") as stream:
                self.assertEqual(pyexeproxy.read_frame(stream)["error"], "authentication failed")

    def test_execution_persists_globals_and_reset_clears_them(self):
        client = self.connect()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertTrue(client.run_code("value = 41")["ok"])
            self.assertTrue(client.run_code("print(value + 1)")["ok"])
            self.assertTrue(client.reset()["ok"])
            self.assertTrue(client.run_code("print('value' in globals())")["ok"])
        self.assertEqual(output.getvalue(), "42\nFalse\n")

    def test_remote_input_and_repl(self):
        client = self.connect()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch("sys.stdin", io.StringIO("Ada\n")):
            self.assertTrue(client.run_code("name = input('Name: '); print(name)")["ok"])
            self.assertTrue(client.repl_line("if name:")["more"])
            self.assertTrue(client.repl_line("    print(name.upper())")["more"])
            self.assertFalse(client.repl_line("")["more"])
        self.assertEqual(output.getvalue(), "Name: Ada\nADA\n")

    def test_client_loads_module_and_zip(self):
        client = self.connect()
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / "helpers.py"
            module.write_text("value = 7\n", encoding="utf-8")
            archive = Path(directory) / "package.zip"
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr("sample_package/__init__.py", "value = 35\n")
            self.assertTrue(client.load_module(str(module))["ok"])
            self.assertTrue(client.load_zip(str(archive))["ok"])
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = client.run_code("import helpers, sample_package; print(helpers.value + sample_package.value)")
            self.assertTrue(result["ok"])
            self.assertEqual(output.getvalue(), "42\n")

    def test_daemon_can_be_attached_and_killed(self):
        first = self.connect()
        self.assertTrue(first.run_code("value = 123")["ok"])
        self.assertTrue(first.set_daemon(name="integration-test")["ok"])
        first.close()
        second = self.connect()
        deadline = time.monotonic() + 5
        while True:
            daemons = second.list_daemons()["daemons"]
            daemon = next(item for item in daemons if item["name"] == "integration-test")
            if not daemon["attached"] or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        self.assertFalse(daemon["attached"])
        self.assertTrue(second.attach("integration-test")["ok"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertTrue(second.run_code("print(value)")["ok"])
        self.assertEqual(output.getvalue(), "123\n")
        self.assertTrue(second.kill("integration-test")["ok"])


if __name__ == "__main__":
    unittest.main()