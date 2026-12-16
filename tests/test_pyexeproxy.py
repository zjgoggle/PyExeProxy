import importlib
import io
import json
import contextlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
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

    def test_binary_output_reports_missing_local_buffer(self):
        client = object.__new__(pyexeproxy_client.ProxyClient)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(pyexeproxy_client.ProxyError, "does not support binary"):
                client._dispatch({"type": "output", "stream": "stdout", "data_b64": "AA=="})

    def test_binary_stream_supports_bytes_like_objects(self):
        worker = mock.Mock()
        worker.current_id = "test"
        stream = pyexeproxy._BinaryOutStream(worker, "stdout")
        self.assertEqual(stream.write(memoryview(b"\x00\xff")), 2)
        self.assertEqual(worker.send.call_args.args[0]["data_b64"], "AP8=")
        with self.assertRaises(TypeError):
            stream.write("not bytes")
        stream.close()
        with self.assertRaises(ValueError):
            stream.write(b"closed")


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
    server_module = pyexeproxy

    @classmethod
    def setUpClass(cls):
        cls.server = cls.server_module.ProxyServer("127.0.0.1", 0, token="test-secret")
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

    def test_interactive_prompts_and_commands(self):
        client = self.connect()
        lines = iter(("def greet(name):", "    return 'Hello, ' + name", "", "print(greet('Ada'))", "%quit"))
        prompts = []

        def read_line(prompt):
            prompts.append(prompt)
            return next(lines)

        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch("builtins.input", side_effect=read_line):
                client.repl()
        self.assertEqual(prompts, [
            "remote>>> ", "remote... ", "remote... ", "remote>>> ", "remote>>> "
        ])
        self.assertEqual(output.getvalue(), "Hello, Ada\n")

    def test_binary_output_preserves_bytes_and_stream_order(self):
        client = self.connect()
        stdout_bytes = io.BytesIO()
        stderr_bytes = io.BytesIO()
        stdout = io.TextIOWrapper(stdout_bytes, encoding="utf-8")
        stderr = io.TextIOWrapper(stderr_bytes, encoding="utf-8")
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = client.run_code(
                "import sys\n"
                "print('before', end='')\n"
                "sys.stdout.buffer.write(b'\\xe2')\n"
                "sys.stdout.buffer.write(b'\\x82\\xac\\xff')\n"
                "sys.stdout.buffer.flush()\n"
                "print('after', end='')\n"
                "sys.stderr.buffer.write(b'\\x00\\xff')\n"
            )
        self.assertTrue(result["ok"], result)
        self.assertEqual(stdout_bytes.getvalue(), b"before\xe2\x82\xac\xffafter")
        self.assertEqual(stderr_bytes.getvalue(), b"\x00\xff")

    def test_output_is_received_while_waiting_for_local_input(self):
        client = self.connect()
        output_seen = threading.Event()

        class Output(io.BytesIO):
            def write(self, data):
                result = super().write(data)
                if b"serial output" in self.getvalue():
                    output_seen.set()
                return result

        output_bytes = Output()
        output = io.TextIOWrapper(output_bytes, encoding="utf-8", newline="")

        def delayed_input(prompt):
            if not output_seen.wait(5):
                raise AssertionError("remote output was blocked by local input")
            return "hello"

        source = (
            "import sys, threading, time\n"
            "def reader():\n"
            "    time.sleep(0.2)\n"
            "    sys.stdout.buffer.write(b'serial output')\n"
            "threading.Thread(target=reader).start()\n"
            "line = input()\n"
            "print(':', line)\n"
        )
        with contextlib.redirect_stdout(output), mock.patch("builtins.input", side_effect=delayed_input):
            result = client.run_code(source)
        self.assertTrue(result["ok"], result)
        self.assertEqual(output_bytes.getvalue(), b"serial output: hello\n")

    def test_traceback_excludes_proxy_frames(self):
        client = self.connect()
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            result = client.run_code("raise ValueError('example')", filename="client_script.py")
        self.assertFalse(result["ok"])
        self.assertIn('File "client_script.py"', errors.getvalue())
        self.assertNotIn("_run_user", errors.getvalue())
        self.assertNotIn('in run\n', errors.getvalue())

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

    def test_client_loads_source_as_package(self):
        client = self.connect()
        source = "# coding: latin-1\nvalue = 'caf\u00e9'\n"
        result = client.load_package(source, "source_package")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["modules"], ["source_package"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = client.run_code(
                "import source_package; print(source_package.value, hasattr(source_package, '__path__'))"
            )
        self.assertTrue(result["ok"], result)
        self.assertEqual(output.getvalue(), "caf\u00e9 True\n")

        result = client.load_package("value = 42\n", "source_package")
        self.assertTrue(result["ok"], result)
        with contextlib.redirect_stdout(output):
            result = client.run_code("import source_package; print(source_package.value)")
        self.assertTrue(result["ok"], result)
        self.assertTrue(output.getvalue().endswith("42\n"))

        result = client.load_package("value =\n", "source_package")
        self.assertFalse(result["ok"])
        self.assertIn("SyntaxError", result["error"])
        with contextlib.redirect_stdout(output):
            result = client.run_code("import source_package; print(source_package.value)")
        self.assertTrue(result["ok"], result)
        self.assertTrue(output.getvalue().endswith("42\n42\n"))

    def test_client_rejects_invalid_package_names(self):
        client = self.connect()
        for name in ("", "parent.child", "../escape", "class", "not-valid"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                client.load_package("value = 1", name)
        with self.assertRaisesRegex(TypeError, "source must be a string"):
            client.load_package(b"value = 1", "source_package")

    def test_client_loads_source_with_utf8_bom(self):
        client = self.connect()
        result = client.load_package("\ufeff# coding: utf-8\nvalue = '\u03bb'\n", "bom_package")
        self.assertTrue(result["ok"], result)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = client.run_code("import bom_package; print(bom_package.value)")
        self.assertTrue(result["ok"], result)
        self.assertEqual(output.getvalue(), "\u03bb\n")

    def test_client_file_streams_transfer_binary_data(self):
        client = self.connect()
        payload = bytes(range(256)) * 1025
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            destination = Path(directory) / "destination.bin"
            source.write_bytes(payload)
            self.assertTrue(client.bind_file("source", source, "read")["ok"])
            self.assertTrue(client.bind_file("destination", destination, "write")["ok"])
            result = client.run_code(
                "while True:\n"
                "    chunk = source.read(70000)\n"
                "    if not chunk: break\n"
                "    destination.sendall(chunk)\n"
                "destination.flush()\n"
            )
            self.assertTrue(result["ok"], result)
            self.assertEqual(destination.read_bytes(), payload)
            client.close()

    def test_client_streams_support_sockets_and_caller_ownership(self):
        client = self.connect()
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.sendall(b"\x00socket\xff")
        right.shutdown(socket.SHUT_WR)
        self.assertTrue(client.bind_stream("source", left, "read")["ok"])
        destination = io.BytesIO()
        self.assertTrue(client.bind_stream("destination", destination, "write")["ok"])
        result = client.run_code("destination.write(source.read())")
        self.assertTrue(result["ok"], result)
        self.assertEqual(destination.getvalue(), b"\x00socket\xff")
        client.close()
        self.assertFalse(destination.closed)
        self.assertNotEqual(left.fileno(), -1)

    def test_client_stream_socket_destination_and_short_writes(self):
        client = self.connect()
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.settimeout(3)
        self.assertTrue(client.bind_stream("destination", left, "write")["ok"])
        self.assertTrue(client.run_code("destination.sendall(b'\\x00socket\\xff')")["ok"])
        self.assertEqual(right.recv(100), b"\x00socket\xff")

        class ShortWriter:
            def __init__(self):
                self.data = bytearray()

            def write(self, data):
                count = min(len(data), 3)
                self.data.extend(data[:count])
                return count

        destination = ShortWriter()
        self.assertTrue(client.bind_stream("short", destination, "write")["ok"])
        self.assertTrue(client.run_code("short.write(b'abcdefgh')")["ok"])
        self.assertEqual(destination.data, b"abcdefgh")

    def test_client_stream_errors_are_reported_to_remote_code(self):
        client = self.connect()
        class BrokenSource:
            def read(self, size):
                raise OSError("source failure")

        source = BrokenSource()
        self.assertTrue(client.bind_stream("source", source, "read")["ok"])
        with contextlib.redirect_stderr(io.StringIO()):
            result = client.run_code("source.read(1)")
        self.assertFalse(result["ok"])
        self.assertIn("source failure", result["error"])
        class BrokenDestination:
            def write(self, data):
                raise OSError("destination failure")

        self.assertTrue(client.bind_stream("destination", BrokenDestination(), "write")["ok"])
        with contextlib.redirect_stderr(io.StringIO()):
            result = client.run_code("destination.write(b'data')")
        self.assertFalse(result["ok"])
        self.assertIn("destination failure", result["error"])
        self.assertTrue(client.run_code("value = 1")["ok"])

    def test_invalid_file_binding_does_not_truncate(self):
        client = self.connect()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.bin"
            path.write_bytes(b"keep")
            with self.assertRaises(ValueError):
                client.bind_file("not a name", path, "write")
            self.assertEqual(path.read_bytes(), b"keep")

    def test_command_line_file_streams(self):
        payload = bytes(range(256)) * 300
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            destination = Path(directory) / "destination.bin"
            source.write_bytes(payload)
            command = [
                sys.executable, str(Path(pyexeproxy_client.__file__)),
                f"127.0.0.1:{self.port}", "--token", "test-secret",
                "--client-read", f"source={source}", "--client-write", f"destination={destination}",
                "-c", "destination.write(source.read())",
            ]
            result = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(destination.read_bytes(), payload)

    def test_serial_xfer_with_client_streams(self):
        serial_xfer = Path(pyexeproxy.__file__).parent.parent / "native-kvm" / "tools" / "serial" / "serial_xfer.py"
        if not serial_xfer.exists():
            self.skipTest("neighboring native-kvm serial_xfer.py is not available")
        client = self.connect()
        payload = bytes(range(256)) * 300
        self.assertTrue(client.load_module(str(serial_xfer))["ok"])
        setup = (
            "import sys, types, io, struct, hashlib\n"
            "sys.modules['serial'] = types.ModuleType('serial')\n"
            "sys.modules['windows_serial'] = types.ModuleType('windows_serial')\n"
            "import serial_xfer\n"
            "payload = bytes(range(256)) * 300\n"
            "serial_xfer.reset_remote_shell = lambda ser: None\n"
            "serial_xfer.stage_remote_script = lambda ser, code: None\n"
            "def marker(ser, prefix, timeout=10.0):\n"
            "    if prefix == b'__XFER_READY__:': return prefix + str(len(payload)).encode()\n"
            "    if prefix == b'__XFER_DONE__:': return prefix + hashlib.sha256(payload).hexdigest().encode()\n"
            "    return prefix\n"
            "serial_xfer.wait_for_marker = marker\n"
            "class Serial:\n"
            "    def __init__(self, data): self.data, self.writes = io.BytesIO(data), []\n"
            "    def read(self, n): return self.data.read(n)\n"
            "    def write(self, data): self.writes.append(data); return len(data)\n"
            "    def flush(self): pass\n"
        )
        self.assertTrue(client.run_code(setup)["ok"])
        source, destination = io.BytesIO(payload), io.BytesIO()
        self.assertTrue(client.bind_stream("source", source, "read")["ok"])
        self.assertTrue(client.bind_stream("destination", destination, "write")["ok"])
        code = (
            "ser = Serial(b'K' * 10)\n"
            "serial_xfer.push_file(ser, source, '~/target.bin')\n"
            "assert ser.writes[-1] == struct.pack('!I', 0)\n"
            "assert b''.join(ser.writes[2:-1:2]) == payload\n"
            "chunks = [payload[i:i + 65536] for i in range(0, len(payload), 65536)]\n"
            "ser = Serial(b''.join(struct.pack('!I', len(c)) + c for c in chunks))\n"
            "serial_xfer.pull_file(ser, '~/target.bin', destination)\n"
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = client.run_code(code)
        self.assertTrue(result["ok"], result)
        self.assertEqual(destination.getvalue(), payload)

    def test_stream_disconnect_unblocks_daemon_and_removes_binding(self):
        first = self.connect()
        self.assertTrue(first.set_daemon(name="stream-disconnect")["ok"])
        self.assertTrue(first.bind_stream("source", io.BytesIO(b"data"), "read")["ok"])
        first._send({"type": "exec", "id": "blocked", "source": "source.read(1)"})
        request = first._recv()
        self.assertEqual(request["type"], "stream_request")
        first.close()
        second = self.connect()
        deadline = time.monotonic() + 5
        while next(item for item in second.list_daemons()["daemons"]
                   if item["name"] == "stream-disconnect")["attached"] and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(second.attach("stream-disconnect")["ok"])
        result = second.run_code("assert 'source' not in globals()")
        self.assertTrue(result["ok"], result)
        self.assertTrue(second.kill("stream-disconnect")["ok"])

    def test_unbind_rebind_and_reset_release_streams(self):
        client = self.connect()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.bin"
            path.write_bytes(b"abc")
            self.assertTrue(client.bind_file("source", path, "read")["ok"])
            owned = next(iter(client._owned_streams.values()))
            self.assertTrue(client.run_code("old = source")["ok"])
            caller_stream = io.BytesIO(b"new")
            self.assertTrue(client.bind_stream("source", caller_stream, "read")["ok"])
            self.assertTrue(owned.closed)
            self.assertEqual(len(client._streams), 1)
            self.assertTrue(client.run_code(
                "assert old.closed\nassert source.read() == b'new'"
            )["ok"])
            self.assertTrue(client.unbind_stream("source")["ok"])
            self.assertFalse(caller_stream.closed)
            self.assertEqual(len(client._streams), 0)
            self.assertTrue(client.run_code("assert 'source' not in globals()")["ok"])
            self.assertTrue(client.bind_file("source", path, "read")["ok"])
            owned = next(iter(client._owned_streams.values()))
            self.assertTrue(client.reset()["ok"])
            self.assertTrue(owned.closed)
            self.assertEqual(len(client._streams), 0)

    def test_fresh_execution_failure_releases_stream(self):
        client = self.connect()
        source = io.BytesIO(b"data")
        self.assertTrue(client.bind_stream("source", source, "read")["ok"])
        with contextlib.redirect_stderr(io.StringIO()):
            result = client.run_code("raise RuntimeError('failed')", fresh=True)
        self.assertFalse(result["ok"])
        self.assertEqual(client._streams, {})
        self.assertFalse(source.closed)

    def test_unbind_preserves_reassigned_global(self):
        client = self.connect()
        self.assertTrue(client.bind_stream("source", io.BytesIO(b""), "read")["ok"])
        self.assertTrue(client.run_code("old = source; source = 42")["ok"])
        self.assertTrue(client.unbind_stream("source")["ok"])
        self.assertTrue(client.run_code("assert source == 42 and old.closed")["ok"])
        self.assertFalse(client.unbind_stream("source")["ok"])

    def test_attach_releases_old_session_bindings_but_not_same_session(self):
        client = self.connect()
        self.assertTrue(client.set_daemon(name="stream-old")["ok"])
        self.assertTrue(client.bind_stream("source", io.BytesIO(b"data"), "read")["ok"])
        self.assertTrue(client.attach("stream-old")["ok"])
        self.assertEqual(len(client._streams), 1)
        other = self.connect()
        self.assertTrue(other.set_daemon(name="stream-new")["ok"])
        other.close()
        deadline = time.monotonic() + 5
        while next(item for item in client.list_daemons()["daemons"]
                   if item["name"] == "stream-new")["attached"] and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(client.attach("stream-new")["ok"])
        self.assertEqual(len(client._streams), 0)
        old = self.connect()
        self.assertTrue(old.attach("stream-old")["ok"])
        self.assertTrue(old.run_code("assert 'source' not in globals()")["ok"])
        self.assertTrue(old.kill("stream-old")["ok"])
        self.assertTrue(client.kill("stream-new")["ok"])

    def test_client_unbind_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.bin"
            command = [
                sys.executable, str(Path(pyexeproxy_client.__file__)),
                f"127.0.0.1:{self.port}", "--token", "test-secret",
                "--client-write", f"output={path}", "-c", "output.write(b'abc')",
                "--client-unbind", "output", "-c", "assert 'output' not in globals()",
            ]
            result = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(path.read_bytes(), b"abc")

    def test_force_attach_cancels_pending_stream_operation(self):
        first = self.connect()
        self.assertTrue(first.set_daemon(name="stream-takeover")["ok"])
        self.assertTrue(first.bind_stream("source", io.BytesIO(b"data"), "read")["ok"])
        first._send({"type": "exec", "id": "blocked", "source": "source.read(1)"})
        self.assertEqual(first._recv()["type"], "stream_request")
        second = self.connect()
        self.assertTrue(second.attach("stream-takeover", force=True)["ok"])
        with contextlib.redirect_stderr(io.StringIO()):
            result = second.run_code("value = 42")
        self.assertTrue(result["ok"], result)
        self.assertTrue(second.run_code("assert 'source' not in globals()")["ok"])
        self.assertTrue(second.kill("stream-takeover")["ok"])

    def test_disconnect_preserves_reassigned_global_and_invalidates_alias(self):
        first = self.connect()
        self.assertTrue(first.set_daemon(name="stream-alias")["ok"])
        self.assertTrue(first.bind_stream("source", io.BytesIO(b"data"), "read")["ok"])
        self.assertTrue(first.run_code("alias = source; source = 42")["ok"])
        first.close()
        second = self.connect()
        deadline = time.monotonic() + 5
        while next(item for item in second.list_daemons()["daemons"]
                   if item["name"] == "stream-alias")["attached"] and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(second.attach("stream-alias")["ok"])
        self.assertTrue(second.run_code("assert source == 42 and alias.closed")["ok"])
        with contextlib.redirect_stderr(io.StringIO()):
            result = second.run_code("alias.read(1)")
        self.assertFalse(result["ok"])
        self.assertIn("unbound", result["error"])
        self.assertTrue(second.kill("stream-alias")["ok"])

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


class InMemoryIntegrationTests(IntegrationTests):
    @classmethod
    def setUpClass(cls):
        source = Path(pyexeproxy.__file__).read_text(encoding="utf-8").split("\ndef main():", 1)[0]
        source += "\n# Large source with non-ASCII text: \u03bb\n#" + "x" * 150000
        namespace = {"__name__": "__main__", "source_code": source}
        exec(source, namespace)
        cls.server_module = types.SimpleNamespace(ProxyServer=namespace["ProxyServer"])
        super().setUpClass()


class InteractiveMemoryTests(unittest.TestCase):
    def test_pasted_source_runs_in_interactive_interpreter(self):
        source = Path(pyexeproxy.__file__).read_text(encoding="utf-8").split("\ndef main():", 1)[0]
        self.assertNotIn("'''", source)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        stderr = tempfile.TemporaryFile()
        self.addCleanup(stderr.close)
        server = subprocess.Popen(
            [sys.executable, "-u", "-i"], stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=stderr,
        )
        try:
            commands = (
                "source_code = r'''\n" + source + "\n'''\n"
                "exec(source_code)\n"
                f"ProxyServer('127.0.0.1', {port}).serve_forever()\n"
            )
            server.stdin.write(commands.encode("utf-8"))
            server.stdin.flush()
            deadline = time.monotonic() + 15
            while True:
                try:
                    client = pyexeproxy_client.ProxyClient("127.0.0.1", port, connect_timeout=0.2)
                    break
                except OSError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        self.fail("Interactive in-memory server failed to start")
                    time.sleep(0.05)
            try:
                timer = threading.Timer(15, client.close)
                timer.daemon = True
                timer.start()
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = client.run_code("print('interactive worker works')")
                self.assertTrue(result["ok"])
                self.assertEqual(output.getvalue(), "interactive worker works\n")
            finally:
                timer.cancel()
                client.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
            server.stdin.close()
        stderr.seek(0)
        logs = stderr.read().decode("utf-8", errors="replace")
        self.assertIn(f"INFO pyexeproxy listening on 127.0.0.1:{port}", logs)
        self.assertIn("INFO connection from 127.0.0.1:", logs)
        self.assertIn("INFO started worker pid=", logs)

    def test_existing_logging_configuration_is_preserved(self):
        source = Path(pyexeproxy.__file__).read_text(encoding="utf-8").split("\ndef main():", 1)[0]
        script = """
import logging
import sys
from unittest import mock
logging.basicConfig(level=logging.WARNING, stream=sys.stdout)
root = logging.getLogger()
handler = root.handlers[0]
source_code = sys.stdin.read()
exec(source_code)
with mock.patch.object(socket, "create_server", side_effect=RuntimeError("stop")):
    try:
        ProxyServer("127.0.0.1", 0).serve_forever()
    except RuntimeError as error:
        assert str(error) == "stop"
assert root.level == logging.WARNING
assert root.handlers == [handler]
"""
        subprocess.run(
            [sys.executable, "-c", script], input=source, text=True,
            capture_output=True, timeout=15, check=True,
        )

    def test_source_code_takes_precedence_over_inherited_file(self):
        source = Path(pyexeproxy.__file__).read_text(encoding="utf-8").split("\ndef main():", 1)[0]
        namespace = {"__name__": "__main__", "__file__": "not-the-proxy.py", "source_code": source}
        exec(source, namespace)
        self.assertIsNone(namespace["THIS_FILE"])

    def test_missing_or_invalid_source_code_is_reported(self):
        source = Path(pyexeproxy.__file__).read_text(encoding="utf-8").split("\ndef main():", 1)[0]
        with self.assertRaisesRegex(RuntimeError, "requires source_code"):
            exec(source, {"__name__": "__main__"})
        with self.assertRaisesRegex(TypeError, "source_code must be a string"):
            exec(source, {"__name__": "__main__", "source_code": 123})


if __name__ == "__main__":
    unittest.main()