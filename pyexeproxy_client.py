#!/usr/bin/env python3
"""
pyexeproxy_client.py - client for pyexeproxy.py.

Actions are executed in the order they appear on the command line, e.g.:

    python pyexeproxy_client.py 127.0.0.1:9000 --daemon mysess --zip mypkg.zip \
        --module helpers.py --script main.py -i

    python pyexeproxy_client.py --list                               # default 127.0.0.1:9000
    python pyexeproxy_client.py --attach mysess -c "print(result)"
    python pyexeproxy_client.py --attach mysess --no-daemon          # stop on disconnect

With no actions, an interactive REPL is started.
"""

import argparse
import base64
import collections
import io
import json
import keyword
import os
import shlex
import socket
import struct
import sys
import threading
import time
import tokenize
import uuid
import zipfile

HEADER = struct.Struct(">I")
TOKEN_ENV = "PYEXEPROXY_TOKEN"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9000  # keep in sync with pyexeproxy.DEFAULT_PORT
# Handled by the server itself (no worker_exit can terminate their wait).
SERVER_COMMANDS = {"daemon", "list", "attach", "kill"}


class ProxyError(Exception):
    pass


def _b64(data):
    return base64.b64encode(data).decode("ascii")


class ProxyClient:
    def __init__(self, host, port, token=None, connect_timeout=10.0):
        self.sock = socket.create_connection((host, port), timeout=connect_timeout)
        # Short timeout keeps Ctrl+C responsive (blocking recv is not interruptible on Windows).
        self.sock.settimeout(0.2)
        self._buf = bytearray()
        self._pending = collections.deque()
        self._streams = {}
        self._stream_names = {}
        self._owned_streams = {}
        if token:
            self._send({"type": "auth", "token": token})
        hello = self._recv()
        if hello.get("type") != "hello":
            raise ProxyError(hello.get("error") or f"unexpected greeting: {hello}")
        self.session = hello.get("session")

    # --- transport ----------------------------------------------------------
    def _send(self, msg):
        payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
        try:
            self.sock.settimeout(None)
            try:
                self.sock.sendall(HEADER.pack(len(payload)) + payload)
            finally:
                self.sock.settimeout(0.2)
        except OSError:
            self.close()
            raise

    def _recv(self, stop=None):
        # Frames are only consumed once complete, so an interrupt never loses data.
        while True:
            if stop is not None and stop.is_set():
                return None
            if len(self._buf) >= HEADER.size:
                (size,) = HEADER.unpack_from(self._buf)
                end = HEADER.size + size
                if len(self._buf) >= end:
                    payload = bytes(self._buf[HEADER.size:end])
                    del self._buf[:end]
                    return json.loads(payload.decode("utf-8"))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                self.close()
                raise
            if not chunk:
                self.close()
                raise ConnectionError("connection closed by proxy")
            self._buf += chunk

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        self._release_streams(list(self._streams))

    def _release_streams(self, stream_ids):
        errors = []
        for stream_id in stream_ids:
            self._streams.pop(stream_id, None)
            for name, bound_id in list(self._stream_names.items()):
                if bound_id == stream_id:
                    del self._stream_names[name]
            stream = self._owned_streams.pop(stream_id, None)
            if stream is None:
                continue
            try:
                stream.close()
            except OSError as error:
                errors.append(error)
        if errors:
            raise ProxyError(f"failed to close client stream: {errors[0]}")

    # --- message handling ---------------------------------------------------
    def request(self, msg):
        """Send a command and wait for its result, streaming output and serving stdin meanwhile."""
        mid = uuid.uuid4().hex
        self._send(dict(msg, id=mid))
        while True:
            try:
                reply = self._pending.popleft() if self._pending else self._recv()
            except KeyboardInterrupt:
                self._send({"type": "interrupt"})
                continue
            kind = reply.get("type")
            if kind == "result" and reply.get("id") == mid:
                return reply
            self._dispatch(reply)
            if kind == "worker_exit" and msg.get("type") not in SERVER_COMMANDS:
                return {"ok": False, "error": f"worker exited with code {reply.get('code')}"}

    def _dispatch(self, msg):
        kind = msg.get("type")
        if kind == "output":
            stream = sys.stderr if msg.get("stream") == "stderr" else sys.stdout
            if "data_b64" in msg:
                data = base64.b64decode(msg["data_b64"], validate=True)
                stream.flush()
                if not hasattr(stream, "buffer"):
                    raise ProxyError(f"local {msg.get('stream')} does not support binary output")
                stream.buffer.write(data)
                stream.buffer.flush()
            else:
                stream.write(msg.get("data", ""))
            stream.flush()
        elif kind == "input_request":
            self._answer_input(msg)
        elif kind == "stream_request":
            self._answer_stream(msg)
        elif kind == "stream_release":
            self._release_streams([msg.get("stream_id")])
        elif kind == "result":
            if not msg.get("ok"):
                _note(f"an earlier command failed: {msg.get('error')}")
        elif kind == "notice":
            _note(msg.get("message"))
        elif kind == "worker_exit":
            self._release_streams(list(self._streams))
            _note(f"worker {msg.get('session')} exited with code {msg.get('code')}")
        elif kind == "error":
            _note(f"error: {msg.get('error')}")

    def _answer_input(self, msg):
        sys.stdout.flush()
        stop = threading.Event()
        errors = []

        def receive_output():
            try:
                while True:
                    reply = self._recv(stop)
                    if reply is None:
                        return
                    if reply.get("type") not in ("output", "stream_request", "stream_release"):
                        self._pending.append(reply)
                        return
                    self._dispatch(reply)
            except Exception as error:
                errors.append(error)

        receiver = threading.Thread(target=receive_output, daemon=True)
        receiver.start()
        try:
            try:
                line = input(msg.get("prompt") or "")
            except EOFError:
                response = {"type": "stdin", "eof": True}
            except KeyboardInterrupt:
                response = {"type": "interrupt"}
            else:
                response = {"type": "stdin", "data": line + "\n"}
        finally:
            stop.set()
            receiver.join()
        if errors:
            raise errors[0]
        self._send(response)

    def _answer_stream(self, msg):
        response = {"type": "stream_response", "request_id": msg.get("request_id")}
        try:
            entry = self._streams.get(msg.get("stream_id"))
            if entry is None:
                raise OSError("client stream is not bound to this connection")
            stream, mode = entry
            operation = msg.get("operation")
            if operation == "read" and mode == "read":
                size = msg.get("size")
                if not isinstance(size, int) or not 0 < size <= 64 * 1024:
                    raise ValueError("invalid client stream read size")
                recv = getattr(stream, "recv", None)
                data = recv(size) if callable(recv) else stream.read(size)
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    raise TypeError("client stream must return bytes")
                if len(data) > size:
                    raise ValueError("client stream returned too many bytes")
                response["data"] = _b64(data)
            elif operation == "write" and mode == "write":
                data = base64.b64decode(msg["data"], validate=True)
                if len(data) > 64 * 1024:
                    raise ValueError("client stream write is too large")
                sendall = getattr(stream, "sendall", None)
                if callable(sendall):
                    sendall(data)
                else:
                    remaining = memoryview(data)
                    while remaining:
                        written = stream.write(remaining)
                        if not isinstance(written, int) or written <= 0 or written > len(remaining):
                            raise OSError("client stream failed to write all bytes")
                        remaining = remaining[written:]
                    if callable(getattr(stream, "flush", None)):
                        stream.flush()
            elif operation == "flush" and mode == "write":
                if callable(getattr(stream, "flush", None)):
                    stream.flush()
            else:
                raise ValueError(f"invalid client stream operation: {operation!r}")
            response["ok"] = True
        except Exception as error:
            response.update(ok=False, error=f"{type(error).__name__}: {error}")
        self._send(response)

    # --- commands -----------------------------------------------------------
    def bind_stream(self, name, stream, mode):
        """Bind a caller-owned binary file-like object or socket in remote globals."""
        if not isinstance(name, str) or not name.isidentifier() or keyword.iskeyword(name):
            raise ValueError(f"invalid stream variable name {name!r}")
        if mode not in ("read", "write"):
            raise ValueError("stream mode must be 'read' or 'write'")
        methods = ("read", "recv") if mode == "read" else ("write", "sendall")
        if not any(callable(getattr(stream, method, None)) for method in methods):
            raise TypeError(f"client stream must support {mode}")
        stream_id = uuid.uuid4().hex
        self._streams[stream_id] = (stream, mode)
        try:
            result = self.request({"type": "bind_stream", "name": name,
                                   "stream_id": stream_id, "mode": mode})
        except BaseException:
            del self._streams[stream_id]
            raise
        if not result.get("ok"):
            del self._streams[stream_id]
        else:
            self._stream_names[name] = stream_id
        return result

    def bind_file(self, name, path, mode):
        """Bind a client file, owned and closed by this client."""
        if mode not in ("read", "write"):
            raise ValueError("stream mode must be 'read' or 'write'")
        if not isinstance(name, str) or not name.isidentifier() or keyword.iskeyword(name):
            raise ValueError(f"invalid stream variable name {name!r}")
        stream = open(path, "rb" if mode == "read" else "wb")
        try:
            result = self.bind_stream(name, stream, mode)
        except BaseException:
            stream.close()
            raise
        if result.get("ok"):
            self._owned_streams[self._stream_names[name]] = stream
        else:
            stream.close()
        return result

    def unbind_stream(self, name):
        """Release a binding without closing caller-owned objects."""
        return self.request({"type": "unbind_stream", "name": name})

    def load_zip(self, path, name=None):
        with open(path, "rb") as f:
            data = f.read()
        return self.request({"type": "load_zip", "name": name or os.path.basename(path), "data": _b64(data)})

    def load_module(self, path, name=None):
        with open(path, "rb") as f:
            data = f.read()
        return self.request({"type": "load_module", "name": name,
                             "filename": os.path.basename(path), "data": _b64(data)})

    def load_package(self, source, name):
        """Load a source string as an in-memory package's __init__.py."""
        if not isinstance(name, str) or not name.isidentifier() or keyword.iskeyword(name):
            raise ValueError(f"invalid top-level package name: {name!r}")
        if not isinstance(source, str):
            raise TypeError("package source must be a string")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source.encode("utf-8")).readline)
        if encoding == "utf-8-sig":
            source = source.removeprefix("\ufeff")
        data = source.encode(encoding)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as package:
            package.writestr(f"{name}/__init__.py", data)
        return self.request({"type": "load_zip", "name": f"{name}.zip", "data": _b64(archive.getvalue())})

    def load(self, path, name=None):
        if path.lower().endswith(".zip"):
            return self.load_zip(path, name)
        return self.load_module(path, name)

    def run_code(self, source, filename="<string>", fresh=False):
        return self.request({"type": "exec", "source": source, "filename": filename, "fresh": fresh})

    def run_script(self, path, fresh=False):
        if path == "-":
            return self.run_code(sys.stdin.read(), "<stdin>", fresh)
        with tokenize.open(path) as f:  # honours PEP 263 encoding cookies
            source = f.read()
        return self.run_code(source, path, fresh)

    def reset(self):
        return self.run_code("", "<reset>", fresh=True)

    def repl_line(self, line):
        return self.request({"type": "repl", "source": line})

    def set_daemon(self, enable=True, name=None):
        return self.request({"type": "daemon", "enable": enable, "name": name or None})

    def list_daemons(self):
        return self.request({"type": "list"})

    def attach(self, name, force=False):
        result = self.request({"type": "attach", "name": name, "force": force})
        if result.get("ok") and result.get("switched"):
            self._release_streams(list(self._streams))
        return result

    def kill(self, name):
        return self.request({"type": "kill", "name": name})

    # --- interactive --------------------------------------------------------
    def repl(self):
        _note(f"connected to {self.session}. Type %help for proxy commands, Ctrl+Z/Ctrl+D to quit.")
        more = False
        while True:
            try:
                line = input("remote... " if more else "remote>>> ")
            except EOFError:
                print()
                return
            except KeyboardInterrupt:
                print("\nKeyboardInterrupt")
                if more:
                    self.request({"type": "repl", "reset": True})
                    more = False
                continue
            if not more and line.lstrip().startswith("%"):
                if self._meta(line.strip()[1:]) == "quit":
                    return
                continue
            res = self.repl_line(line)
            more = bool(res.get("more"))
            if not res.get("ok") and res.get("error"):
                _note(res["error"])

    def _meta(self, line):
        try:
            argv = shlex.split(line, posix=(os.name != "nt"))
        except ValueError as e:
            _note(str(e))
            return None
        if not argv:
            return None
        cmd, args = argv[0], argv[1:]
        try:
            if cmd in ("quit", "exit"):
                return "quit"
            if cmd == "help":
                print(REPL_HELP)
            elif cmd == "list":
                report("list", self.list_daemons())
            elif cmd == "daemon":
                report("daemon", self.set_daemon(True, args[0] if args else None))
            elif cmd == "nodaemon":
                report("no_daemon", self.set_daemon(False))
            elif cmd == "attach" and args:
                res = self.attach(args[0], force="force" in args[1:])
                if res.get("ok"):
                    self.session = args[0]
                report("attach", res)
            elif cmd == "kill" and args:
                report("kill", self.kill(args[0]))
            elif cmd == "load" and args:
                report("load", self.load(args[0], args[1] if len(args) > 1 else None))
            elif cmd == "run" and args:
                report("script", self.run_script(args[0]))
            elif cmd == "reset":
                report("reset", self.reset())
            elif cmd == "unbind" and len(args) == 1:
                report("unbind", self.unbind_stream(args[0]))
            else:
                _note(f"unknown or incomplete command: %{line}  (see %help)")
        except (OSError, ProxyError) as e:
            _note(str(e))
        return None


REPL_HELP = """Proxy commands (at the primary prompt):
  %list                  list daemons
  %daemon [NAME]         enable daemon mode (survives disconnect)
  %nodaemon              disable daemon mode
  %attach NAME [force]   attach to a daemon (current worker is closed unless it is a daemon)
  %kill NAME             kill a daemon
  %load PATH [NAME]      load a .zip package or .py module into memory
  %run PATH              run a local script file remotely
  %unbind NAME           release a client stream binding
  %reset                 clear the __main__ namespace
  %quit                  disconnect"""


def _note(text):
    sys.stdout.flush()
    sys.stderr.write(f"[pyexeproxy] {text}\n")
    sys.stderr.flush()


def report(action, res):
    """Print a short summary of a result; return True if it succeeded."""
    if not res.get("ok"):
        _note(f"{action} failed: {res.get('error')}")
        return False
    if action == "load":
        _note("loaded: " + ", ".join(res.get("modules", [])))
    elif action == "daemon":
        _note(f"daemon mode enabled: {res.get('name')}")
    elif action == "no_daemon":
        _note("daemon mode disabled")
    elif action == "attach":
        _note(f"attached to {res.get('name')} (pid {res.get('pid', '?')})")
    elif action == "kill":
        _note("killed")
    elif action == "list":
        daemons = res.get("daemons", [])
        if not daemons:
            print("(no daemons running)")
        for d in daemons:
            started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(d.get("started", 0)))
            state = "attached" if d.get("attached") else "detached"
            print(f"{d['name']:<32} pid={d.get('pid'):<8} {state:<9} started {started}")
    exit_code = res.get("exit_code")
    if isinstance(exit_code, int) and exit_code != 0:
        _note(f"{action} exited with code {exit_code}")
        return False
    return True


class _Ordered(argparse.Action):
    """Record actions in command-line order."""

    def __call__(self, parser, namespace, values, option_string=None):
        steps = getattr(namespace, "steps", None) or []
        steps.append((self.dest, values))
        namespace.steps = steps


def _split_name(value):
    """'path=name' -> (path, name); plain 'path' -> (path, None)."""
    path, sep, name = value.rpartition("=")
    if sep and name and all(p.isidentifier() for p in name.split(".")):
        return path, name
    return value, None


def parse_target(target):
    """Accept HOST:PORT, HOST, PORT, or None."""
    if not target:
        return DEFAULT_HOST, DEFAULT_PORT
    if target.isdigit():
        return DEFAULT_HOST, int(target)
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit():
        host, port = target, DEFAULT_PORT
    return host.strip("[]") or DEFAULT_HOST, int(port)


def main():
    parser = argparse.ArgumentParser(
        description="Client for the pyexeproxy remote Python execution proxy. "
                    "Actions run in command-line order.")
    parser.add_argument("target", nargs="?",
                        help=f"HOST:PORT, HOST or PORT (default: {DEFAULT_HOST}:{DEFAULT_PORT})")
    parser.add_argument("--token", default=os.environ.get(TOKEN_ENV),
                        help=f"shared secret (default: ${TOKEN_ENV})")
    parser.add_argument("--force", action="store_true", help="with --attach: take over an attached daemon")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="start a REPL after running the actions")
    parser.set_defaults(steps=None)
    act = parser.add_argument_group("actions (executed in order)")
    act.add_argument("--attach", metavar="NAME", action=_Ordered, help="attach to an existing daemon")
    act.add_argument("--daemon", metavar="NAME", nargs="?", const="", action=_Ordered,
                     help="enable daemon mode (name optional, auto-assigned if omitted)")
    act.add_argument("--no-daemon", nargs=0, action=_Ordered, help="disable daemon mode")
    act.add_argument("--zip", metavar="PATH[=NAME]", action=_Ordered, help="load a zip package into memory")
    act.add_argument("--module", metavar="PATH[=NAME]", action=_Ordered,
                     help="load a .py file as an importable module (name defaults to file stem)")
    act.add_argument("--script", metavar="PATH", action=_Ordered, help="run a script file as __main__ ('-' = stdin)")
    act.add_argument("-c", "--code", metavar="TEXT", action=_Ordered, help="run source text as __main__")
    act.add_argument("--client-read", metavar="NAME=PATH", action=_Ordered,
                     help="bind a local binary file as a readable remote stream")
    act.add_argument("--client-write", metavar="NAME=PATH", action=_Ordered,
                     help="bind a local binary file as a writable remote stream (truncates PATH)")
    act.add_argument("--client-unbind", metavar="NAME", action=_Ordered,
                     help="release a client stream binding")
    act.add_argument("--reset", nargs=0, action=_Ordered, help="clear the __main__ namespace")
    act.add_argument("--list", nargs=0, action=_Ordered, help="list running daemons")
    act.add_argument("--kill", metavar="NAME", action=_Ordered, help="kill a daemon")
    args = parser.parse_args()

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    host, port = parse_target(args.target)
    try:
        client = ProxyClient(host, port, args.token)
    except (OSError, ProxyError) as e:
        _note(f"cannot connect to {host}:{port}: {e}")
        return 2

    steps = args.steps or []
    try:
        for action, value in steps:
            if action == "attach":
                res = client.attach(value, args.force)
                if res.get("ok"):
                    client.session = value
            elif action == "daemon":
                res = client.set_daemon(True, value)
            elif action == "no_daemon":
                res = client.set_daemon(False)
            elif action in ("zip", "module"):
                path, name = _split_name(value)
                res = client.load_zip(path, name) if action == "zip" else client.load_module(path, name)
                action = "load"
            elif action == "script":
                res = client.run_script(value)
            elif action == "code":
                res = client.run_code(value)
            elif action in ("client_read", "client_write"):
                name, separator, path = value.partition("=")
                if not separator or not path:
                    raise ValueError(f"--{action.replace('_', '-')} requires NAME=PATH")
                res = client.bind_file(name, path, "read" if action == "client_read" else "write")
            elif action == "client_unbind":
                res = client.unbind_stream(value)
            elif action == "reset":
                res = client.reset()
            elif action == "list":
                res = client.list_daemons()
            elif action == "kill":
                res = client.kill(value)
            else:
                continue
            if not report(action, res):
                return 1
        if args.interactive or not steps:
            client.repl()
        return 0
    except (OSError, ProxyError, ValueError) as e:
        _note(str(e))
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        try:
            client.close()
        except ProxyError as e:
            _note(str(e))
            return 1


if __name__ == "__main__":
    sys.exit(main())
