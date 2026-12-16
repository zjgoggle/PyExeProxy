#!/usr/bin/env python3
"""
pyexeproxy.py - remote Python execution proxy server.

Every TCP connection gets its own child Python process (a "worker"). Clients can
load packages (zip archives or single .py files) into the worker's memory, run
scripts in a persistent ``__main__`` namespace, feed stdin interactively, and
switch the worker into daemon (detached) mode so that it survives disconnects
and can be re-attached later by name.

WARNING: this server executes arbitrary code sent by clients. Keep it bound to
localhost, or use --token and only expose it on trusted networks.

Wire protocol: every message is a 4-byte big-endian length followed by a UTF-8
encoded JSON object. See README.md for the message types.

Usage:
    python pyexeproxy.py [PORT] [--host 127.0.0.1] [--token SECRET] [--workdir DIR]
"""

import argparse
import base64
import builtins
import code
import codecs
import collections
import hmac
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import io
import itertools
import json
import keyword
import linecache
import logging
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import types
import uuid
import zipfile

HEADER = struct.Struct(">I")
MAX_FRAME = 512 * 1024 * 1024
BACKLOG_LIMIT = 10000
MAX_NAME_LEN = 128
STREAM_CHUNK_SIZE = 64 * 1024
DEFAULT_PORT = 9000
PROXY_FILENAME = sys._getframe().f_code.co_filename
MEMORY_SOURCE = globals().get("source_code")
if MEMORY_SOURCE is not None and not isinstance(MEMORY_SOURCE, str):
    raise TypeError("source_code must be a string")
if MEMORY_SOURCE is None:
    if "__file__" not in globals():
        raise RuntimeError("in-memory execution requires source_code in the execution namespace")
    THIS_FILE = os.path.abspath(__file__)
else:
    THIS_FILE = None
TOKEN_ENV = "PYEXEPROXY_TOKEN"

MEMORY_WORKER_BOOTSTRAP = """
import os
import sys
if os.name == "nt":
    import msvcrt
    msvcrt.setmode(0, os.O_BINARY)
def read_exact(size):
    chunks = []
    while size:
        chunk = os.read(0, size)
        if not chunk:
            raise EOFError("incomplete in-memory worker source")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)
size = int.from_bytes(read_exact(8), "big")
source = read_exact(size).decode("utf-8")
namespace = {"__name__": "__pyexeproxy_worker__", "source_code": source}
exec(compile(source, "<pyexeproxy-memory>", "exec"), namespace)
namespace["worker_main"]()
"""

# Commands handled by the server itself; everything else is forwarded to the worker.
SERVER_COMMANDS = {"daemon", "list", "attach", "kill"}

log = logging.getLogger("pyexeproxy")


def encode_frame(obj):
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ValueError("message too large")
    return HEADER.pack(len(payload)) + payload


def read_frame(f):
    """Read one message from a buffered binary stream. Returns None on EOF."""
    header = f.read(HEADER.size)
    if len(header) < HEADER.size:
        return None
    (size,) = HEADER.unpack(header)
    if size > MAX_FRAME:
        raise ValueError(f"frame too large: {size} bytes")
    payload = f.read(size)
    if len(payload) < size:
        return None
    msg = json.loads(payload.decode("utf-8"))
    if not isinstance(msg, dict):
        raise ValueError("message must be a JSON object")
    return msg


# =============================================================================
# Worker (child process) side
# =============================================================================

def _register_source(filename, source):
    """Make in-memory source visible to linecache (tracebacks, inspect)."""
    lines = source.splitlines(True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    # mtime None => linecache.checkcache() never evicts the entry
    linecache.cache[filename] = (len(source), None, lines, filename)


class MemoryImporter(importlib.abc.MetaPathFinder, importlib.abc.InspectLoader):
    """Meta path finder + loader serving modules that only exist in memory."""

    def __init__(self):
        self.modules = {}  # fullname -> (code, filename, is_package, source)
        self.files = {}    # virtual path -> bytes, for loader.get_data()

    # --- finder -------------------------------------------------------------
    def find_spec(self, fullname, path=None, target=None):
        entry = self.modules.get(fullname)
        if entry is None:
            return None
        _, filename, is_pkg, _ = entry
        spec = importlib.machinery.ModuleSpec(
            fullname, self, origin=filename, is_package=is_pkg)
        if is_pkg:
            spec.submodule_search_locations = [filename.rsplit("/", 1)[0]]
        spec.has_location = True
        return spec

    # --- loader -------------------------------------------------------------
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(self.get_code(module.__name__), module.__dict__)

    def _entry(self, fullname):
        try:
            return self.modules[fullname]
        except KeyError:
            raise ImportError(f"no in-memory module {fullname!r}", name=fullname) from None

    def get_code(self, fullname):
        return self._entry(fullname)[0]

    def get_source(self, fullname):
        return self._entry(fullname)[3]

    def is_package(self, fullname):
        return self._entry(fullname)[2]

    def get_filename(self, fullname):
        return self._entry(fullname)[1]

    def get_data(self, path):
        try:
            return self.files[path.replace("\\", "/")]
        except KeyError:
            raise FileNotFoundError(path) from None

    # --- registration -------------------------------------------------------
    def install(self, sources, files=None):
        """sources: {fullname: (source_bytes, virtual_filename, is_package)}"""
        compiled = {}
        for name, (raw, filename, is_pkg) in sources.items():
            source = importlib.util.decode_source(raw)
            code_obj = compile(source, filename, "exec", dont_inherit=True)
            compiled[name] = (code_obj, filename, is_pkg, source)
        # Everything compiled successfully: commit atomically.
        self.files.update(files or {})
        for name, entry in compiled.items():
            self.modules[name] = entry
            _register_source(entry[1], entry[3])
            sys.modules.pop(name, None)  # force re-import of replaced modules
        importlib.invalidate_caches()
        return sorted(compiled)

    def add_zip(self, label, data):
        base = f"mem://{label}"
        sources, files = {}, {}
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                path = info.filename.replace("\\", "/").lstrip("/")
                content = zf.read(info)
                vpath = f"{base}/{path}"
                files[vpath] = content
                if not path.endswith(".py"):
                    continue
                parts = path[:-3].split("/")
                is_pkg = parts[-1] == "__init__"
                if is_pkg:
                    parts = parts[:-1]
                if not parts or not all(p.isidentifier() for p in parts):
                    continue
                sources[".".join(parts)] = (content, vpath, is_pkg)
        # Directories without __init__.py become (empty) packages.
        for name in list(sources):
            parts = name.split(".")
            for i in range(1, len(parts)):
                parent = ".".join(parts[:i])
                if parent not in sources:
                    sources[parent] = (b"", f"{base}/{'/'.join(parts[:i])}/__init__.py", True)
        if not sources:
            raise ValueError("zip archive contains no Python modules")
        return self.install(sources, files)

    def add_module(self, name, data):
        return self.install({name: (data, f"mem://{name.replace('.', '/')}.py", False)})


class _BinaryOutStream(io.RawIOBase):
    def __init__(self, worker, name):
        self._worker = worker
        self._name = name

    def writable(self):
        return True

    def write(self, data):
        if self.closed:
            raise ValueError("I/O operation on closed file")
        view = memoryview(data)
        payload = view.tobytes()
        if payload:
            self._worker.send({
                "type": "output", "id": self._worker.current_id, "stream": self._name,
                "data": "[pyexeproxy] binary output requires an updated client\n",
                "data_b64": base64.b64encode(payload).decode("ascii"),
            })
        return len(payload)


class _OutStream(io.TextIOBase):
    """sys.stdout / sys.stderr replacement that forwards writes to the client."""

    def __init__(self, worker, name):
        self._worker = worker
        self._name = name
        self.buffer = _BinaryOutStream(worker, name)

    @property
    def encoding(self):
        return "utf-8"

    @property
    def name(self):
        return f"<{self._name}>"

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, s):
        if not isinstance(s, str):
            raise TypeError(f"write() argument must be str, not {type(s).__name__}")
        if s:
            self._worker.send({"type": "output", "id": self._worker.current_id,
                               "stream": self._name, "data": s})
        return len(s)


class _InStream(io.TextIOBase):
    """sys.stdin replacement that requests input from the remote client."""

    def __init__(self, worker):
        self._worker = worker
        self._buf = ""
        self._eof = False

    @property
    def encoding(self):
        return "utf-8"

    @property
    def name(self):
        return "<stdin>"

    def readable(self):
        return True

    def isatty(self):
        return False

    def reset(self):
        self._buf = ""
        self._eof = False
        while True:
            try:
                self._worker.stdin.get_nowait()
            except queue.Empty:
                break

    def _fill(self):
        if self._eof:
            return False
        self._worker.send({"type": "input_request", "id": self._worker.current_id})
        item = self._worker.wait_stdin()
        if item is None:
            self._eof = True
            return False
        self._buf += item
        return True

    def readline(self, size=-1):
        if size is None:
            size = -1
        while "\n" not in self._buf and (size < 0 or len(self._buf) < size):
            if not self._fill():
                break
        end = self._buf.index("\n") + 1 if "\n" in self._buf else len(self._buf)
        if size >= 0:
            end = min(end, size)
        line, self._buf = self._buf[:end], self._buf[end:]
        return line

    def read(self, size=-1):
        if size is None or size < 0:
            while self._fill():
                pass
            data, self._buf = self._buf, ""
            return data
        while len(self._buf) < size and self._fill():
            pass
        data, self._buf = self._buf[:size], self._buf[size:]
        return data


class _ClientStream:
    """Binary stream backed by an object in the currently attached client."""

    def __init__(self, worker, stream_id, mode):
        self._worker = worker
        self._stream_id = stream_id
        self._mode = mode
        self.closed = False

    def _check_open(self):
        if self.closed:
            raise ValueError("I/O operation on unbound client stream")

    def read(self, size=-1):
        self._check_open()
        if self._mode != "read":
            raise io.UnsupportedOperation("stream is not readable")
        if not isinstance(size, int):
            raise TypeError("size must be an integer")
        chunks = []
        remaining = size
        while remaining != 0:
            length = STREAM_CHUNK_SIZE if remaining < 0 else min(remaining, STREAM_CHUNK_SIZE)
            reply = self._worker.stream_request(self._stream_id, "read", size=length)
            chunk = base64.b64decode(reply["data"], validate=True)
            if len(chunk) > length:
                raise OSError("client returned more bytes than requested")
            if not chunk:
                break
            chunks.append(chunk)
            if remaining > 0:
                remaining -= len(chunk)
            # A bounded read may return fewer bytes than requested, as with sockets.
            if size >= 0:
                break
        return b"".join(chunks)

    def write(self, data):
        self._check_open()
        if self._mode != "write":
            raise io.UnsupportedOperation("stream is not writable")
        data = memoryview(data).tobytes()
        for offset in range(0, len(data), STREAM_CHUNK_SIZE):
            chunk = data[offset:offset + STREAM_CHUNK_SIZE]
            self._worker.stream_request(
                self._stream_id, "write", data=base64.b64encode(chunk).decode("ascii"))
        return len(data)

    def sendall(self, data):
        self.write(data)

    def flush(self):
        self._check_open()
        if self._mode == "write":
            self._worker.stream_request(self._stream_id, "flush")


class Worker:
    def __init__(self, proto_in, proto_out):
        self._in = proto_in
        self._out = proto_out
        self._out_lock = threading.Lock()
        self.commands = queue.Queue()
        self.stdin = queue.Queue()
        self._stream_lock = threading.Lock()
        self._stream_pending = {}
        self._stream_bindings = {}
        self.current_id = None
        self.busy = False
        self.importer = MemoryImporter()
        sys.meta_path.insert(0, self.importer)
        self.console = code.InteractiveConsole(filename="<console>")
        self.reset_main()
        sys.stdout = _OutStream(self, "stdout")
        sys.stderr = _OutStream(self, "stderr")
        sys.stdin = self.stdin_stream = _InStream(self)
        self.handlers = {
            "load_zip": self.cmd_load_zip,
            "load_module": self.cmd_load_module,
            "exec": self.cmd_exec,
            "repl": self.cmd_repl,
            "ping": lambda msg: {"ok": True},
            "bind_stream": self.cmd_bind_stream,
            "unbind_stream": self.cmd_unbind_stream,
        }

    def send(self, msg):
        data = encode_frame(msg)
        try:
            with self._out_lock:
                self._out.write(data)
                self._out.flush()
        except (OSError, ValueError):
            os._exit(1)  # server is gone

    def reset_main(self):
        self._release_streams()
        mod = types.ModuleType("__main__")
        mod.__builtins__ = builtins
        sys.modules["__main__"] = mod
        self.main = mod
        self.console.locals = mod.__dict__
        self.console.resetbuffer()

    def _release_streams(self, name=None):
        names = list(self._stream_bindings) if name is None else [name]
        for key in names:
            stream = self._stream_bindings.pop(key, None)
            if stream is None:
                continue
            stream.closed = True
            if self.main.__dict__.get(key) is stream:
                del self.main.__dict__[key]
            self.send({"type": "stream_release", "stream_id": stream._stream_id})

    def wait_stdin(self):
        # Poll so that KeyboardInterrupt from interrupt_main() is delivered.
        while True:
            try:
                return self.stdin.get(timeout=0.1)
            except queue.Empty:
                pass

    def stream_request(self, stream_id, operation, **fields):
        request_id = uuid.uuid4().hex
        replies = queue.Queue()
        with self._stream_lock:
            self._stream_pending[request_id] = replies
        try:
            self.send(dict(fields, type="stream_request", request_id=request_id,
                           stream_id=stream_id, operation=operation))
            while True:
                try:
                    reply = replies.get(timeout=0.1)
                    break
                except queue.Empty:
                    pass
            if not reply.get("ok"):
                raise OSError(reply.get("error", "client stream request failed"))
            return reply
        finally:
            with self._stream_lock:
                self._stream_pending.pop(request_id, None)

    def _next_command(self):
        while True:
            try:
                return self.commands.get(timeout=0.2)
            except queue.Empty:
                pass

    def _reader(self):
        while True:
            try:
                msg = read_frame(self._in)
            except (OSError, ValueError):
                msg = None
            if msg is None:
                os._exit(0)  # server closed our pipe
            kind = msg.get("type")
            if kind == "stdin":
                self.stdin.put(None if msg.get("eof") else str(msg.get("data", "")))
            elif kind == "stream_response":
                with self._stream_lock:
                    replies = self._stream_pending.get(msg.get("request_id"))
                    if replies is not None:
                        replies.put(msg)
            elif kind == "stream_disconnect":
                with self._stream_lock:
                    for replies in self._stream_pending.values():
                        replies.put({"ok": False, "error": "client disconnected during stream operation"})
                self.commands.put({"type": "_cleanup_streams"})
            elif kind == "interrupt":
                if self.busy:
                    import _thread
                    _thread.interrupt_main()
            else:
                self.commands.put(msg)

    # --- command handlers ---------------------------------------------------
    def cmd_bind_stream(self, msg):
        name, stream_id, mode = msg.get("name"), msg.get("stream_id"), msg.get("mode")
        if not isinstance(name, str) or not name.isidentifier() or keyword.iskeyword(name):
            raise ValueError(f"invalid stream variable name {name!r}")
        if not isinstance(stream_id, str) or not stream_id or mode not in ("read", "write"):
            raise ValueError("invalid client stream binding")
        self._release_streams(name)
        stream = _ClientStream(self, stream_id, mode)
        self._stream_bindings[name] = stream
        self.main.__dict__[name] = stream
        return {"ok": True}

    def cmd_unbind_stream(self, msg):
        name = msg.get("name")
        if not isinstance(name, str) or name not in self._stream_bindings:
            raise ValueError(f"no client stream bound as {name!r}")
        self._release_streams(name)
        return {"ok": True}

    def cmd_load_zip(self, msg):
        data = base64.b64decode(msg["data"])
        modules = self.importer.add_zip(msg.get("name") or "archive.zip", data)
        return {"ok": True, "modules": modules}

    def cmd_load_module(self, msg):
        filename = msg.get("filename") or "module.py"
        name = msg.get("name") or os.path.splitext(os.path.basename(filename))[0]
        if not all(p.isidentifier() for p in name.split(".")):
            raise ValueError(f"invalid module name {name!r}")
        modules = self.importer.add_module(name, base64.b64decode(msg["data"]))
        return {"ok": True, "modules": modules}

    def cmd_exec(self, msg):
        if msg.get("fresh"):
            self.reset_main()
        source = msg.get("source", "")
        filename = msg.get("filename") or "<script>"

        def run():
            ns = self.main.__dict__
            if not filename.startswith("<"):
                ns["__file__"] = filename
            sys.argv = [filename]
            _register_source(filename, source)
            exec(compile(source, filename, "exec", dont_inherit=True), ns)

        return self._run_user(run)

    def cmd_repl(self, msg):
        if msg.get("reset"):
            self.console.resetbuffer()
            return {"ok": True, "more": False}
        result = {}

        def run():
            result["more"] = self.console.push(msg.get("source", ""))

        res = self._run_user(run)
        res["more"] = bool(result.get("more"))
        return res

    def _run_user(self, func):
        try:
            func()
            return {"ok": True}
        except SystemExit as e:
            exit_code = e.code
            if exit_code is not None and not isinstance(exit_code, int):
                sys.stderr.write(f"{exit_code}\n")
                exit_code = 1
            return {"ok": True, "exit_code": exit_code}
        except BaseException as e:
            tb = e.__traceback__
            while tb is not None and tb.tb_frame.f_code.co_filename == PROXY_FILENAME:
                tb = tb.tb_next
            sys.stderr.write("".join(traceback.format_exception(type(e), e, tb)))
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def dispatch(self, msg):
        mid = msg.get("id")
        handler = self.handlers.get(msg.get("type"))
        self.current_id = mid
        self.stdin_stream.reset()
        self.busy = True
        try:
            if handler is None:
                res = {"ok": False, "error": f"unknown command {msg.get('type')!r}"}
            else:
                res = handler(msg)
        except KeyboardInterrupt:
            res = {"ok": False, "error": "KeyboardInterrupt"}
        except Exception as e:
            res = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        finally:
            self.busy = False
        self.send(dict(res, type="result", id=mid))
        self.current_id = None

    def serve(self):
        threading.Thread(target=self._reader, name="proxy-reader", daemon=True).start()
        self.send({"type": "ready", "pid": os.getpid()})
        while True:
            try:
                msg = self._next_command()
                if msg.get("type") == "_cleanup_streams":
                    self._release_streams()
                else:
                    self.dispatch(msg)
            except KeyboardInterrupt:
                continue  # stray interrupt while idle


def worker_main():
    # Keep private copies of the protocol pipes, then point fd 0/1 elsewhere so
    # that C extensions or subprocesses cannot corrupt the protocol stream.
    in_fd, out_fd = os.dup(0), os.dup(1)
    if os.name == "nt":
        import msvcrt
        msvcrt.setmode(in_fd, os.O_BINARY)
        msvcrt.setmode(out_fd, os.O_BINARY)
    null_fd = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null_fd, 0)
    os.close(null_fd)
    os.dup2(2, 1)  # fd-level stdout goes to stderr, which the server forwards
    Worker(os.fdopen(in_fd, "rb"), os.fdopen(out_fd, "wb")).serve()


# =============================================================================
# Server side
# =============================================================================

class Connection:
    def __init__(self, sock, addr):
        self.sock = sock
        self.addr = addr
        self.rfile = sock.makefile("rb")
        self.closed = False
        self._send_lock = threading.Lock()

    def send(self, msg):
        if self.closed:
            return False
        try:
            data = encode_frame(msg)
            with self._send_lock:
                self.sock.sendall(data)
            return True
        except OSError:
            self.closed = True
            return False

    def recv(self):
        return read_frame(self.rfile)

    def close(self):
        self.closed = True
        for closer in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.rfile.close, self.sock.close):
            try:
                closer()
            except OSError:
                pass


class Session:
    """A worker process plus routing of its messages to the attached client."""

    _ids = itertools.count(1)

    def __init__(self, server):
        self.server = server
        self.id = next(self._ids)
        self.name = None
        self.daemon = False
        self.conn = None
        self.alive = True
        self.started = time.time()
        self.lock = threading.RLock()
        self._stdin_lock = threading.Lock()
        self.backlog = collections.deque(maxlen=BACKLOG_LIMIT)

        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
        env.pop(TOKEN_ENV, None)
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        if MEMORY_SOURCE is None:
            worker_command = [sys.executable, THIS_FILE, "--worker"]
        else:
            worker_command = [sys.executable, "-c", MEMORY_WORKER_BOOTSTRAP]
        self.proc = subprocess.Popen(
            worker_command,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=server.workdir, env=env, **kwargs)
        if MEMORY_SOURCE is not None:
            source = MEMORY_SOURCE.encode("utf-8")
            try:
                self.proc.stdin.write(len(source).to_bytes(8, "big"))
                self.proc.stdin.write(source)
                self.proc.stdin.flush()
            except OSError:
                self.proc.kill()
                self.proc.wait()
                self.proc.stdin.close()
                self.proc.stdout.close()
                self.proc.stderr.close()
                raise
        threading.Thread(target=self._pump_messages, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        log.info("started worker pid=%s for %s", self.proc.pid, self.label)

    @property
    def label(self):
        return self.name or f"session-{self.id}"

    def send_to_worker(self, msg):
        data = encode_frame(msg)
        with self._stdin_lock:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def _route(self, msg):
        with self.lock:
            if self.conn is not None and self.conn.send(msg):
                return
            if msg.get("type") == "stream_request":
                try:
                    self.send_to_worker({"type": "stream_response", "request_id": msg["request_id"],
                                         "ok": False, "error": "no client attached for stream operation"})
                except (OSError, ValueError) as error:
                    log.warning("cannot report client stream failure: %s", error)
                return
            if msg.get("type") == "stream_release":
                return
            if self.daemon:
                self.backlog.append(msg)

    def attach(self, conn):
        """Attach a connection and replay buffered output. Returns previous connection."""
        with self.lock:
            prev, self.conn = self.conn, conn
            if prev is not None and prev is not conn:
                self._disconnect_streams()
            while self.backlog:
                conn.send(self.backlog.popleft())
            return prev

    def _disconnect_streams(self):
        try:
            self.send_to_worker({"type": "stream_disconnect"})
        except (OSError, ValueError) as error:
            log.warning("cannot notify worker of client stream disconnect: %s", error)

    def detach(self, conn):
        with self.lock:
            if self.conn is conn:
                self.conn = None
                self._disconnect_streams()

    def terminate(self):
        self.server.unregister(self)
        if self.proc.poll() is None:
            log.info("killing worker pid=%s (%s)", self.proc.pid, self.label)
            try:
                self.proc.kill()
            except OSError:
                pass

    def _pump_messages(self):
        while True:
            try:
                msg = read_frame(self.proc.stdout)
            except (OSError, ValueError):
                msg = None
            if msg is None:
                break
            if msg.get("type") != "ready":
                self._route(msg)
        exit_code = self.proc.wait()
        self.alive = False
        self.server.unregister(self)
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        log.info("worker pid=%s (%s) exited with %s", self.proc.pid, self.label, exit_code)
        self._route({"type": "worker_exit", "session": self.label, "code": exit_code})

    def _pump_stderr(self):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while True:
            try:
                chunk = self.proc.stderr.read1(65536)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            text = decoder.decode(chunk)
            if text:
                self._route({"type": "output", "id": None, "stream": "stderr", "data": text})


def _reply(conn, mid, ok=True, **fields):
    conn.send(dict(fields, type="result", id=mid, ok=ok))


class ProxyServer:
    def __init__(self, host, port, token=None, workdir=None):
        self.host = host
        self.port = port
        self.token = token
        self.workdir = workdir
        self.daemons = {}
        self.lock = threading.Lock()

    # --- daemon registry ----------------------------------------------------
    def register(self, session, name):
        with self.lock:
            other = self.daemons.get(name)
            if other is not None and other is not session:
                raise ValueError(f"daemon name {name!r} is already in use")
            if session.name and self.daemons.get(session.name) is session:
                del self.daemons[session.name]
            self.daemons[name] = session
            session.name = name
            session.daemon = True

    def unregister(self, session):
        with self.lock:
            if session.name and self.daemons.get(session.name) is session:
                del self.daemons[session.name]
            session.daemon = False

    def find(self, name):
        with self.lock:
            return self.daemons.get(name)

    def list_daemons(self):
        with self.lock:
            items = sorted(self.daemons.items())
        return [{"name": name, "pid": s.proc.pid, "attached": s.conn is not None,
                 "started": s.started} for name, s in items]

    # --- connection handling ------------------------------------------------
    def _authenticate(self, conn):
        if not self.token:
            return True
        conn.sock.settimeout(30)
        try:
            msg = conn.recv()
        except (OSError, ValueError):
            msg = None
        conn.sock.settimeout(None)
        token = str((msg or {}).get("token", "")) if (msg or {}).get("type") == "auth" else ""
        if hmac.compare_digest(token.encode(), self.token.encode()):
            return True
        conn.send({"type": "error", "error": "authentication failed"})
        return False

    def handle(self, sock, addr):
        conn = Connection(sock, addr)
        session = None
        log.info("connection from %s:%s", *addr[:2])
        try:
            if not self._authenticate(conn):
                log.warning("authentication failed from %s:%s", *addr[:2])
                return
            session = Session(self)
            session.attach(conn)
            conn.send({"type": "hello", "session": session.label, "pid": session.proc.pid})
            while True:
                msg = conn.recv()
                if msg is None:
                    break
                session = self._handle_message(conn, session, msg)
        except (OSError, ValueError) as e:
            log.info("connection %s:%s error: %s", addr[0], addr[1], e)
        finally:
            if session is not None:
                session.detach(conn)
                if not session.daemon:
                    session.terminate()
                else:
                    log.info("daemon %s detached", session.label)
            conn.close()
            log.info("connection from %s:%s closed", *addr[:2])

    def _handle_message(self, conn, session, msg):
        kind = msg.get("type")
        mid = msg.get("id")

        if kind == "stream_response":
            with session.lock:
                if session.conn is conn and session.alive:
                    try:
                        session.send_to_worker(msg)
                    except (OSError, ValueError) as error:
                        log.warning("cannot forward client stream response: %s", error)
            return session

        if kind == "daemon":
            if msg.get("enable", True):
                name = msg.get("name") or session.name or f"daemon-{uuid.uuid4().hex[:8]}"
                if not isinstance(name, str) or len(name) > MAX_NAME_LEN:
                    _reply(conn, mid, False, error="invalid daemon name")
                    return session
                try:
                    self.register(session, name)
                except ValueError as e:
                    _reply(conn, mid, False, error=str(e))
                    return session
                log.info("daemon mode enabled: %s", name)
                _reply(conn, mid, name=name)
            else:
                self.unregister(session)
                _reply(conn, mid)
            return session

        if kind == "list":
            _reply(conn, mid, daemons=self.list_daemons(), current=session.label)
            return session

        if kind == "attach":
            return self._attach(conn, session, msg)

        if kind == "kill":
            target = self.find(msg.get("name"))
            if target is None:
                _reply(conn, mid, False, error=f"no daemon named {msg.get('name')!r}")
            else:
                target.terminate()
                _reply(conn, mid)
            return session

        # Forwarded to the worker.
        if not session.alive:
            if kind in ("stdin", "interrupt"):
                return session
            session.detach(conn)
            session = Session(self)
            session.attach(conn)
            conn.send({"type": "notice", "message": f"previous worker exited; started {session.label}"})
        try:
            session.send_to_worker(msg)
        except (OSError, ValueError) as e:
            if mid is not None:
                _reply(conn, mid, False, error=f"worker unavailable: {e}")
        return session

    def _attach(self, conn, session, msg):
        mid = msg.get("id")
        name = msg.get("name")
        target = self.find(name)
        if target is None:
            _reply(conn, mid, False, error=f"no daemon named {name!r}")
            return session
        if target is session:
            _reply(conn, mid, name=name, switched=False)
            return session
        with target.lock:
            prev = target.conn
            if prev is not None and not prev.closed and not msg.get("force"):
                _reply(conn, mid, False, error=f"daemon {name!r} is attached to another client (use force)")
                return session
            session.detach(conn)
            if not session.daemon:
                session.terminate()
            _reply(conn, mid, name=name, pid=target.proc.pid, switched=True)
            target.attach(conn)
        if prev is not None and prev is not conn:
            prev.send({"type": "notice", "message": f"daemon {name!r} was taken over by another client"})
            prev.close()
        log.info("daemon %s attached by %s:%s", name, *conn.addr[:2])
        return target

    def serve_forever(self):
        if MEMORY_SOURCE is not None and not log.hasHandlers():
            logging.basicConfig(level=logging.INFO,
                                format="%(asctime)s %(levelname)s %(message)s")
        with socket.create_server((self.host, self.port)) as srv:
            srv.settimeout(1.0)  # lets Ctrl+C through on Windows
            log.info("pyexeproxy listening on %s:%s", self.host, self.port)
            while True:
                try:
                    sock, addr = srv.accept()
                except socket.timeout:
                    continue
                sock.settimeout(None)
                threading.Thread(target=self.handle, args=(sock, addr), daemon=True).start()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker_main()
        return

    parser = argparse.ArgumentParser(description="Remote Python execution proxy server.")
    parser.add_argument("port", type=int, nargs="?", default=DEFAULT_PORT,
                        help=f"TCP port to listen on (default: {DEFAULT_PORT})")
    parser.add_argument("--host", default="127.0.0.1",
                        help="interface to bind (default: 127.0.0.1; use 0.0.0.0 with care)")
    parser.add_argument("--token", default=os.environ.get(TOKEN_ENV),
                        help=f"shared secret clients must send (default: ${TOKEN_ENV})")
    parser.add_argument("--workdir", help="working directory for worker processes")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.token:
        log.warning("listening on %s without --token: anyone who can connect can run code", args.host)
    try:
        ProxyServer(args.host, args.port, args.token, args.workdir).serve_forever()
    except KeyboardInterrupt:
        log.info("shutting down")


if __name__ == "__main__":
    main()
