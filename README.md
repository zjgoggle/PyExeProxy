# Python Execution Proxy

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Tests](https://github.com/zjgoggle/PyExeProxy/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/zjgoggle/PyExeProxy/actions/workflows/tests.yml?query=branch%3Amain)
[![CI Python versions](https://img.shields.io/badge/CI%20Python-3.10%20%7C%203.12%20%7C%203.14-blue?logo=python&logoColor=white)](.github/workflows/tests.yml)
[![CI platforms](https://img.shields.io/badge/CI-Windows%20%7C%20Linux-555?logo=githubactions&logoColor=white)](.github/workflows/tests.yml)

`pyexeproxy.py` is a TCP server. For each connection it starts a child Python process (a worker) that:
- loads `.zip` packages and `.py` modules **in memory only**, so the session can import them;
- runs scripts in a persistent `__main__` namespace and streams stdout/stderr back to the client;
- asks the client for stdin when the script calls `input()` or `sys.stdin.read*()`, and accepts Ctrl+C as an interrupt;
- can run in **daemon mode**, so it keeps running after the client disconnects and can be attached again by name.

> **Security:** the server runs any code that clients send. By default it listens only on `127.0.0.1`. If you bind it to another interface, set `--token` (or `PYEXEPROXY_TOKEN`) and use it only on trusted networks.

## Installation

Python 3.10 or later is required. From a checkout, install the server and client with:

```sh
python -m pip install .
```

Run the installed commands with `pyexeproxy` and `pyexeproxy-client`. The original `python pyexeproxy.py` and `python pyexeproxy_client.py` commands also work from the checkout.

## Tests

Run the standard-library test suite with:

```sh
python -m unittest discover -s tests -v
```

After installation, run `python tests/installed_smoke.py` to check the installed commands and worker. GitHub Actions runs these checks on Windows and Linux for pushes and pull requests targeting `main`.

## Server

```
python pyexeproxy.py [PORT] [--host 127.0.0.1] [--token SECRET] [--workdir DIR] [-v]
```

The default port is **9000**. The client uses the same default, so it connects to `127.0.0.1:9000` when you don't give a target. The target can be `HOST:PORT`, `HOST`, or `PORT`.

### Running the server from memory

The server can also be started in a Python interactive console without saving
the proxy source on the server machine:

1. Copy the contents of `pyexeproxy.py` from the first line through the end of
   `ProxyServer.serve_forever`, stopping **before** `def main():`. Do not copy
   `main` or the final `if __name__ == "__main__":` block.
2. In the interactive console, paste the copied text between the delimiters
   below. The `r` prefix preserves backslashes in the source.

   ```python
   source_code = r'''
   # Paste the copied source here, without adding indentation.
   '''
   ```

3. Execute the source in the same namespace as `source_code`, then start the
   server:

   ```python
   exec(source_code)
   ProxyServer("127.0.0.1", 9000).serve_forever()
   ```

   To listen on another interface, supply a token and use only a trusted
   network, for example
   `ProxyServer("0.0.0.0", 9000, token="your-secret").serve_forever()`.
   An optional `workdir` argument sets the worker processes' working directory.
   Press Ctrl+C in the server console to stop it.

When no logging handlers are configured, memory mode configures INFO-level
logging to the console, like file mode. Existing logging handlers and levels
are left unchanged, so configure logging before starting the server if you
want a different level or destination.

The exact `source_code` variable must remain in the execution namespace when
`exec` runs. The server sends it to each new worker over a local pipe; neither
the proxy source nor worker bootstrap is saved to a file. This does not prevent
code executed by clients, Python, or imported packages from creating files.

### Internal `--worker` mode

In file mode, the server re-launches itself as `python pyexeproxy.py --worker` to create the child process for each connection (or daemon). In memory mode it starts a worker using the source sent over a pipe. These are internal modes — don't run them by hand.

In worker mode the process:
- reads commands from the server over its **stdin pipe** and writes results/output back over its **stdout pipe**, using the same length-prefixed JSON frames as the TCP protocol;
- moves those pipes to private file descriptors and points fd 0 to `/dev/null` and fd 1 to stderr, so output from C extensions or subprocesses can't corrupt the protocol stream (anything written to fd 1/2 is forwarded to the client as `stderr` output);
- replaces `sys.stdout`/`sys.stderr`/`sys.stdin` with proxies that stream output to the client and request input from it;
- installs the in-memory importer that serves packages loaded with `load_zip`/`load_module`;
- exits automatically when the server closes the pipe (e.g. the server process dies).

## Client

The client runs actions in the order you give them. If you give no actions, it starts a REPL.

```
# load packages, run a script, and keep the worker alive as daemon "job1"
python pyexeproxy_client.py --daemon job1 --zip mypkg.zip --module helpers.py=helpers --script main.py

python pyexeproxy_client.py myhost:9100 --list             # explicit host and port
python pyexeproxy_client.py --list                         # list daemons
python pyexeproxy_client.py --attach job1 -c "print(x)"    # reuse the daemon's modules and globals
python pyexeproxy_client.py --attach job1 -i               # interactive REPL in the daemon
python pyexeproxy_client.py --attach job1 --force          # take over from another attached client
python pyexeproxy_client.py --attach job1 --no-daemon      # worker stops when this client disconnects
python pyexeproxy_client.py --kill job1
```

Other options: `--reset` clears `__main__`, `--script -` reads the script from stdin, and `--token` sends the shared secret.

### Loading package source from Python

Use `ProxyClient.load_package(source, name)` to send a source string as the
`__init__.py` of a top-level package, without creating a local or remote file:

```python
from pyexeproxy_client import ProxyClient

client = ProxyClient("127.0.0.1", 9000)
try:
    source_code = "def greet(name):\n    return f'Hello, {name}!'\n"
    result = client.load_package(source_code, "mypackage")
    if not result["ok"]:
        raise RuntimeError(result["error"])
    client.run_code("import mypackage; print(mypackage.greet('Ada'))")
finally:
    client.close()
```

The package name must be a single Python identifier, not a keyword. Loading
compiles and registers the package; its source runs on import. The result has
the same shape as `load_zip`, including `ok`, `modules` on success, and `error`
on failure. A source encoding declaration is respected. To run a script string
directly instead, use `client.run_code(source_code)`.

### Client-side files and streams

Code sent with `-c` runs on the server, so ordinary file paths in that code
refer to the server's filesystem. To use a client-side file instead, bind it
to a remote variable with `--client-read NAME=PATH` or
`--client-write NAME=PATH`. These are ordered actions: attach first, bind the
stream, then run the code. Both server and client must be updated.
Restart the server and recreate any existing daemon so its worker also runs the
updated code.

`NAME` creates a Python variable in the proxy server worker's persistent
`__main__` namespace. Its value is a stream proxy connected to the client-side
file. Use the variable without quotes in remote code: `destination` refers to
the stream, while `'destination'` is a string that `serial_xfer.pull_file`
interprets as a server-side file path. Binding a name replaces any existing
variable with that name in the worker's namespace.

For example, after starting your `testcom` daemon and loading `serial_xfer`:

```powershell
# Receive from the serial device and write on the proxy client:
python .\pyexeproxy_client.py --attach testcom --client-write destination_stream=a-README.md -c "serial_xfer.pull_file(ser, '~/tmp/README.md', destination_stream)"

# Read on the proxy client and send to the serial device:
python .\pyexeproxy_client.py --attach testcom --client-read source_stream=README.md -c "serial_xfer.push_file(ser, source_stream, '~/tmp/README.md')"
```

The remote variable implements binary `read` or `write`/`sendall` and `flush`,
depending on its mode. It is not a server-side file and does not have a usable
server file descriptor or path. The current `serial_xfer.pull_file` buffers
the entire file in server memory before writing it to its destination; this
feature avoids a server-side file, not that memory usage. Its `push_file`
treats a stream as an unknown-length source; specify the complete remote
filename rather than relying on a filename inferred from a local path.

`--client-write` opens and **truncates** the destination when the binding
action runs, even if a later command fails. A failed transfer can leave an empty
or partial file. Parent directories must already exist. Files opened by these
options are closed when their bindings are released or the client exits.

Bindings remain usable across commands until released. Use
`--client-unbind NAME` as an ordered action, `%unbind NAME` in the REPL, or
`client.unbind_stream("NAME")` in Python to release one explicitly:

```powershell
python .\pyexeproxy_client.py --attach testcom --client-write destination_stream=a-README.md -c "serial_xfer.pull_file(ser, '~/tmp/README.md', destination_stream)" --client-unbind destination_stream
```

Rebinding a name releases its previous stream. Resetting the remote namespace,
switching sessions, disconnecting, or a daemon takeover releases the old
bindings too. Releasing a binding removes its original variable only if it
still refers to the bound stream; a value assigned to that name later is left
alone. Other references to the old proxy become closed and cannot be used.
Client-owned files are closed, but objects passed to `bind_stream` remain the
caller's responsibility.

Python clients can instead bind their own binary file-like object or socket:

```python
import socket
from pyexeproxy_client import ProxyClient

client = ProxyClient("127.0.0.1", 9000)
try:
    result = client.attach("testcom")
    if not result["ok"]:
        raise RuntimeError(result["error"])
    with socket.create_connection(("127.0.0.1", 9001), timeout=30) as destination:
        result = client.bind_stream("destination_stream", destination, "write")
        if not result["ok"]:
            raise RuntimeError(result["error"])
        result = client.run_code(
            "serial_xfer.pull_file(ser, '~/tmp/README.md', destination_stream)"
        )
        if not result["ok"]:
            raise RuntimeError(result["error"])
finally:
    client.close()
```

For `mode="read"`, `bind_stream` accepts an object with `read(size)` or
`recv(size)` returning bytes; for `mode="write"`, it accepts `write(data)` or
`sendall(data)`. The caller owns these objects and must close them. A socket
source must signal EOF for an unknown-length transfer to finish; a socket
destination is not automatically shut down. Operations are synchronous, so
set appropriate socket timeouts and do not rely on simultaneous full-duplex
I/O over one binding.

Bindings belong to the current client connection and remote namespace. After
disconnect or takeover, the daemon removes old bindings as soon as the current
worker command finishes; it cannot safely remove names while that command is
running. A pending stream operation fails on disconnect, and transfers are not
resumed automatically. Bind new streams after attaching.
Stream requests are served while the client is waiting for a proxy command or
input, not while it is idle at the REPL prompt or disconnected.

### Interactive mode

The client starts a REPL when you pass `-i`/`--interactive`, or when you give no actions:

```
python pyexeproxy_client.py                                      # REPL in a new worker
python pyexeproxy_client.py --attach job1 -i                     # REPL inside an existing daemon
python pyexeproxy_client.py --zip pkg.zip --script main.py -i    # run actions first, then REPL
```

- **Prompt:** `remote>>>` marks a new command and `remote...` marks a continuation line. They work like the normal Python console prompts, including multi-line blocks, but distinguish the remote session from a local console. Each line runs in the same `__main__` namespace as your scripts, so their variables and functions stay available.
- **Output:** remote stdout and stderr are streamed to your terminal while the code runs, including bytes written to `sys.stdout.buffer` and `sys.stderr.buffer`. The local output stream must support binary writes.
- **Input:** when remote code calls `input()` or reads `sys.stdin`, the client asks you for input locally and sends it back. Ctrl+Z (Windows) or Ctrl+D sends end-of-input. This also works without `-i`, for example in a script run with `--script`.
- **Ctrl+C:** interrupts the remote code that is running. At a `remote...` prompt it discards the unfinished block.
- **Leaving:** Ctrl+Z (Windows) / Ctrl+D or `%quit` disconnects. A daemon keeps running; a non-daemon worker is closed.

Proxy commands at the `remote>>>` prompt (`%help` lists them):

| Command | Action |
|---|---|
| `%load PATH [NAME]` | Load a `.zip` package or `.py` module into memory |
| `%run PATH` | Run a local script remotely |
| `%daemon [NAME]` / `%nodaemon` | Turn daemon mode on or off |
| `%attach NAME [force]` | Switch to another daemon |
| `%list` / `%kill NAME` | List daemons or kill one |
| `%reset` | Clear `__main__` |
| `%unbind NAME` | Release a client stream binding |
| `%quit` | Disconnect |

Example session:

```
remote>>> %load mypkg.zip
[pyexeproxy] loaded: mypkg, mypkg.core
remote>>> import mypkg
remote>>> for i in range(2):
remote...     print(mypkg.greet(i))
remote...
hello 0
hello 1
remote>>> name = input("name? ")
name? bob
remote>>> %daemon job1
[pyexeproxy] daemon mode enabled: job1
remote>>> %quit
```

## Behaviour notes
- When a non-daemon worker's client disconnects, the server kills the worker.
- When a client attaches to a daemon, the server closes the worker it started for that connection (unless that worker is also a daemon).
- While a daemon has no client attached, the server buffers its output (up to 10000 messages) and sends it to the next client that attaches.
- `sys.exit()` in a script ends only that script, not the worker. If the worker process itself exits, the server starts a new one when the next command arrives.
- If you load a module again, the new version replaces the old one and is used on the next `import`.

## Protocol

Every frame is a 4-byte big-endian length followed by a UTF-8 JSON object. Binary payloads are sent as base64.

| Client → server | Fields |
|---|---|
| `auth` | `token` (first message, only if the server uses a token) |
| `load_zip` | `id`, `name`, `data` (b64) |
| `load_module` | `id`, `name`, `filename`, `data` (b64) |
| `exec` | `id`, `source`, `filename`, `fresh` |
| `repl` | `id`, `source` (one line) or `reset` |
| `bind_stream` | `id`, remote variable `name`, opaque `stream_id`, `mode` (`read`/`write`) |
| `unbind_stream` | `id`, remote variable `name` |
| `stream_response` | `request_id`, `ok`, optional `data` (b64) or `error` |
| `stdin` | `data` or `eof: true` |
| `interrupt` | – |
| `daemon` | `id`, `enable`, `name` |
| `list` / `attach` / `kill` | `id`, (`name`, `force`) |

| Server → client | Fields |
|---|---|
| `hello` | `session`, `pid` |
| `result` | `id`, `ok`, `error`, plus `modules` / `more` / `exit_code` / `name` / `daemons` |
| `output` | `id`, `stream` (`stdout`/`stderr`), `data` |
| `output` (binary) | `id`, `stream`, `data_b64` (base64 bytes), `data` (compatibility warning) |
| `input_request` | `id` |
| `stream_request` | `request_id`, `stream_id`, `operation` (`read`/`write`/`flush`), `size` or `data` (b64) |
| `stream_release` | `stream_id` |
| `notice`, `worker_exit`, `error` | info |

Binary output requires updated server and client code. Older clients display a
warning instead of the binary data. Bytes are passed through to the local
stream; terminal rendering and character encoding depend on the terminal.