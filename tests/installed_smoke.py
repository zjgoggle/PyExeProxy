import os
import shutil
import socket
import subprocess
import tempfile
import time


def main():
    server_command = shutil.which("pyexeproxy")
    client_command = shutil.which("pyexeproxy-client")
    if not server_command or not client_command:
        raise RuntimeError("Installed pyexeproxy commands were not found on PATH")

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    environment = os.environ.copy()
    environment.pop("PYEXEPROXY_TOKEN", None)
    with tempfile.TemporaryDirectory() as directory:
        server = subprocess.Popen(
            [server_command, str(port), "--workdir", tempfile.gettempdir()], cwd=directory, env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Installed server failed to start")
                    time.sleep(0.05)

            result = subprocess.run(
                [client_command, str(port), "-c", "print('installed worker works')"],
                cwd=directory, env=environment, capture_output=True, text=True, timeout=15,
            )
            if result.returncode or result.stdout.strip() != "installed worker works":
                raise RuntimeError(f"Installed client failed: {result.stdout} {result.stderr}")
        finally:
            if server.poll() is None:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/PID", str(server.pid), "/T", "/F"],
                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                else:
                    server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()