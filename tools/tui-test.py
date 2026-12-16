"""Exercise the TUI with frbw-agent, an offline encrypted cache and a real PTY.

Run `cargo build --locked` first. Requires Python 3 and the openssl command.
"""

import base64
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import uuid
from urllib.parse import quote

EMAIL = 'tui@example.invalid'
PASSWORD = b'disposable-tui-master-password'
SERVER = 'http://127.0.0.1:1'


def encrypt(key, text):
    iv = os.urandom(16)
    body = subprocess.check_output(
        ['openssl', 'enc', '-aes-256-cbc', '-K', key[:32].hex(), '-iv', iv.hex()],
        input=text,
    )
    mac = hmac.digest(key[32:], iv + body, 'sha256')
    return '2.' + '|'.join(base64.b64encode(part).decode() for part in (iv, body, mac))


def fixture(cache):
    key = os.urandom(64)
    master = hashlib.pbkdf2_hmac('sha256', PASSWORD, EMAIL.encode(), 5000)
    stretched = b''.join(hmac.digest(master, label + b'\x01', 'sha256') for label in (b'enc', b'mac'))

    def item(name, user, password, host, protected=False):
        return dict(id=str(uuid.uuid4()), name=encrypt(key, name), fields=[], history=[],
                    master_password_reprompt=int(protected), favorite=protected,
                    data={'Login': dict(username=encrypt(key, user), password=encrypt(key, password),
                                        uris=[dict(uri=encrypt(key, host))])})

    regular = item(b'Duplicate', b'alpha', b'first-secret', b'https://first.invalid')
    protected = item(b'Duplicate', b'bravo', b'protected-secret', b'https://second.invalid', True)
    # Even if sync delivered the same ciphertext as metadata elsewhere, the
    # agent must refuse to decrypt it without prompting while browsing.
    regular['data']['Login']['uris'].append(dict(uri=protected['data']['Login']['password']))
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(dict(
        access_token='unused', refresh_token='unused', kdf=0, iterations=5000,
        protected_key=encrypt(stretched, key), protected_private_key=encrypt(key, b'not used'),
        protected_org_keys={}, user_id=str(uuid.uuid4()), entries=[regular, protected],
    )))


class Terminal:
    def __init__(self, cli, env):
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 110, 0, 0))
        self.original = termios.tcgetattr(self.slave)
        self.process = subprocess.Popen([cli, 'tui'], env=env, stdin=self.slave, stdout=self.slave, stderr=self.slave)
        self.output = bytearray()
        self.pending_escape = b''

    def send(self, keys):
        self.output.clear()
        os.write(self.master, keys)

    def expect(self, text):
        deadline = time.monotonic() + 10
        while text not in self.output:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
                raise AssertionError((text, bytes(self.output[:700]) + b'...' + bytes(self.output[-700:])))
            try:
                data = os.read(self.master, 65536)
                self.output.extend(data)
                # Answer the cursor position query a real terminal handles.
                control = self.pending_escape + data
                for _ in range(control.count(b'\x1b[6n')):
                    os.write(self.master, b'\x1b[1;1R')
                self.pending_escape = control[-3:]
            except OSError as error:
                if error.errno == errno.EIO:
                    raise AssertionError((text, bytes(self.output[:700]) + b'...' + bytes(self.output[-700:]))) from error
                raise

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=10)
        os.close(self.master)
        os.close(self.slave)


def test(home):
    profile = uuid.uuid4().hex[:8]
    binaries = Path(os.getenv('FRBW_TEST_BIN', 'target/debug')).resolve()
    cli = binaries / 'frbw'
    env = dict(os.environ, HOME=str(home), TMPDIR=str(home), FRBW_PROFILE=profile,
               FRBW_AGENT=str(binaries / 'frbw-agent'), TERM='xterm-256color')
    for key in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_RUNTIME_DIR'):
        env[key] = str(home)
    for key in ('FRBW_TTY', 'DISPLAY', 'WAYLAND_DISPLAY'):
        env.pop(key, None)
    directory = 'frbw-' + profile
    cache = home / 'Library' / 'Caches' / directory if sys.platform == 'darwin' else home / directory
    fixture(cache / f'{quote(SERVER, safe="")}:{EMAIL}.json')
    prompts = home / 'prompts'
    pinentry = home / 'pinentry'
    pinentry.write_text('#!/bin/sh\necho OK\nwhile read -r line; do\n'
                        f'if [ "$line" = GETPIN ]; then echo prompt >> "{prompts}"; echo D {PASSWORD.decode()}; fi\n'
                        'echo OK\ndone\n')
    pinentry.chmod(0o700)
    editor = home / 'editor'
    editor.write_text('#!/bin/sh\n[ -t 0 ] || exit 1\nIFS= read -r password < "$1"\n'
                      '[ "$password" = first-secret ] || exit 2\necho EDITED_EXACT_ITEM\n')
    editor.chmod(0o700)
    env.update(VISUAL=str(editor))

    def run(*args, **kwargs):
        return subprocess.run([cli, *args], env=env, timeout=15, **kwargs)

    for key, value in [('email', EMAIL), ('base_url', SERVER), ('pinentry', str(pinentry)), ('sync_interval', '0')]:
        run('config', 'set', key, value, check=True)
    non_tty = run('tui', stdin=subprocess.DEVNULL, capture_output=True)
    assert non_tty.returncode != 0 and b'needs an interactive terminal' in non_tty.stderr
    term = Terminal(cli, env)
    try:
        term.expect(b'bravo')
        assert prompts.read_text().splitlines() == ['prompt']
        assert b'protected-secret' not in term.output and b'first-secret' not in term.output
        term.send(b"'second.invalid")
        term.expect(b'1/2')
        term.send(b'\t\x1b[B')  # fields, then password
        time.sleep(0.3)
        assert prompts.read_text().splitlines() == ['prompt']
        term.send(b'\x12')  # reveal
        term.expect(b'protected-secret')
        assert prompts.read_text().splitlines() == ['prompt', 'prompt']
        term.output.clear()
        run('lock', check=True)
        term.expect(b'Vault locked')
        assert b'protected-secret' not in term.output
        term.send(b'\r')
        term.expect(b'bravo')
        term.send(b'\x1b')  # clear filter
        term.expect(b'2/2')
        # Edit must use the selected UUID, not fall back to the duplicate by name.
        term.send(b'^Duplicate !bravo\x05')
        term.expect(b'EDITED_EXACT_ITEM')
        term.expect(b'Editor closed')
        term.send(b'\x0c')
        assert term.process.wait(timeout=10) == 0
        assert termios.tcgetattr(term.slave) == term.original
        assert run('unlocked', capture_output=True).returncode != 0
    finally:
        term.close()
        run('stop-agent', check=True)
    print('Terminal TUI round trip passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='frbw-tui-', dir='/tmp') as tmp:
        test(Path(tmp))
