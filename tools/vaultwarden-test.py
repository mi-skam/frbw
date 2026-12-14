"""Run after cargo build. Requires Docker, Python 3 and cryptography."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
import uuid

from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EMAIL = 'test@example.org'
PASSWORD = b'disposable-test-password'
IMAGE = 'vaultwarden/server:1.37.5'


def b64(data):
    return base64.b64encode(data).decode()


def encrypt(key, data):
    iv = os.urandom(16)
    pad = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    body = cipher.update(pad.update(data) + pad.finalize()) + cipher.finalize()
    mac = hmac.digest(key[32:], iv + body, 'sha256')
    return '2.' + '|'.join(map(b64, [iv, body, mac]))


def register(url):
    def post(path, **data):
        req = urllib.request.Request(url + '/identity/accounts/register/' + path,
                                     json.dumps(data).encode(),
                                     {'Content-Type': 'application/json', 'Accept': 'application/json'})
        return json.load(urllib.request.urlopen(req, timeout=15))

    token = post('send-verification-email', email=EMAIL)
    key = hashlib.pbkdf2_hmac('sha256', PASSWORD, EMAIL.encode(), 600000)
    stretched = b''.join(hmac.digest(key, label + b'\x01', 'sha256') for label in (b'enc', b'mac'))
    vault = os.urandom(64)
    rsa_key = rsa.generate_private_key(65537, 2048)
    der = serialization.Encoding.DER
    priv = rsa_key.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = rsa_key.public_key().public_bytes(der, serialization.PublicFormat.SubjectPublicKeyInfo)
    post('finish', email=EMAIL, emailVerificationToken=token, kdf=0, kdfIterations=600000,
         masterPasswordHash=b64(hashlib.pbkdf2_hmac('sha256', key, PASSWORD, 1)),
         userSymmetricKey=encrypt(stretched, vault),
         userAsymmetricKeys=dict(publicKey=b64(pub), encryptedPrivateKey=encrypt(vault, priv)))
    return vault


def keyed_item(url, home, vault, cli):
    # Use a second client so that frbw cannot mask a bad write on readback.
    cache = next(Path(home).rglob('*:' + EMAIL + '.json'))
    db = json.loads(cache.read_text())
    item = os.urandom(64)
    wrapped_key = encrypt(vault, item)

    def api(path, body=None):
        req = urllib.request.Request(url + '/api/ciphers' + path,
                                     json.dumps(body).encode() if body else None,
                                     {'Authorization': 'Bearer ' + db['access_token'],
                                      'Content-Type': 'application/json'})
        return json.load(urllib.request.urlopen(req, timeout=15))

    entry = api('', dict(type=1, key=wrapped_key, name=encrypt(item, b'keyed'),
                         notes=encrypt(item, b'keyed notes'), favorite=True, reprompt=0,
                         encryptedFor=db['user_id'], login=dict(username=encrypt(item, b'owner'),
                         password=encrypt(item, b'original'), fido2Credentials=[])))
    cli('sync')
    assert cli('get', 'keyed') == 'original'
    cli('edit', 'keyed', data='changed\n\nupdated notes\n')
    cli('sync')
    assert cli('get', 'keyed') == 'changed'
    assert 'original' in cli('history', 'keyed')
    updated = api('/' + entry['id'])
    assert updated['key'] == wrapped_key and updated['favorite']
    assert updated['login']['fido2Credentials'] == []
    for value, expected in [(updated['login']['password'], b'changed'),
                            (updated['notes'], b'updated notes')]:
        assert value.startswith('2.')
        iv, body, mac = map(base64.b64decode, value[2:].split('|'))
        assert hmac.compare_digest(mac, hmac.digest(item[32:], iv + body, 'sha256'))
        decryptor = Cipher(algorithms.AES(item[:32]), modes.CBC(iv)).decryptor()
        pad = padding.PKCS7(128).unpadder()
        assert pad.update(decryptor.update(body) + decryptor.finalize()) + pad.finalize() == expected
    cli('edit', 'keyed', data='changed\n\nupdated notes\n')
    assert api('/' + entry['id'])['revisionDate'] == updated['revisionDate']
    cli('rm', 'keyed')


def test(url, home, vault):
    env = dict(os.environ, HOME=home, TMPDIR=home, FRBW_PROFILE=uuid.uuid4().hex[:8],
               PATH=str(Path(os.getenv('FRBW_TEST_BIN', 'target/debug')).resolve()) + os.pathsep + os.environ['PATH'])
    for key in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_RUNTIME_DIR'):
        env[key] = home

    def cli(*args, data='', fails=False):
        p = subprocess.run(['frbw', *args], input=data, text=True, stdout=subprocess.PIPE,
                           env=env, timeout=30)
        assert (p.returncode != 0) == fails, (args, p.returncode)
        return p.stdout.strip()

    pin = Path(home) / 'pinentry'
    pin.write_text('#!/bin/sh\necho OK\nwhile read -r line; do\n'
                   f'  if [ "$line" = GETPIN ]; then echo D {PASSWORD.decode()}; fi\n'
                   '  echo OK\ndone\n')
    pin.chmod(0o700)
    try:
        cli('config', 'set', 'base_url', url)
        cli('config', 'set', 'email', EMAIL)
        cli('config', 'set', 'pinentry', str(pin))
        cli('login')
        cli('sync')
        cli('stop-agent')
        cache = next(Path(home).rglob('*:' + EMAIL + '.json'))
        db = json.loads(cache.read_text())
        db['access_token'] = 'expired'
        cache.write_text(json.dumps(db))
        cli('sync')
        assert json.loads(cache.read_text())['access_token'] != 'expired'
        cli('add', 'test', 'user', data='first\n\nnotes\n')
        assert cli('get', 'test') == 'first'
        cli('edit', 'test', data='second\n\nupdated\n')
        generated = cli('generate', '20', 'generated')
        cli('stop-agent')
        cli('sync')
        assert cli('get', 'generated') == generated and len(generated) == 20
        assert cli('get', 'test') == 'second'
        assert 'first' in cli('history', 'test')
        cli('edit', 'test', fails=True)
        cli('sync')
        assert cli('get', 'test') == 'second'
        keyed_item(url, home, vault, cli)
        cli('rm', 'test')
        cli('rm', 'generated')
        assert not cli('ls')
        print('Vaultwarden round trip passed')
    finally:
        cli('stop-agent')


if __name__ == '__main__':
    container = subprocess.check_output(['docker', 'run', '--rm', '-d', '--tmpfs', '/data',
                                         '-p', '127.0.0.1::80', IMAGE], text=True).strip()
    try:
        host = subprocess.check_output(['docker', 'port', container, '80/tcp'], text=True).strip()
        url = 'http://' + host
        for _ in range(60):
            try:
                urllib.request.urlopen(url + '/alive', timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)
        vault = register(url)
        with tempfile.TemporaryDirectory(dir='/tmp') as home:
            test(url, home, vault)
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True)
