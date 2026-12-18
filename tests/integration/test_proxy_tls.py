"""TLS of the HTTPS endpoint against the real Caddy image (needs Docker; skipped without it): TLS 1.3 only,
post-quantum hybrid key exchange (X25519MLKEM768) preferred, classic groups as fallback. The client is the
openssl of the app's own base image (OpenSSL ≥ 3.5, knows ML-KEM), run in the proxy's network namespace."""
import re
import subprocess
import time
import uuid

import pytest

from tests.integration.test_proxy_redirect import DEPLOY, HOSTS, _compose, _docker_available, _write_cert

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not _docker_available(), reason="Docker is not available")]

CLIENT_IMAGE = re.search(r"^FROM (\S+)", (DEPLOY.parent / "Dockerfile").read_text(), re.M).group(1)


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    proxy_service = _compose()["services"]["proxy"]
    tls_dir = tmp_path_factory.mktemp("tls")
    _write_cert(tls_dir)
    name = f"dtm-test-tls-{uuid.uuid4().hex[:8]}"
    command = ["docker", "run", "-d", "--name", name,
               "-e", f"SITE_HOSTS={HOSTS}", "-e", "DEFAULT_SNI=192.0.2.10", "-e", "HTTPS_PORT=443",
               "--mount", f"type=bind,source={DEPLOY / 'Caddyfile'},target=/etc/caddy/Caddyfile,readonly",
               "--mount", f"type=bind,source={tls_dir},target=/tls,readonly",
               "--tmpfs", "/run/caddy-admin",
               "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges:true",
               "--entrypoint", "/bin/sh", proxy_service["image"],
               "-c", proxy_service["entrypoint"][2].replace("$$", "$")]
    try:
        subprocess.run(command, check=True, capture_output=True, timeout=180)
        deadline = time.monotonic() + 60
        while "Cipher is" not in (out := handshake(name)):
            if time.monotonic() > deadline:
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                pytest.fail(f"no TLS handshake with the proxy:\n{out}\n{logs.stdout}{logs.stderr}")
            time.sleep(1)
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)


def handshake(container: str, *options: str) -> str:
    """openssl s_client against the proxy's port 443; the output of the handshake (stdout and stderr)."""
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", f"container:{container}", "--entrypoint", "sh", CLIENT_IMAGE, "-c",
         "echo | openssl s_client -connect 127.0.0.1:443 -servername demo.local " + " ".join(options) + " 2>&1"],
        capture_output=True, text=True, timeout=120)
    return result.stdout + result.stderr


def test_default_handshake_is_tls13_with_post_quantum_key_exchange(proxy):
    out = handshake(proxy)
    assert re.search(r"Protocol\s*: TLSv1\.3", out) or "New, TLSv1.3" in out, out
    assert "Negotiated TLS1.3 group: X25519MLKEM768" in out, out


def test_tls12_is_refused(proxy):
    out = handshake(proxy, "-tls1_2")
    assert "Cipher is (NONE)" in out and "alert protocol version" in out, out


@pytest.mark.parametrize("group", ["X25519", "P-256", "P-384"])
def test_classic_groups_remain_as_fallback(proxy, group):
    out = handshake(proxy, "-tls1_3", "-groups", group)
    assert "New, TLSv1.3" in out and "Cipher is (NONE)" not in out, out


def test_other_groups_are_refused(proxy):
    out = handshake(proxy, "-tls1_3", "-groups", "P-521")
    assert "Cipher is (NONE)" in out, out
