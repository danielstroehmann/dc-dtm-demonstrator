"""Leaf key types: ECDSA P-256, RSA 2048 and ML-DSA (post-quantum) – keys, CSRs and the openssl commands shown."""

import subprocess
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa

from app import certs, evergreen


@pytest.mark.parametrize("key_type,cls", [("MLDSA-44", mldsa.MLDSA44PrivateKey), ("MLDSA-65", mldsa.MLDSA65PrivateKey),
                                          ("mldsa-87", mldsa.MLDSA87PrivateKey)])
def test_mldsa_keys_and_csrs(key_type, cls):
    assert isinstance(certs.new_device_key(key_type), cls)
    csr = x509.load_pem_x509_csr(certs.factory_csr("dev-1", key_type).encode())
    assert csr.is_signature_valid and csr.signature_algorithm_oid._name == "ML-DSA-" + key_type[-2:]


def test_classic_keys_keep_sha256():
    for key_type in ("P_256", "RSA_2048"):
        csr = x509.load_pem_x509_csr(certs.factory_csr("dev-1", key_type).encode())
        assert csr.is_signature_valid and csr.signature_hash_algorithm.name == "sha256"


def test_openssl_arguments_per_key_type():
    assert certs.openssl_newkey("MLDSA-65") == "ML-DSA-65"
    assert certs.openssl_newkey("RSA_2048") == "rsa:2048"
    assert certs.openssl_newkey("P_256") == "ec -pkeyopt ec_paramgen_curve:P-256"
    assert certs.openssl_genpkey("MLDSA-65") == "-algorithm ML-DSA-65"
    assert certs.openssl_genpkey("RSA_2048") == "-algorithm RSA -pkeyopt rsa_keygen_bits:2048"
    cmd = evergreen.keygen_command("dev-1", "MLDSA-65")["bash"]
    assert "openssl req -new -newkey ML-DSA-65 -nodes" in cmd


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed – the shown command is not run")
def test_the_shown_mldsa_command_runs(tmp_path):
    """The reproducible step really creates an ML-DSA CSR with a current openssl (3.5+)."""
    req = f"openssl req -new -newkey {certs.openssl_newkey('MLDSA-65')} -nodes -keyout k.pem -out r.csr -subj /CN=x"
    subprocess.run(req, shell=True, cwd=tmp_path, check=True, capture_output=True)
    csr = x509.load_pem_x509_csr((tmp_path / "r.csr").read_bytes())
    assert csr.signature_algorithm_oid._name == "ML-DSA-65"


def test_certificate_info_names_mldsa_keys():
    key = certs.new_device_key("MLDSA-65")
    from datetime import datetime, timedelta, timezone
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "leaf")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(key, None))
    assert certs.certificate_info(cert)["key_type"] == "ML-DSA-65"
    assert evergreen.KEY_TYPES["mldsa"] == "MLDSA-65" and evergreen.KEY_LABELS["mldsa"] == "ML-DSA-65"
