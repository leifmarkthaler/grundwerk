"""The controller's TLS (milestone B3, decision 0012 amendment 1): a dedicated local CA that signs the
controller's server certificates. Requires grundwerk[server] (cryptography).

    DIR/tls/            0700
      ca.key            0600 - the CA's private key; never leaves the controller
      ca.pem            the CA certificate - what nodes trust (carried in enrollment bundles)
      server.key        0600
      server.pem        the controller's certificate, signed by the CA, for the given hostnames

Nodes verify the controller's certificate against `ca.pem` *and* its hostname (standard TLS
verification) - an enrollment bundle names the URL. Renewal (`renew_server_certificate`) issues a new
server certificate from the same CA: enrolled nodes keep trusting it without any change. A new CA
would need every node to receive the new `ca.pem` (re-enrollment) - so the CA lives long (10 years),
server certificates short (397 days) and are renewed before they expire.

Node identity stays credential-based: TLS authenticates the controller to the node; the node
authenticates with its bearer credential. Neither attests hardware."""
import datetime
import ipaddress
import os
from typing import Dict, List

CA_DAYS = 3650
SERVER_DAYS = 397


def _dir(data_dir: str) -> str:
    d = os.path.join(data_dir, "tls")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _write(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def _key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def _pem_key(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def ensure_ca(data_dir: str, name: str = "Grundwerk local CA") -> Dict:
    """The controller's CA - created once, never replaced silently."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    d = _dir(data_dir)
    key_path, cert_path = os.path.join(d, "ca.key"), os.path.join(d, "ca.pem")
    if not os.path.exists(cert_path):
        key = _key()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=CA_DAYS))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                             crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                .sign(key, hashes.SHA256()))
        _write(key_path, _pem_key(key), 0o600)
        _write(cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return {"ca": cert_path}


def issue_server_certificate(data_dir: str, hostnames: List[str], days: int = SERVER_DAYS) -> Dict:
    """A server certificate for `hostnames` (DNS names or IP addresses), signed by the local CA."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    if not hostnames:
        raise ValueError("at least one hostname (what nodes connect to - it is verified)")
    ensure_ca(data_dir)
    d = _dir(data_dir)
    ca_key = serialization.load_pem_private_key(open(os.path.join(d, "ca.key"), "rb").read(), None)
    ca = x509.load_pem_x509_certificate(open(os.path.join(d, "ca.pem"), "rb").read())
    names = []
    for h in hostnames:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            names.append(x509.DNSName(h))
    key = _key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0])]))
            .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            # strict X.509 verification (Python 3.13's default) requires the identifiers and key usage
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _write(os.path.join(d, "server.key"), _pem_key(key), 0o600)
    _write(os.path.join(d, "server.pem"), cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return {"cert": os.path.join(d, "server.pem"), "key": os.path.join(d, "server.key"), "ca": os.path.join(d, "ca.pem"),
            "hostnames": list(hostnames), "not_after": cert.not_valid_after_utc.isoformat()}


renew_server_certificate = issue_server_certificate


def server_files(data_dir: str) -> Dict:
    d = os.path.join(data_dir, "tls")
    return {"cert": os.path.join(d, "server.pem"), "key": os.path.join(d, "server.key"), "ca": os.path.join(d, "ca.pem")}


def certificate_expiry(path: str) -> datetime.datetime:
    from cryptography import x509
    return x509.load_pem_x509_certificate(open(path, "rb").read()).not_valid_after_utc


def enrollment_bundle(url: str, code: str, ca_path: str) -> Dict:
    """What an administrator carries to a node: where the controller is, the code, the CA to trust."""
    if not url.startswith("https://"):
        raise ValueError("nodes reach the controller over https only")
    return {"format": "grundwerk-enrollment/1", "url": url.rstrip("/"), "code": code,
            "ca_pem": open(ca_path).read()}
