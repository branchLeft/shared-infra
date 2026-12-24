"""What the role's certificate authority can vouch for, asked of openssl and of Node.

Clients add the authority to the public ones, so its name constraint is all that stands between its
key and every other host they call. The authority here is built from the constraint the role's own
task states, then used to sign certificates it must not be able to stand behind. Node is asked the
way a client is: the authority comes in through NODE_EXTRA_CA_CERTS.
"""

import contextlib
import datetime
import ipaddress
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_storage_gateway import N_CA_REQ, N_SERVER_REQ, body, tls_task

PRIVATE = "10.0.1.7"
TUNNEL = "127.0.3.202"
OTHER_NAME = "api.stripe.com"
OTHER_ADDRESS = "203.0.113.9"
BY_NAME = "permitted subtree violation"
BY_SUBJECT = "excluded subtree violation"
# The directory name with nothing in it: every subject that is not empty falls under it.
ANY_SUBJECT = "dirName:"

NODE_CLIENT = """
const tls = require('node:tls');
const [port, identity] = process.argv.slice(1);
const socket = tls.connect({
  host: '127.0.0.1',
  port: Number(port),
  checkServerIdentity: (_, certificate) => tls.checkServerIdentity(identity, certificate),
}, () => { console.log('accepted'); socket.end(); });
socket.on('error', (error) => console.log('refused: ' + error.message));
"""


def rendered(value: str) -> str:
    return value.replace("{{ storage_gateway_private_address }}", PRIVATE)


def permitted_by_the_role() -> list[str]:
    stated = cast("list[str]", body(tls_task(N_CA_REQ)).get("name_constraints_permitted", []))
    return [rendered(entry) for entry in stated]


def excluded_by_the_role() -> list[str]:
    return cast("list[str]", body(tls_task(N_CA_REQ)).get("name_constraints_excluded", []))


def general_name(entry: str) -> x509.GeneralName:
    if entry == ANY_SUBJECT:
        return x509.DirectoryName(x509.Name([]))
    kind, _, value = entry.partition(":")
    if kind == "IP":
        return x509.IPAddress(ipaddress.ip_network(value))
    if kind == "DNS":
        return x509.DNSName(value)
    raise ValueError(entry)


def subject(common_name: str) -> x509.Name:
    if not common_name:
        return x509.Name([])
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


@dataclass(frozen=True)
class Leaf:
    common_name: str
    names: Sequence[x509.GeneralName]


def address(value: str) -> x509.GeneralName:
    return x509.IPAddress(ipaddress.ip_address(value))


def gateway() -> Leaf:
    """Return the server certificate as the role's request task states it."""
    stated = cast("dict[str, str]", body(tls_task(N_SERVER_REQ)).get("subject", {}))
    return Leaf(stated.get("commonName", ""), [address(PRIVATE), address(TUNNEL)])


def common_name_alone(value: str, *names: x509.GeneralName) -> tuple[Leaf, str, str]:
    return Leaf(value, list(names)), OTHER_NAME, BY_SUBJECT


# Each is (the certificate, the name the client believes it is calling, what refuses it). Node
# matches a common name when a certificate has no DNS or address name to match, and takes a
# wildcard or a closing dot there, which the DNS constraint does not reach.
MUST_BE_REFUSED = {
    "another DNS name": (Leaf("", [x509.DNSName(OTHER_NAME)]), OTHER_NAME, BY_NAME),
    "another address": (Leaf("", [address(OTHER_ADDRESS)]), OTHER_ADDRESS, BY_NAME),
    "a name in the common name alone": common_name_alone(OTHER_NAME),
    "a common name beside the gateway's address": common_name_alone(OTHER_NAME, address(PRIVATE)),
    "a wildcard common name": common_name_alone("*.stripe.com"),
    "a common name with a closing dot": common_name_alone(f"{OTHER_NAME}."),
    "a wildcard beside the gateway's address": common_name_alone("*.stripe.com", address(PRIVATE)),
    "a wildcard beside an email name": common_name_alone(
        "*.stripe.com", x509.RFC822Name("a@storage-gateway-ca.invalid")
    ),
    "a wildcard beside a web address": common_name_alone(
        "*.stripe.com", x509.UniformResourceIdentifier("https://storage-gateway-ca.invalid/")
    ),
}


class Authority:
    """A certificate authority with the role's shape and the given constraint, in a directory."""

    def __init__(
        self, directory: Path, permitted: Sequence[str], excluded: Sequence[str] = ()
    ) -> None:
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        builder = self.builder("storage-gateway-ca", self.key.public_key(), 3650)
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        if permitted:
            constraint = x509.NameConstraints(
                [general_name(e) for e in permitted],
                [general_name(e) for e in excluded] or None,
            )
            builder = builder.add_extension(constraint, True)
        self.path = directory / "ca.crt"
        self.write(self.path, builder.sign(self.key, hashes.SHA256()))

    def builder(
        self, common_name: str, public_key: ec.EllipticCurvePublicKey, days: int
    ) -> x509.CertificateBuilder:
        now = datetime.datetime.now(datetime.UTC)
        return (
            x509.CertificateBuilder()
            .subject_name(subject(common_name))
            .issuer_name(subject("storage-gateway-ca"))
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days))
        )

    @staticmethod
    def write(path: Path, certificate: x509.Certificate) -> None:
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def sign(self, leaf: Leaf) -> tuple[Path, Path]:
        key = ec.generate_private_key(ec.SECP256R1())
        builder = self.builder(leaf.common_name, key.public_key(), 30)
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        if leaf.names:
            # A certificate with no subject has to mark its names critical.
            builder = builder.add_extension(
                x509.SubjectAlternativeName(leaf.names), not leaf.common_name
            )
        certificate_path = self.directory / "leaf.crt"
        key_path = self.directory / "leaf.key"
        self.write(certificate_path, builder.sign(self.key, hashes.SHA256()))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return certificate_path, key_path


def program(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        message = f"{name} is not on PATH, so nothing here has been shown"
        raise AssertionError(message)
    return found


def openssl_says(authority: Authority, leaf: Leaf) -> str:
    certificate, _ = authority.sign(leaf)
    done = subprocess.run(  # noqa: S603 - fixed arguments and this test's own files
        [
            program("openssl"),
            "verify",
            "-purpose",
            "sslserver",
            "-CAfile",
            str(authority.path),
            str(certificate),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return "accepted" if done.returncode == 0 else f"refused: {done.stdout}{done.stderr}"


def serve_once(listener: socket.socket, context: ssl.SSLContext) -> None:
    with contextlib.suppress(OSError):
        connection, _ = listener.accept()
        with context.wrap_socket(connection, server_side=True) as served:
            served.recv(1)


def node_says(authority: Authority, leaf: Leaf, identity: str) -> str:
    certificate, key = authority.sign(leaf)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(20)
        server = threading.Thread(target=serve_once, args=(listener, context), daemon=True)
        server.start()
        done = subprocess.run(  # noqa: S603 - a fixed script and this test's own port
            [program("node"), "-e", NODE_CLIENT, str(listener.getsockname()[1]), identity],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
            env={"PATH": os.environ["PATH"], "NODE_EXTRA_CA_CERTS": str(authority.path)},
        )
        server.join(20)
    return done.stdout.strip()


class AuthorityConstraintTest(unittest.TestCase):
    def authority(self, permitted: Sequence[str], excluded: Sequence[str] = ()) -> Authority:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Authority(Path(directory.name), permitted, excluded)

    def roles_authority(self) -> Authority:
        return self.authority(permitted_by_the_role(), excluded_by_the_role())

    def test_it_permits_the_servers_own_addresses_and_one_name_nothing_has(self) -> None:
        stated = body(tls_task(N_CA_REQ))
        self.assertIs(stated.get("name_constraints_critical"), True)
        served = cast("list[str]", body(tls_task(N_SERVER_REQ))["subject_alt_name"])
        expected = [f"{rendered(name)}/32" for name in served]
        self.assertEqual(permitted_by_the_role(), [*expected, "DNS:storage-gateway-ca.invalid"])

    def test_it_excludes_every_subject_and_the_server_certificate_has_none(self) -> None:
        self.assertEqual(excluded_by_the_role(), [ANY_SUBJECT])
        served = body(tls_task(N_SERVER_REQ))
        self.assertNotIn("subject", served)
        self.assertIs(served.get("subject_alt_name_critical"), True)

    def test_openssl_accepts_the_gateway_and_refuses_every_other_name(self) -> None:
        authority = self.roles_authority()
        self.assertEqual(openssl_says(authority, gateway()), "accepted")
        for case, (leaf, _, refusal) in MUST_BE_REFUSED.items():
            with self.subTest(case):
                self.assertIn(refusal, openssl_says(authority, leaf))

    def test_node_accepts_the_gateway_and_refuses_every_other_name(self) -> None:
        authority = self.roles_authority()
        for served in (PRIVATE, TUNNEL):
            with self.subTest(served):
                self.assertEqual(node_says(authority, gateway(), served), "accepted")
        for case, (leaf, identity, refusal) in MUST_BE_REFUSED.items():
            with self.subTest(case):
                self.assertEqual(node_says(authority, leaf, identity), f"refused: {refusal}")

    def test_with_no_constraint_node_accepts_another_name(self) -> None:
        authority = self.authority([])
        leaf, identity, _ = MUST_BE_REFUSED["another DNS name"]
        self.assertEqual(node_says(authority, leaf, identity), "accepted")

    def test_with_addresses_alone_node_still_accepts_another_name(self) -> None:
        addresses = [e for e in permitted_by_the_role() if e.startswith("IP:")]
        authority = self.authority(addresses)
        leaf, identity, _ = MUST_BE_REFUSED["another DNS name"]
        self.assertEqual(node_says(authority, leaf, identity), "accepted")

    def test_with_no_excluded_subject_node_accepts_a_common_name(self) -> None:
        authority = self.authority(permitted_by_the_role())
        for case in ("a wildcard common name", "a common name with a closing dot"):
            with self.subTest(case):
                leaf, identity, _ = MUST_BE_REFUSED[case]
                self.assertEqual(node_says(authority, leaf, identity), "accepted")


if __name__ == "__main__":
    unittest.main()
