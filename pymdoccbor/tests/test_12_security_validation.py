"""Adversarial verification tests for issuer trust, validityInfo, and docType."""

from datetime import datetime, timedelta, timezone

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization

from pymdoccbor.exceptions import (
    DocTypeMismatchError,
    MsoValidityError,
    TrustedRootRequired,
)
from pymdoccbor.mdoc.issuer import MdocCborIssuer
from pymdoccbor.mdoc.verifier import MdocCbor, MobileDocument
from pymdoccbor.mso.verifier import MsoVerifier
from pymdoccbor.tests.cert_data import CERT_DATA
from pymdoccbor.tests.micov_data import MICOV_DATA
from pymdoccbor.tests.pkey import PKEY
from pymdoccbor.tests.test_10_cert_chain_and_hashes import generate_test_certificates


def _issue_mdoc(doctype="org.micov.medical.1"):
    mdoc = MdocCborIssuer(
        private_key=PKEY,
        alg="ES256",
        cert_info=CERT_DATA,
    )
    mdoc.new(
        data=MICOV_DATA,
        doctype=doctype,
        validity={
            "issuance_date": "2024-12-31",
            "expiry_date": "2050-12-31",
        },
    )
    return mdoc


def test_verify_requires_trusted_roots():
    mdoc = _issue_mdoc()
    mdoc_cbor = MdocCbor()
    mdoc_cbor.loads(cbor2.dumps(mdoc.signed))

    assert mdoc_cbor.verify() is False
    assert len(mdoc_cbor.documents_invalid) == 1

    with pytest.raises(TrustedRootRequired):
        MobileDocument(**mdoc.signed["documents"][0]).verify()


def test_verify_accepts_pem_der_root_bytes():
    root_cert, ds_cert, _ = generate_test_certificates()
    mdoc = _issue_mdoc()
    issuer_auth = mdoc.signed["documents"][0]["issuerSigned"]["issuerAuth"]
    msov = MsoVerifier(issuer_auth)
    msov.x509_certificates = [ds_cert]

    pem = root_cert.public_bytes(serialization.Encoding.PEM)
    der = root_cert.public_bytes(serialization.Encoding.DER)

    assert msov.attest_public_key([pem]) == root_cert
    assert msov.attest_public_key([der]) == root_cert


def test_verify_rejects_untrusted_root():
    root_cert, ds_cert, _ = generate_test_certificates()
    other_root, _, _ = generate_test_certificates()
    mdoc = _issue_mdoc()
    issuer_auth = mdoc.signed["documents"][0]["issuerSigned"]["issuerAuth"]
    msov = MsoVerifier(issuer_auth)
    msov.x509_certificates = [ds_cert]

    with pytest.raises(ValueError, match="not signed by any trusted root"):
        msov.attest_public_key([other_root])

    assert msov.attest_public_key([root_cert]) == root_cert


def test_validity_info_expired_rejected():
    mdoc = _issue_mdoc()
    msov = MsoVerifier(mdoc.signed["documents"][0]["issuerSigned"]["issuerAuth"])
    future = datetime.now(timezone.utc) + timedelta(days=365 * 30)

    with pytest.raises(MsoValidityError, match="MSO expired"):
        msov.verify_validity_info(now=future)


def test_validity_info_not_yet_valid_rejected():
    mdoc = _issue_mdoc()
    msov = MsoVerifier(mdoc.signed["documents"][0]["issuerSigned"]["issuerAuth"])
    past = datetime(2020, 1, 1, tzinfo=timezone.utc)

    with pytest.raises(MsoValidityError, match="not yet valid"):
        msov.verify_validity_info(now=past)


def test_validity_info_within_skew_accepted():
    mdoc = _issue_mdoc()
    msov = MsoVerifier(mdoc.signed["documents"][0]["issuerSigned"]["issuerAuth"])
    validity = msov.payload_as_dict["validityInfo"]
    valid_until = validity["validUntil"]
    if isinstance(valid_until, cbor2.CBORTag):
        valid_until = valid_until.value
    if isinstance(valid_until, str):
        valid_until = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))

    just_after = valid_until + timedelta(seconds=30)
    assert msov.verify_validity_info(now=just_after, clock_skew_seconds=60) is True


def test_doctype_mismatch_rejected():
    mdoc = _issue_mdoc()
    document = cbor2.loads(cbor2.dumps(mdoc.signed["documents"][0]))
    document["docType"] = "org.iso.18013.5.1.mDL"

    with pytest.raises(DocTypeMismatchError):
        MobileDocument(**document).verify(allow_untrusted_issuer=True)

    mdoc_cbor = MdocCbor()
    tampered = cbor2.loads(cbor2.dumps(mdoc.signed))
    tampered["documents"][0]["docType"] = "org.iso.18013.5.1.mDL"
    mdoc_cbor.loads(cbor2.dumps(tampered))
    assert mdoc_cbor.verify(allow_untrusted_issuer=True) is False
    assert len(mdoc_cbor.documents_invalid) == 1
