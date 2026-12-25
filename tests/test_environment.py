"""Reference Python environment and backend regression tests."""
import sys
from importlib.metadata import version
import pytest
from scripts import check_environment as checks


def test_python_version():
    assert sys.version_info[:2] == (3, 11)


@pytest.mark.parametrize("name,expected", [
    ("cryptography","51.0.1"), ("pytest","9.2.0"), ("numpy","2.4.6"),
    ("pandas","3.1.2"), ("matplotlib","3.11.2"), ("streamlit","1.69.0"),
    ("PyYAML","6.0.5")])
def test_package_versions(name, expected):
    assert version(name) == expected


def test_x25519_backend():
    checks.test_x25519()


def test_mlkem768_backend():
    checks.test_mlkem768()


def test_hkdf_backend():
    checks.test_hkdf()


def test_aes_gcm_backend():
    checks.test_aes_gcm()
