"""Baseline environment and package initialization test."""
import sys
import app


def test_package_metadata():
    """Verify backend app package imports correctly and exposes version."""
    assert app.__version__ == "0.1.0"


def test_python_runtime():
    """Verify runtime meets minimal Python version requirements."""
    assert sys.version_info >= (3, 11)

