"""Run the OpenTimestamps client on Windows.

python-bitcoinlib looks for OpenSSL with ctypes.util.find_library('ssl'), which finds nothing on Windows
and crashes at import. Stamping never uses that code, so point it at the libcrypto DLL that ships with Python.
"""
import ctypes.util
import os
import sys

_orig = ctypes.util.find_library


def _find(name):
    found = _orig(name)
    if found is None and name in ("ssl", "libeay32", "ssl.35", "crypto"):
        dll = os.path.join(os.path.dirname(sys.executable), "DLLs", "libcrypto-3.dll")
        return dll if os.path.exists(dll) else None
    return found


ctypes.util.find_library = _find

from otsclient.ots import main  # noqa: E402

if __name__ == "__main__":
    sys.argv[0] = "ots"
    sys.exit(main())
