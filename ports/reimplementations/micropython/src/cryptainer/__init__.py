"""
MicroPython flightbox: _flightbox.py is a verbatim copy of wacryptolib's cryptainer/_flightbox.py
(refreshed by vendor_dependencies.py), the other submodules implement its platform-specific utilities
and the upfront validation of its inputs (use ValidatingFlightBox rather than a bare FlightBox).
"""


def _has_arbitrary_precision_integers(one=1):
    """Return True if integers don't wrap nor overflow beyond 64 bits, as RSA and X25519 arithmetic require.

    MicroPython firmwares built with MICROPY_LONGINT_IMPL_LONGLONG (or NONE) have 64-bit integers at most, whose
    arithmetic may silently wrap: the port would then produce wrong key ciphertexts, or fail by accident."""
    try:
        big = one << 128
        return big >> 127 == 2 and (big * big) >> 255 == 2 and big - one > (one << 127)
    except (OverflowError, ValueError):  # E.g. "small int overflow" on builds without long integers
        return False


if not _has_arbitrary_precision_integers():
    raise ImportError("The MicroPython flightbox requires arbitrary-precision integers (MICROPY_LONGINT_IMPL_MPZ)")
