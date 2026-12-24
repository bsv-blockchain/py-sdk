from collections import namedtuple
from typing import Optional

from .constants import NUMBER_BYTE_LENGTH

Point = namedtuple("Point", "x y")

EllipticCurve = namedtuple("EllipticCurve", "name p a b g n h")
curve = EllipticCurve(
    name="Secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    g=Point(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
)

# Crypto backend: _bsv_native (direct libsecp256k1) → pure Python fallback
from .native import NATIVE_AVAILABLE
from .native import NATIVE_MODULE as _bsv_native

_CRYPTO_BACKEND = "native" if NATIVE_AVAILABLE else "python"


def _point_to_pubkey_bytes(point: Point) -> bytes:
    x_bytes = point.x.to_bytes(32, "big")
    y_bytes = point.y.to_bytes(32, "big")
    return b"\x04" + x_bytes + y_bytes


def on_curve(point: Optional[Point]) -> bool:
    """
    :returns: True if the given point lies on the elliptic curve
    """
    if point is None:
        # None represents the point at infinity.
        return True
    x, y = point
    return (y * y - x * x * x - curve.a * x - curve.b) % curve.p == 0


def _require_on_curve(point: Optional[Point]) -> None:
    if not on_curve(point):
        raise ValueError("point is not on the curve")


def curve_negative(point: Optional[Point]) -> Optional[Point]:
    """
    :returns: -point
    """
    _require_on_curve(point)
    if point is None:
        # the point at infinity is its own negative
        return None
    x, y = point
    r = Point(x, -y % curve.p)
    _require_on_curve(r)
    return r


def _py_point_add(p: Optional[Point], q: Optional[Point]) -> Optional[Point]:
    if p is None:
        return q
    if q is None:
        return p
    if p.x == q.x:
        if p.y == q.y:
            if p.y == 0:
                return None
            lam = (3 * p.x * p.x + curve.a) * pow(2 * p.y, -1, curve.p) % curve.p
        else:
            return None
    else:
        lam = (q.y - p.y) * pow(q.x - p.x, -1, curve.p) % curve.p
    x3 = (lam * lam - p.x - q.x) % curve.p
    y3 = (lam * (p.x - x3) - p.y) % curve.p
    return Point(x3, y3)


def curve_add(p: Optional[Point], q: Optional[Point]) -> Optional[Point]:
    """
    :returns: the result of p + q according to the group law
    """
    _require_on_curve(p)
    _require_on_curve(q)
    if p is None:
        # adding the point at infinity leaves q unchanged
        return q
    if q is None:
        # adding the point at infinity leaves p unchanged
        return p
    if p == curve_negative(q):
        # p is the negative of q, so the sum is the point at infinity
        return None
    # p != -q
    if _CRYPTO_BACKEND == "native":
        pk_p = _point_to_pubkey_bytes(p)
        pk_q = _point_to_pubkey_bytes(q)
        combined = _bsv_native.pubkey_combine([pk_p, pk_q], False)
        x = int.from_bytes(combined[1:33], "big")
        y = int.from_bytes(combined[33:65], "big")
        r = Point(x, y)
    else:
        r = _py_point_add(p, q)
    _require_on_curve(r)
    return r


def curve_multiply(scalar: int, point: Optional[Point]) -> Optional[Point]:
    """
    multiply the given point by a scalar
    """
    _require_on_curve(point)
    if scalar % curve.n == 0 or point is None:
        return None
    if scalar < 0:
        # multiplying by a negative scalar equals multiplying the negated point by the positive scalar
        return curve_multiply(-scalar, curve_negative(point))
    if _CRYPTO_BACKEND == "native":
        pk = _point_to_pubkey_bytes(point)
        scalar_bytes = (scalar % curve.n).to_bytes(NUMBER_BYTE_LENGTH, "big")
        result = _bsv_native.pubkey_tweak_mul(pk, scalar_bytes, False)
        x = int.from_bytes(result[1:33], "big")
        y = int.from_bytes(result[33:65], "big")
        r = Point(x, y)
    else:
        result = None
        addend = point
        s = scalar % curve.n
        while s:
            if s & 1:
                result = _py_point_add(result, addend)
            addend = _py_point_add(addend, addend)
            s >>= 1
        r = result
    _require_on_curve(r)
    return r


def curve_get_y(x: int, even: bool) -> int:
    """
    point (x, y) lies on the curve, calculate y from the given x and the parity of y
    """
    y_square = (x * x * x + curve.a * x + curve.b) % curve.p
    y = pow(y_square, (curve.p + 1) // 4, curve.p)
    y_is_even = y % 2 == 0
    return y if y_is_even == even else -y % curve.p
