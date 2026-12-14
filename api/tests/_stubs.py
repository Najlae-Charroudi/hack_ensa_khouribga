import sys, types

def install_crypto_stub():
    try:
        import cryptography  # noqa: F401
        return
    except Exception:
        pass
    for mod in [
        'cryptography','cryptography.exceptions','cryptography.hazmat','cryptography.hazmat.primitives',
        'cryptography.hazmat.primitives.hashes','cryptography.hazmat.primitives.serialization',
        'cryptography.hazmat.primitives.asymmetric','cryptography.hazmat.primitives.asymmetric.ec'
    ]:
        sys.modules.setdefault(mod, types.ModuleType(mod))
    sys.modules['cryptography.exceptions'].InvalidSignature = Exception
    class D:
        def __call__(self,*a,**k): return self
        def __getattr__(self,n): return D()
    sys.modules['cryptography.hazmat.primitives'].hashes = D()
    sys.modules['cryptography.hazmat.primitives'].serialization = D()
    ec = types.ModuleType('cryptography.hazmat.primitives.asymmetric.ec')
    ec.EllipticCurvePublicKey = object
    ec.ECDSA = lambda *a,**k: None
    ec.SECP256R1 = object
    sys.modules['cryptography.hazmat.primitives.asymmetric'].ec = ec
