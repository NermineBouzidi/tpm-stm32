import sys
import struct
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization

if len(sys.argv) != 2:
    sys.exit("usage: py tools\\sign_app.py <application_app.bin>")

path = sys.argv[1]
data = open(path, "rb").read()

priv = serialization.load_pem_private_key(open("keys/private_key.pem", "rb").read(), None)

der_sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
r, s = decode_dss_signature(der_sig)
sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")        # raw 64 bytes: r || s

# Signature block: size (4 bytes) + reserved (4 bytes) + signature (64 bytes) = 72 bytes
block = struct.pack("<II", len(data), 0) + sig
open(path + ".sig", "wb").write(block)

# Check on the PC that the signature is valid
priv.public_key().verify(der_sig, data, ec.ECDSA(hashes.SHA256()))

print("application size :", len(data), "bytes")
print("sha256           :", hashlib.sha256(data).hexdigest())
print("signature        :", sig.hex())
print("written          :", path + ".sig", "(", len(block), "bytes )")
print("self-check       : OK")