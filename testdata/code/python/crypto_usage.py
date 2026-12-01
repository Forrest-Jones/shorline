import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric import mlkem
from Crypto.Cipher import DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
eck = ec.generate_private_key(ec.SECP384R1())
sig = eck.sign(b"msg", ec.ECDSA(hashes.SHA256()))
shared = eck.exchange(ec.ECDH(), peer)
edk = ed25519.Ed25519PrivateKey.generate()
xk = x25519.X25519PrivateKey.generate()
ct = key.public_key().encrypt(b"m", padding.OAEP(mgf=None, algorithm=None, label=None))
digest = hashlib.md5(b"x").hexdigest()
legacy = hashlib.sha1(b"x").hexdigest()
c = DES3.new(k, DES3.MODE_CBC)
weak = RSA.generate(1024)
# rsa.generate_private_key(public_exponent=3, key_size=512)  <- comment, low confidence
pq = mlkem.MLKEM768PrivateKey.generate()
