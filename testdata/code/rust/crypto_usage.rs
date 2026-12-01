use rsa::{RsaPrivateKey, Pkcs1v15Encrypt};
use ring::{agreement, signature};

fn all() {
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let kx = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng);
    let d = md5::compute(b"x");
    let c = Aes128Gcm::new(&k);
    let pq = MlKem768::generate(&mut rng);
}
