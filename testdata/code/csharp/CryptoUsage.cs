using System.Security.Cryptography;

class CryptoUsage {
    void All() {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecdh = ECDiffieHellman.Create();
        using var md5 = MD5.Create();
        using var sha1 = SHA1.Create();
        using var tdes = TripleDES.Create();
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    }
}
