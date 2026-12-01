import java.security.*;
import javax.crypto.*;

public class CryptoUsage {
    void all() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        Signature s = Signature.getInstance("SHA1withRSA");
        Signature e = Signature.getInstance("SHA256withECDSA");
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Cipher r = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        MessageDigest md = MessageDigest.getInstance("MD5");
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM");
        Signature ml = Signature.getInstance("ML-DSA");
        String token = Jwts.builder().signWith(key, Jwts.SIG.RS256).compact();
    }
}
