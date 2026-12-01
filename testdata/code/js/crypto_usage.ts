import crypto from "node:crypto";
import jwt from "jsonwebtoken";

const { publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 4096,
});
const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const ecdh = crypto.createECDH("secp256k1");
const h = crypto.createHash("sha1").update("x").digest("hex");
const c = crypto.createCipheriv("aes-128-gcm", key, iv);
const c2 = crypto.createCipheriv("aes-256-gcm", key, iv);
const tok = jwt.sign(payload, priv, { algorithm: "ES256" });
const k = await crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 2048 }, true, ["encrypt"]);
const pq = crypto.generateKeyPairSync("ml-kem-768");
