import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import javax.crypto.Cipher;

public class HandshakeCrypto {

	// 使用 Key 接口，它可以同时引用 PrivateKey 和 PublicKey
	private Key key;

	// 指定加密算法
	private static final String ALGORITHM = "RSA";

	/*
	 * Constructor to create an instance for encryption/decryption with a public key.
	 * The public key is given as a X509 certificate.
	 */
	public HandshakeCrypto(HandshakeCertificate handshakeCertificate) {
		try {
			// 假设 HandshakeCertificate 类有一个 getCertificate() 方法返回 X509Certificate
			// 或者类似的 getter 来获取内部的证书对象
			X509Certificate cert = handshakeCertificate.getCertificate();
			this.key = cert.getPublicKey();
		} catch (Exception e) {
			e.printStackTrace();
			throw new RuntimeException("Error extracting public key from certificate", e);
		}
	}

	/*
	 * Constructor to create an instance for encryption/decryption with a private key.
	 * The private key is given as a byte array in PKCS8/DER format.
	 */

	public HandshakeCrypto(byte[] keybytes) {
		try {
			// 使用 PKCS8EncodedKeySpec 来处理 PKCS#8 格式的私钥数据
			PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keybytes);
			KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
			this.key = keyFactory.generatePrivate(keySpec);
		} catch (Exception e) {
			e.printStackTrace();
			throw new RuntimeException("Error loading private key", e);
		}
	}

	/*
	 * Decrypt byte array with the key, return result as a byte array
	 */
    public byte[] decrypt(byte[] ciphertext) {
		try {
			// 初始化 Cipher 为解密模式
			Cipher cipher = Cipher.getInstance(ALGORITHM);
			cipher.init(Cipher.DECRYPT_MODE, this.key);
			return cipher.doFinal(ciphertext);
		} catch (Exception e) {
			e.printStackTrace();
			throw new RuntimeException("Decryption failed", e);
		}
    }

	/*
	 * Encrypt byte array with the key, return result as a byte array
	 */
    public byte [] encrypt(byte[] plaintext) {
		try {
			// 初始化 Cipher 为加密模式
			Cipher cipher = Cipher.getInstance(ALGORITHM);
			cipher.init(Cipher.ENCRYPT_MODE, this.key);
			return cipher.doFinal(plaintext);
		} catch (Exception e) {
			e.printStackTrace();
			throw new RuntimeException("Encryption failed", e);
		}
    }
}
