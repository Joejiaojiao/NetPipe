import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;

/*
 * Skeleton code for class SessionKey
 */
class SessionKey {

    // 内部变量用于存储密钥
    private SecretKey secretKey;

    /*
     * Constructor to create a secret key of a given length
     * 构造函数 1：随机生成指定长度的 AES 密钥
     */
    public SessionKey(Integer length) {
        try {
            // 1. 获取 AES 密钥生成器
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            // 2. 初始化生成器，设置密钥长度 (例如 128, 192, 256)
            generator.init(length);
            // 3. 生成密钥并赋值给成员变量
            this.secretKey = generator.generateKey();
        } catch (NoSuchAlgorithmException e) {
            // 如果系统不支持 AES (极少见)，抛出运行时异常
            throw new RuntimeException("AES encryption algorithm not available.", e);
        }
    }

    /*
     * Constructor to create a secret key from key material
     * given as a byte array
     * 构造函数 2：从给定的字节数组中恢复密钥
     */
    public SessionKey(byte[] keybytes) {
        // 使用 SecretKeySpec 将字节数组转换为 AES SecretKey 对象
        this.secretKey = new SecretKeySpec(keybytes, "AES");
    }

    /*
     * Return the secret key
     * 返回 SecretKey 对象
     */
    public SecretKey getSecretKey() {
        return this.secretKey;
    }

    /*
     * Return the secret key encoded as a byte array
     * 返回密钥的字节数组形式 (用于网络传输)
     */
    public byte[] getKeyBytes() {
        // getEncoded() 返回密钥的原始字节
        return this.secretKey.getEncoded();
    }
}