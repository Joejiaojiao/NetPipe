import java.io.InputStream;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SignatureException;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.security.PublicKey;

/*
 * HandshakeCertificate class represents X509 certificates exchanged
 * during initial handshake
 */
public class HandshakeCertificate {

    private X509Certificate certificate;

    public PublicKey getPublicKey() {
        return this.certificate.getPublicKey();
    }

    /*
     * Constructor to create a certificate from data read on an input stream.
     * The data is DER-encoded, in binary or Base64 encoding (PEM format).
     */
    HandshakeCertificate(InputStream instream) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            this.certificate = (X509Certificate) factory.generateCertificate(instream);
        } catch (CertificateException e) {
            // 由于构造函数签名不允许抛出 Checked Exception，
            // 在实际项目中通常会包装为 RuntimeException 或记录日志。
            // 为了作业的简单性，这里抛出 IllegalArgumentException
            throw new IllegalArgumentException("Failed to generate certificate from input stream", e);
        }
    }

    /*
     * Constructor to create a certificate from its encoded representation
     * given as a byte array
     */
    HandshakeCertificate(byte[] certbytes) {
        this(new ByteArrayInputStream(certbytes));
    }

    /*
     * Return the encoded representation of certificate as a byte array
     */
    public byte[] getBytes() {
        try {
            return certificate.getEncoded();
        } catch (CertificateEncodingException e) {
            return new byte[0];
        }
    }

    /*
     * Return the X509 certificate
     */
    public X509Certificate getCertificate() {
        return this.certificate;
    }

    /*
     * Cryptographically validate a certificate.
     * Throw relevant exception if validation fails.
     */
    public void verify(HandshakeCertificate cacert) throws CertificateException, NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        // 使用 CA 证书的公钥来验证当前证书的签名
        // 如果验证失败，verify 方法会抛出上述异常中的一种
        X509Certificate caCert = cacert.getCertificate();
        try {
            this.certificate.verify(caCert.getPublicKey());
        } catch (NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
    }

    /*
     * Return CN (Common Name) of subject
     */
    public String getCN() {
        return getSubjectField("CN=");
    }

    /*
     * return email address of subject
     */
    public String getEmail() {
        // 1. 尝试使用标准字段名查找
        String email = getSubjectField("EMAILADDRESS=");

        // 2. 如果没找到，尝试使用 OID 查找 (OpenSSL 生成的证书常以此形式存储)
        if (email == null) {
            email = getSubjectField("1.2.840.113549.1.9.1=");
        }

        // 3. 如果找到了，检查是否是 Hex 编码 (以 # 开头)
        if (email != null && email.startsWith("#")) {
            email = decodeHex(email);
        }

        return email;
    }

    /*
     * Helper method: Extract value from Subject DN string based on prefix
     */
    private String getSubjectField(String fieldPrefix) {
        if (this.certificate == null) {
            return null;
        }
        // 获取 Subject DN
        String subjectDN = this.certificate.getSubjectX500Principal().getName();

        // 正则说明：
        // fieldPrefix: 匹配前缀 (如 "EMAILADDRESS=")
        // ([^,]+): 捕获组1，匹配除了逗号以外的所有字符 (这是我们要的值)
        // (?:,|$): 非捕获组，匹配逗号或者字符串结尾 (作为结束边界)
        Pattern pattern = Pattern.compile(fieldPrefix + "([^,]+)(?:,|$)", Pattern.CASE_INSENSITIVE);
        Matcher matcher = pattern.matcher(subjectDN);

        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        return null;
    }

    /*
     * Helper method: Decode Hex string and strip ASN.1 DER header if present
     */
    private String decodeHex(String hexString) {
        try {
            // 去掉开头的 '#'
            String hex = hexString.substring(1);
            int len = hex.length();
            byte[] data = new byte[len / 2];

            // 十六进制转字节数组
            for (int i = 0; i < len; i += 2) {
                data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                        + Character.digit(hex.charAt(i+1), 16));
            }

            // --- 关键修复：去除 ASN.1 DER 头部 (Tag + Length) ---
            // 报错中的乱码就是 data[0] 和 data[1] 造成的
            if (data.length > 2) {
                int tag = data[0] & 0xFF;     // 第1字节: Tag (比如 0x16 是 IA5String)
                int length = data[1] & 0xFF;  // 第2字节: Length (字符串长度)

                // 检查：如果第二字节标明的长度 == 剩余数据的长度
                // 说明这是一个标准的 ASN.1 结构，我们需要跳过前两个字节
                if (length == (data.length - 2)) {
                    return new String(data, 2, length, java.nio.charset.StandardCharsets.UTF_8);
                }
            }
            // ----------------------------------------------------

            // 如果不是 ASN.1 结构，或者是纯文本的 Hex，直接转换
            return new String(data, java.nio.charset.StandardCharsets.UTF_8);

        } catch (Exception e) {
            // 解码失败，返回 null 或者原始字符串，视情况而定
            // 这里为了安全起见返回 null
            return null;
        }
    }
}