import java.net.*;
import java.io.*;
import java.nio.file.Files; // 新增
import java.nio.file.Paths; // 新增
import java.util.Arrays;    // 新增
import java.util.Base64;

import java.security.*;
import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.security.spec.PKCS8EncodedKeySpec;



public class NetPipeClient {

    private static byte[] sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(data);
    }

    private static byte[] concat(byte[] a, byte[] b) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(a);
        out.write(b);
        return out.toByteArray();
    }

    // 用私钥“加密”（作业的签名方式：encrypt digest with private key）
    private static String rsaEncryptB64(byte[] plaintext, PrivateKey privateKey) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.ENCRYPT_MODE, privateKey);
        return Base64.getEncoder().encodeToString(c.doFinal(plaintext));
    }

    // 用公钥“解密”（验证：decrypt with public key）
    private static byte[] rsaDecryptB64(String b64, PublicKey publicKey) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        c.init(Cipher.DECRYPT_MODE, publicKey);
        return c.doFinal(Base64.getDecoder().decode(b64));
    }

    private static String nowTimestamp() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        return fmt.format(new Date());
    }

    private static String PROGRAMNAME = NetPipeClient.class.getSimpleName();
    private static Arguments arguments;

    /*
     * Usage: explain how to use the program, then exit with failure status
     */
    private static void usage() {
        String indent = "";
        System.err.println(indent + "Usage: " + PROGRAMNAME + " options");
        System.err.println(indent + "Where options are:");
        indent += "    ";
        System.err.println(indent + "--host=<hostname>");
        System.err.println(indent + "--port=<portnumber>");
        // --- 新增部分 Start ---
        System.err.println(indent + "--usercert=<filename>");
        System.err.println(indent + "--cacert=<filename>");
        System.err.println(indent + "--key=<filename>");
        // --- 新增部分 End ---
        System.exit(1);
    }

    /*
     * Parse arguments on command line
     */
    private static void parseArgs(String[] args) {
        arguments = new Arguments();
        arguments.setArgumentSpec("host", "hostname");
        arguments.setArgumentSpec("port", "portnumber");

        // --- 新增部分 Start ---
        arguments.setArgumentSpec("usercert", "user certificate file");
        arguments.setArgumentSpec("cacert", "CA certificate file");
        arguments.setArgumentSpec("key", "private key file");
        // --- 新增部分 End ---

        try {
        arguments.loadArguments(args);
        } catch (IllegalArgumentException ex) {
            usage();
        }
    }

    /*
     * 核心握手逻辑：负责发送 Hello, 交换证书, 协商密钥, 验证摘要
     */
    private static SessionCipher doHandshake(Socket socket, HandshakeCertificate userCert, HandshakeCertificate caCert, HandshakeCrypto myCrypto, PrivateKey myPrivateKey) throws Exception {
        // 用于记录握手过程中所有发送和接收的消息字节，用于计算摘要
        ByteArrayOutputStream handshakeTranscript = new ByteArrayOutputStream();
        HandshakeMessage msg;

        // --- 1. 发送 ClientHello ---
        msg = new HandshakeMessage(HandshakeMessage.MessageType.CLIENTHELLO);
        // 将证书转为 Base64 字符串发送
        msg.putParameter("Certificate", Base64.getEncoder().encodeToString(userCert.getBytes()));
        msg.send(socket);
        // 记录消息到历史记录
        byte[] clientHelloBytes = msg.getBytes();   // ✅保存
        handshakeTranscript.write(msg.getBytes());

        // --- 2. 接收 ServerHello ---
        msg = HandshakeMessage.recv(socket);
        byte[] serverHelloBytes = msg.getBytes();  // ✅保存
        if (msg.getType() != HandshakeMessage.MessageType.SERVERHELLO) {
            throw new IOException("Expected SERVERHELLO message");
        }
        handshakeTranscript.write(msg.getBytes());

        // 提取并验证 Server 证书
        String serverCertStr = msg.getParameter("Certificate");
        byte[] serverCertBytes = Base64.getDecoder().decode(serverCertStr);
        HandshakeCertificate serverCert = new HandshakeCertificate(serverCertBytes);
        try {
            serverCert.verify(caCert); // 验证服务器证书是否由可信 CA 签发
        } catch (Exception e) {
            throw new IOException("Server certificate validation failed", e);
        }

        // --- 3. 发送 Session (密钥协商) ---
        // 生成 128 位 AES 会话密钥
        SessionKey sessionKey = new SessionKey(128);
        // 生成 SessionCipher (会自动生成 IV)
        SessionCipher sessionCipher = new SessionCipher(sessionKey);

        // 使用 Server 的公钥加密 SessionKey 和 IV
        HandshakeCrypto serverCrypto = new HandshakeCrypto(serverCert);
        byte[] encryptedKey = serverCrypto.encrypt(sessionKey.getKeyBytes());
        byte[] encryptedIV = serverCrypto.encrypt(sessionCipher.getIVBytes());

        msg = new HandshakeMessage(HandshakeMessage.MessageType.SESSION);
        msg.putParameter("SessionKey", Base64.getEncoder().encodeToString(encryptedKey));
        msg.putParameter("SessionIV", Base64.getEncoder().encodeToString(encryptedIV));
        msg.send(socket);
        byte[] sessionBytes = msg.getBytes();      // ✅保存
        handshakeTranscript.write(msg.getBytes());


        // --- 4. 接收 ServerFinished ---
        msg = HandshakeMessage.recv(socket);
        if (msg.getType() != HandshakeMessage.MessageType.SERVERFINISHED) {
            throw new IOException("Expected SERVERFINISHED message");
        }

        // 1) 计算 expected digest：只对 ServerHello 做 SHA-256
        byte[] expectedDigest = sha256(serverHelloBytes);

        // 2) 取出 Signature，并用 server 公钥解密得到 digest
        String ServerSigB64 = msg.getParameter("Signature");
        if (ServerSigB64 == null) {
            throw new IOException("SERVERFINISHED missing Signature");
        }
        byte[] gotDigest = rsaDecryptB64(ServerSigB64, serverCert.getPublicKey());

        // 3) 比较 digest
        if (!Arrays.equals(expectedDigest, gotDigest)) {
            throw new IOException("Handshake failed: Server digest mismatch.");
        }

        // 4) 解密并检查 TimeStamp（至少要存在且能解密）
        String ServerTsB64 = msg.getParameter("TimeStamp");
        if (ServerTsB64 == null) {
            throw new IOException("SERVERFINISHED missing TimeStamp");
        }
        byte[] tsBytes = rsaDecryptB64(ServerTsB64, serverCert.getPublicKey());
        String ts = new String(tsBytes, StandardCharsets.UTF_8);

//        // 验证 Server 发来的摘要
//        // Server 的摘要应该包含直到 ClientFinished 所有的历史
//        HandshakeDigest serverDigest = new HandshakeDigest();
//        serverDigest.update(handshakeTranscript.toByteArray());
//        byte[] expectedHash = serverDigest.digest();
//
//        String receivedHashStr = msg.getParameter("Signature");
//        byte[] receivedHash = Base64.getDecoder().decode(receivedHashStr);
//
//        if (!Arrays.equals(expectedHash, receivedHash)) {
//            throw new IOException("Handshake failed: Server digest mismatch. Integrity check failed.");
//        }

        // --- 5. 发送 ClientFinished ---

        // spec: ClientFinished 只覆盖 ClientHello + Session
        byte[] clientDigest = sha256(concat(clientHelloBytes, sessionBytes));

        String clientSigB64 = rsaEncryptB64(clientDigest, myPrivateKey);
        String clientTsB64 = rsaEncryptB64(nowTimestamp().getBytes(StandardCharsets.UTF_8), myPrivateKey);

        msg = new HandshakeMessage(HandshakeMessage.MessageType.CLIENTFINISHED);
        msg.putParameter("Signature", clientSigB64);
        msg.putParameter("TimeStamp", clientTsB64);
        msg.send(socket);

        // 计算目前为止的历史摘要
//        HandshakeDigest clientDigest = new HandshakeDigest();
//        clientDigest.update(handshakeTranscript.toByteArray());
//        byte[] clientHash = clientDigest.digest();
//
//        msg = new HandshakeMessage(HandshakeMessage.MessageType.CLIENTFINISHED);
//        msg.putParameter("Signature", Base64.getEncoder().encodeToString(clientHash));
//        msg.send(socket);
//        handshakeTranscript.write(msg.getBytes()); // 注意：Finished 消息本身也要加入历史，供 Server 验证

        return sessionCipher;
    }

    /*
     * Main program.
     * Parse arguments on command line, connect to server,
     * and call forwarder to forward data between streams.
     */
    public static void main( String[] args) {
        Socket socket = null;

        parseArgs(args);
        String host = arguments.get("host");
        int port = Integer.parseInt(arguments.get("port"));

        // --- 新增代码：加载证书和密钥 ---
        HandshakeCertificate userCert = null;
        HandshakeCertificate caCert = null;
        HandshakeCrypto myCrypto = null;
        PrivateKey myPrivateKey = null;
        try {
            // 1. 加载用户证书 (发送给服务器证明我是谁)
            // HandshakeCertificate 支持直接从 InputStream 读取
            FileInputStream userCertStream = new FileInputStream(arguments.get("usercert"));
            userCert = new HandshakeCertificate(userCertStream);

            // 2. 加载 CA 证书 (用于验证服务器是谁)
            FileInputStream caCertStream = new FileInputStream(arguments.get("cacert"));
            caCert = new HandshakeCertificate(caCertStream);

            // 3. 加载私钥 (用于解密会话密钥或签名)
            // 私钥需要读成 byte[]，然后传给 HandshakeCrypto
            byte[] keyBytes = Files.readAllBytes(Paths.get(arguments.get("key")));
            myCrypto = new HandshakeCrypto(keyBytes);

            myPrivateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));


        } catch (Exception ex) {
            System.err.println("Error loading certificates or keys: " + ex.getMessage());
            System.exit(1);
        }
        // -----------------------------

        try {
            socket = new Socket(host, port);
        } catch (IOException ex) {
            System.err.printf("Can't connect to server at %s:%d\n", host, port);
            System.exit(1);
        }



        try {
            // 1. 执行握手
            SessionCipher sessionCipher = doHandshake(socket, userCert, caCert, myCrypto, myPrivateKey);

            // 2. 使用握手得到的 cipher 包装 Socket 流
            // 注意：加密输出流，解密输入流
            InputStream decryptedIn = sessionCipher.openDecryptedInputStream(socket.getInputStream());
            OutputStream encryptedOut = sessionCipher.openEncryptedOutputStream(socket.getOutputStream());

            // 3. 启动转发器
            Forwarder.forwardStreams(System.in, System.out, decryptedIn, encryptedOut, socket);

        } catch (Exception ex) {
            System.err.println("Handshake or forwarding error: " + ex.getMessage());
//            ex.printStackTrace(); // 调试时打印堆栈很有用
            System.exit(1);
        }
    }


}
