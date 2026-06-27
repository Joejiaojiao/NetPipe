import javax.crypto.Cipher;
import java.net.*;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.text.SimpleDateFormat;
import java.util.*; // 包含 Base64, Arrays 等

import java.security.*;
import javax.crypto.Cipher;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.security.spec.PKCS8EncodedKeySpec;
import java.net.SocketTimeoutException;


public class NetPipeServer {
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

    private static String PROGRAMNAME = NetPipeServer.class.getSimpleName();
    private static Arguments arguments;

    /*
     * Usage: explain how to use the program, then exit with failure status
     */
    private static void usage() {
        String indent = "";
        System.err.println(indent + "Usage: " + PROGRAMNAME + " options");
        System.err.println(indent + "Where options are:");
        indent += "    ";
        System.err.println(indent + "--port=<portnumber>");
        System.err.println(indent + "--usercert=<filename>");
        System.err.println(indent + "--cacert=<filename>");
        System.err.println(indent + "--key=<filename>");
        System.exit(1);
    }

    /*
     * Parse arguments on command line
     */
    private static void parseArgs(String[] args) {
        arguments = new Arguments();
        arguments.setArgumentSpec("port", "portnumber");

        // --- 新增参数 ---
        arguments.setArgumentSpec("usercert", "user certificate file");
        arguments.setArgumentSpec("cacert", "CA certificate file");
        arguments.setArgumentSpec("key", "private key file");
        // ----------------

        try {
        arguments.loadArguments(args);
        } catch (IllegalArgumentException ex) {
            usage();
        }
    }

    /*
     * 核心握手逻辑：Server 端
     */
    private static SessionCipher doHandshake(Socket socket, HandshakeCertificate userCert, HandshakeCertificate caCert, HandshakeCrypto myCrypto, PrivateKey myPrivateKey) throws Exception {
        ByteArrayOutputStream handshakeTranscript = new ByteArrayOutputStream();
        HandshakeMessage msg;

        // --- 1. 接收 ClientHello ---
        msg = HandshakeMessage.recv(socket);
        byte[] clientHelloBytes = msg.getBytes();  // ✅保存
        if (msg.getType() != HandshakeMessage.MessageType.CLIENTHELLO) {
            throw new IOException("Expected CLIENTHELLO");
        }
        // 将收到的消息加入历史记录
        handshakeTranscript.write(msg.getBytes());

        // 提取 Client 证书并验证
        String clientCertStr = msg.getParameter("Certificate");
        byte[] clientCertBytes = Base64.getDecoder().decode(clientCertStr);
        HandshakeCertificate clientCert = new HandshakeCertificate(clientCertBytes);
        try {
            clientCert.verify(caCert); // 验证 Client 证书是否由 CA 签发
        } catch (Exception e) {
            throw new IOException("Client certificate validation failed", e);
        }

        // --- 2. 发送 ServerHello ---
        msg = new HandshakeMessage(HandshakeMessage.MessageType.SERVERHELLO);
        msg.putParameter("Certificate", Base64.getEncoder().encodeToString(userCert.getBytes()));
        msg.send(socket);
        byte[] serverHelloBytes = msg.getBytes();  // ✅保存
        handshakeTranscript.write(msg.getBytes());

        // --- 3. 接收 Session (密钥交换) ---
        msg = HandshakeMessage.recv(socket);
        byte[] sessionBytes = msg.getBytes();      // ✅保存
        if (msg.getType() != HandshakeMessage.MessageType.SESSION) {
            throw new IOException("Expected SESSION message");
        }
        handshakeTranscript.write(msg.getBytes());

        // 获取加密的 Key 和 IV
        String encKeyStr = msg.getParameter("SessionKey");
        String encIVStr = msg.getParameter("SessionIV");
        byte[] encKey = Base64.getDecoder().decode(encKeyStr);
        byte[] encIV = Base64.getDecoder().decode(encIVStr);

        // --- 关键步骤：解密 ---
        // 使用 Server 自己的私钥解密 SessionKey 和 IV
        byte[] keyBytes = myCrypto.decrypt(encKey);
        byte[] ivBytes = myCrypto.decrypt(encIV);

        // 创建 SessionCipher 对象
        SessionKey sessionKey = new SessionKey(keyBytes);
        SessionCipher sessionCipher = new SessionCipher(sessionKey, ivBytes);

        // --- 4/5. Finished 阶段：兼容两种顺序（不假设谁先发） ---

        HandshakeMessage clientFin = null;

        // 先“试探性”接收 CLIENTFINISHED（如果对方实现是 client 先发）
        int oldTimeout = socket.getSoTimeout();
        try {
            socket.setSoTimeout(200); // 200ms 探测窗口
            HandshakeMessage peek = HandshakeMessage.recv(socket);
            if (peek.getType() == HandshakeMessage.MessageType.CLIENTFINISHED) {
                clientFin = peek;
            } else {
                throw new IOException("Unexpected message type after Session: " + peek.getType());
            }
        } catch (java.net.SocketTimeoutException timeout) {
            // 没有立即收到，走“server 先发”路径
        } finally {
            socket.setSoTimeout(oldTimeout);
        }

        // 如果 client 先发了，就先验证它（仍然按 spec：ClientHello + Session）
        if (clientFin != null) {
            byte[] expectedClientDigest = sha256(concat(clientHelloBytes, sessionBytes));

            String sigB64 = clientFin.getParameter("Signature");
            if (sigB64 == null) throw new IOException("CLIENTFINISHED missing Signature");
            byte[] gotClientDigest = rsaDecryptB64(sigB64, clientCert.getPublicKey());

            if (!Arrays.equals(expectedClientDigest, gotClientDigest)) {
                throw new IOException("Handshake failed: Client digest mismatch.");
            }

            String tsB64Client = clientFin.getParameter("TimeStamp");
            if (tsB64Client == null) throw new IOException("CLIENTFINISHED missing TimeStamp");
            byte[] tsBytesClient = rsaDecryptB64(tsB64Client, clientCert.getPublicKey());
            String tsClient = new String(tsBytesClient, StandardCharsets.UTF_8);
        }

        // 发送 SERVERFINISHED（仍然按 spec：只覆盖 ServerHello）
        byte[] serverDigest = sha256(serverHelloBytes);
        String serverSigB64 = rsaEncryptB64(serverDigest, myPrivateKey);
        String tsB64Server  = rsaEncryptB64(nowTimestamp().getBytes(StandardCharsets.UTF_8), myPrivateKey);

        HandshakeMessage serverFin = new HandshakeMessage(HandshakeMessage.MessageType.SERVERFINISHED);
        serverFin.putParameter("Signature", serverSigB64);
        serverFin.putParameter("TimeStamp", tsB64Server);
        serverFin.send(socket);

        // 如果 client 没先发，则现在再接收并验证 CLIENTFINISHED
        if (clientFin == null) {
            HandshakeMessage msg2 = HandshakeMessage.recv(socket);
            if (msg2.getType() != HandshakeMessage.MessageType.CLIENTFINISHED) {
                throw new IOException("Expected CLIENTFINISHED");
            }

            byte[] expectedClientDigest = sha256(concat(clientHelloBytes, sessionBytes));

            String sigB64 = msg2.getParameter("Signature");
            if (sigB64 == null) throw new IOException("CLIENTFINISHED missing Signature");
            byte[] gotClientDigest = rsaDecryptB64(sigB64, clientCert.getPublicKey());

            if (!Arrays.equals(expectedClientDigest, gotClientDigest)) {
                throw new IOException("Handshake failed: Client digest mismatch.");
            }

            String tsB64Client = msg2.getParameter("TimeStamp");
            if (tsB64Client == null) throw new IOException("CLIENTFINISHED missing TimeStamp");
            byte[] tsBytesClient = rsaDecryptB64(tsB64Client, clientCert.getPublicKey());
            String tsClient = new String(tsBytesClient, StandardCharsets.UTF_8);
        }
        return sessionCipher;
    }

    /*
     * Main program.
     * Parse arguments on command line, wait for connection from client,
     * and call switcher to switch data between streams.
     */
    public static void main( String[] args) {
        parseArgs(args);
        ServerSocket serverSocket = null;

        int port = Integer.parseInt(arguments.get("port"));

        // --- 1. 加载证书和私钥 ---
        HandshakeCertificate userCert = null;
        HandshakeCertificate caCert = null;
        HandshakeCrypto myCrypto = null;
        PrivateKey myPrivateKey = null;

        try {
            // 加载 server 的证书
            FileInputStream userCertStream = new FileInputStream(arguments.get("usercert"));
            userCert = new HandshakeCertificate(userCertStream);

            // 加载 CA 证书
            FileInputStream caCertStream = new FileInputStream(arguments.get("cacert"));
            caCert = new HandshakeCertificate(caCertStream);

            // 加载 server 的私钥 (用于解密 session key)
            byte[] keyBytes = Files.readAllBytes(Paths.get(arguments.get("key")));
            myCrypto = new HandshakeCrypto(keyBytes);
            myPrivateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));


            serverSocket = new ServerSocket(port);
        } catch (Exception ex) {
            System.err.printf("Error initializing server: %s\n", ex.getMessage());
            System.exit(1);
        }

        Socket socket = null;
        try {
            socket = serverSocket.accept();
        } catch (IOException ex) {
            System.out.printf("Error accepting connection on port %d\n", port);
            System.exit(1);
        }
        try {
            // --- 2. 执行握手 ---
            SessionCipher sessionCipher = doHandshake(socket, userCert, caCert, myCrypto, myPrivateKey);

            // --- 3. 包装流 ---
            // sessionCipher.openDecryptedInputStream 负责解密收到的数据
            // sessionCipher.openEncryptedOutputStream 负责加密发送的数据
            InputStream decryptedIn = sessionCipher.openDecryptedInputStream(socket.getInputStream());
            OutputStream encryptedOut = sessionCipher.openEncryptedOutputStream(socket.getOutputStream());

            // --- 4. 启动转发器 (传入加密流) ---
            Forwarder.forwardStreams(System.in, System.out, decryptedIn, encryptedOut, socket);

        } catch (Exception ex) {
            System.err.println("Handshake or forwarding error: " + ex.getMessage());
//            ex.printStackTrace();
            System.exit(1);
        }
    }


}
