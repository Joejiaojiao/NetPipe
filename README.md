# Secure NetPipe

This project implements **Secure NetPipe**, a Java-based secure communication tool similar to `netcat`/`nc`. It creates a TCP connection between two hosts and forwards data between the terminal input/output and the network connection.

Compared with the original insecure NetPipe skeleton, this version adds a secure handshake phase and encrypts the following data transmission.

## What This Project Does

The project contains two main programs:

- `NetPipeServer.java`: waits for an incoming TCP connection.
- `NetPipeClient.java`: connects to the server and starts the secure communication session.

After the connection is created, the client and server perform a custom handshake protocol to:

1. exchange X.509 certificates;
2. verify each certificate using the CA certificate;
3. create an AES session key and IV;
4. protect the session key exchange using RSA encryption;
5. authenticate the handshake with SHA-256 digests and RSA-based signatures;
6. switch to encrypted communication using AES in CTR mode.

Once the handshake is finished, NetPipe forwards encrypted data in both directions. This makes it possible to use the program for secure terminal communication or simple file transfer.

## Main Features

- TCP client/server communication
- Mutual certificate exchange
- CA-based certificate validation
- RSA-based handshake encryption
- SHA-256 handshake digest verification
- AES/CTR/NoPadding encrypted session
- Base64 encoding for binary handshake data
- Bidirectional stream forwarding between local I/O and network socket

## Project Files

```text
.
├── NetPipeClient.java          # Secure NetPipe client
├── NetPipeServer.java          # Secure NetPipe server
├── HandshakeMessage.java       # Handshake message encoding/decoding
├── HandshakeCertificate.java   # X.509 certificate loading and validation
├── HandshakeCrypto.java        # RSA encryption/decryption helper
├── HandshakeDigest.java        # SHA-256 digest helper
├── SessionKey.java             # AES session key generation/loading
├── SessionCipher.java          # AES/CTR encrypted session streams
├── Forwarder.java              # Bidirectional stream forwarding
├── Arguments.java              # Command-line argument parser
├── FileDigest.java             # Utility for computing file digest
├── ca.pem                      # CA certificate
├── client.pem                  # Client certificate
├── client-private.der          # Client private key
├── server.pem                  # Server certificate
└── server-private.der          # Server private key
```

## Build

Compile all Java source files:

```bash
javac *.java
```

## Run

Start the server:

```bash
java NetPipeServer \
  --port=2206 \
  --usercert=server.pem \
  --cacert=ca.pem \
  --key=server-private.der
```

Start the client in another terminal:

```bash
java NetPipeClient \
  --host=localhost \
  --port=2206 \
  --usercert=client.pem \
  --cacert=ca.pem \
  --key=client-private.der
```

After both sides are running, anything typed into one terminal is sent securely to the other side.

## Example: File Transfer

On the receiver side:

```bash
java NetPipeServer \
  --port=2206 \
  --usercert=server.pem \
  --cacert=ca.pem \
  --key=server-private.der > received.txt
```

On the sender side:

```bash
cat input.txt | java NetPipeClient \
  --host=localhost \
  --port=2206 \
  --usercert=client.pem \
  --cacert=ca.pem \
  --key=client-private.der
```

## Security Design

The secure connection is established in two phases.

### 1. Handshake Phase

The client and server exchange certificates using `ClientHello` and `ServerHello` messages. The certificates are verified against the CA certificate. The client then generates an AES session key and IV, encrypts them with the server's public key, and sends them in the `Session` message.

Both sides also send `Finished` messages containing signed SHA-256 digests of their handshake messages. This checks the integrity of the handshake and authenticates both parties.

### 2. Encrypted Session Phase

After the handshake, both sides use the negotiated AES key and IV to encrypt and decrypt all traffic over the TCP connection. The encrypted streams are then passed to `Forwarder.java`, which handles bidirectional forwarding.

## Notes

- The project uses the file names required by the assignment for certificates and keys.
- The Java files do not use package declarations, so they can be compiled directly with `javac *.java`.
- The program reads certificate and key paths from command-line arguments, so the files do not need to be in a fixed directory.
