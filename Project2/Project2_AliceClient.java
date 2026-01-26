import javax.crypto.Cipher;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class Project2_AliceClient {
    private static final String HOST = "127.0.0.1";
    private static final int PORT = 5002;
    private static final String ALICE_ID = "Alice";

    public static void main(String[] args) {
        try (Socket sock = new Socket(HOST, PORT);
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            KeyPair aliceKP = genRsa(2048);
            String alicePubB64 = b64(aliceKP.getPublic().getEncoded());

            // (1) send: AliceID|NA|AlicePubKeyB64
            String nA = nonceB64(16);
            out.println(ALICE_ID + "|" + nA + "|" + alicePubB64);

            // (2) receive: BobID|NB|BobPubKeyB64|Enc_{AlicePub}(BobID|NA)
            String m2 = readLineOrThrow(in, "message 2");
            System.out.println("received message 2: " + m2);

            String[] p2 = m2.split("\\|", 4);
            if (p2.length != 4) throw new IllegalArgumentException("bad message 2");
            String bobId = p2[0];
            String nB = p2[1];
            PublicKey bobPub = pubFromB64(p2[2]);
            String enc2 = p2[3];

            String plain2 = rsaOpenB64(enc2, aliceKP.getPrivate());
            System.out.println("decrypted message 2: " + plain2);

            String[] d2 = splitExact(plain2, 2);
            if (!bobId.equals(d2[0]) || !nA.equals(d2[1])) {
                System.out.println("AUTH FAIL");
                return;
            }

            // (3) send: Enc_{BobPub}(AliceID|NB)
            String plain3 = ALICE_ID + "|" + nB;
            String m3 = rsaSealB64(plain3, bobPub);
            out.println(m3);

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // ---------- helpers ----------
    private static final SecureRandom RNG = new SecureRandom();

    private static String readLineOrThrow(BufferedReader in, String which) throws IOException {
        String s = in.readLine();
        if (s == null) throw new EOFException("peer closed before " + which);
        return s;
    }

    private static String[] splitExact(String msg, int fields) {
        String[] p = msg.split("\\|", -1);
        if (p.length != fields) throw new IllegalArgumentException("bad field count: " + msg);
        return p;
    }

    private static String nonceB64(int bytes) {
        byte[] n = new byte[bytes];
        RNG.nextBytes(n);
        return Base64.getEncoder().encodeToString(n);
    }

    private static KeyPair genRsa(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }

    private static String b64(byte[] x) {
        return Base64.getEncoder().encodeToString(x);
    }

    private static PublicKey pubFromB64(String b64) throws Exception {
        byte[] der = Base64.getDecoder().decode(b64);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private static String rsaSealB64(String plaintext, PublicKey to) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, to);
        byte[] ct = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        return b64(ct);
    }

    private static String rsaOpenB64(String b64ct, PrivateKey priv) throws Exception {
        byte[] ct = Base64.getDecoder().decode(b64ct);
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, priv);
        byte[] pt = c.doFinal(ct);
        return new String(pt, StandardCharsets.UTF_8);
    }
}
