import javax.crypto.Cipher;
import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class Project2_BobServer {
    private static final int PORT = 5002;
    private static final String BOB_ID = "Bob";

    public static void main(String[] args) {
        try (ServerSocket ss = new ServerSocket(PORT);
             Socket sock = ss.accept();
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            KeyPair bobKP = genRsa(2048);
            String bobPubB64 = b64(bobKP.getPublic().getEncoded());

            // (1) receive: AliceID|NA|AlicePubKeyB64
            String m1 = readLineOrThrow(in, "message 1");
            System.out.println("received message 1: " + m1);

            String[] p1 = splitExact(m1, 3);
            String aliceId = p1[0];
            String nA = p1[1];
            PublicKey alicePub = pubFromB64(p1[2]);

            // (2) send: BobID|NB|BobPubKeyB64|Enc_{AlicePub}(BobID|NA)
            String nB = nonceB64(16);
            String plain2 = join(BOB_ID, nA);
            String enc2 = rsaSealB64(plain2, alicePub);

            String m2 = BOB_ID + "|" + nB + "|" + bobPubB64 + "|" + enc2;
            out.println(m2);

            // (3) receive: Enc_{BobPub}(AliceID|NB)
            String m3 = readLineOrThrow(in, "message 3");
            System.out.println("received message 3: " + m3);

            String plain3 = rsaOpenB64(m3, bobKP.getPrivate());
            System.out.println("decrypted message 3: " + plain3);

            String[] p3 = splitExact(plain3, 2);
            boolean ok = p3[0].equals(aliceId) && p3[1].equals(nB);

            System.out.println(ok ? "AUTH OK" : "AUTH FAIL");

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

    private static String join(String a, String b) {
        return a + "|" + b;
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
