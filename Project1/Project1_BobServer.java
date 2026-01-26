import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class Project1_BobServer {
    // Pick your own values (must match Alice):
    private static final int PORT = 5001;
    private static final String BOB_ID = "Bob";
    private static final String KAB_B64 = "qv5eF3FzwVw8N5Z4DLrFvA=="; // 16 bytes (AES-128) base64

    public static void main(String[] args) {
        try (ServerSocket ss = new ServerSocket(PORT);
             Socket sock = ss.accept();
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            SecretKey kab = new SecretKeySpec(Base64.getDecoder().decode(KAB_B64), "AES");

            // (1) receive: AliceID|NA
            String m1 = readLineOrThrow(in, "message 1");
            System.out.println("received message 1: " + m1);

            String[] p1 = splitExact(m1, 2);
            String aliceId = p1[0];
            String nA = p1[1];

            // (2) send: NB|Enc_KAB(BobID|NA)
            String nB = nonceB64(16);
            String plain2 = join(BOB_ID, nA);
            String enc2 = aesGcmSealB64(plain2, kab);
            String m2 = join(nB, enc2);
            out.println(m2);

            // (3) receive: Enc_KAB(AliceID|NB)
            String m3 = readLineOrThrow(in, "message 3");
            System.out.println("received message 3: " + m3);

            String plain3 = aesGcmOpenB64(m3, kab);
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

    // format: b64(iv) + ":" + b64(ct+tag)
    private static String aesGcmSealB64(String plaintext, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        RNG.nextBytes(iv);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        return Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(ct);
    }

    private static String aesGcmOpenB64(String payload, SecretKey key) throws Exception {
        String[] parts = payload.split(":", 2);
        if (parts.length != 2) throw new IllegalArgumentException("bad AES payload");
        byte[] iv = Base64.getDecoder().decode(parts[0]);
        byte[] ct = Base64.getDecoder().decode(parts[1]);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] pt = c.doFinal(ct);

        return new String(pt, StandardCharsets.UTF_8);
    }
}
