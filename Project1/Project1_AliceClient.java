import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class Project1_AliceClient {
    // Must match Bob:
    private static final String HOST = "127.0.0.1";
    private static final int PORT = 5001;
    private static final String ALICE_ID = "Alice";
    private static final String KAB_B64 = "qv5eF3FzwVw8N5Z4DLrFvA=="; // same as server

    public static void main(String[] args) {
        try (Socket sock = new Socket(HOST, PORT);
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            SecretKey kab = new SecretKeySpec(Base64.getDecoder().decode(KAB_B64), "AES");

            // (1) send: AliceID|NA
            String nA = nonceB64(16);
            out.println(ALICE_ID + "|" + nA);

            // (2) receive: NB|Enc_KAB(BobID|NA)
            String m2 = readLineOrThrow(in, "message 2");
            System.out.println("received message 2: " + m2);

            String[] p2 = m2.split("\\|", 2);
            if (p2.length != 2) throw new IllegalArgumentException("bad message 2");
            String nB = p2[0];
            String enc2 = p2[1];

            String plain2 = aesGcmOpenB64(enc2, kab);
            System.out.println("decrypted message 2: " + plain2);

            String[] d2 = splitExact(plain2, 2);
            String nAcheck = d2[1];
            if (!nA.equals(nAcheck)) {
                System.out.println("AUTH FAIL");
                return;
            }

            // (3) send: Enc_KAB(AliceID|NB)
            String plain3 = ALICE_ID + "|" + nB;
            String m3 = aesGcmSealB64(plain3, kab);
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
