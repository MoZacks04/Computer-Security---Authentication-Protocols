import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class Project3_BobServer {
    private static final int PORT = 5003;

    public static void main(String[] args) {
        try (ServerSocket ss = new ServerSocket(PORT);
             Socket sock = ss.accept();
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            // (1) Bob generates fresh nonce NB and sends to Alice
            String nB = nonceB64(16);
            out.println(nB);
            System.out.println("sent nonce NB: " + nB);

            // (2) Receive from Alice:
            // Format: M | NB | AlicePubKeyB64 | SigB64
            String msg = readLineOrThrow(in, "signed message");
            System.out.println("received: " + msg);

            String[] parts = msg.split("\\|", 4);
            if (parts.length != 4) throw new IllegalArgumentException("Bad format. Expected 4 fields: M|NB|Pub|Sig");

            String M = parts[0];
            String nbFromAlice = parts[1];
            String alicePubB64 = parts[2];
            String sigB64 = parts[3];

            System.out.println("message M: " + M);
            System.out.println("received NB: " + nbFromAlice);
            System.out.println("signature (base64): " + sigB64);

            // Check nonce matches the one Bob just issued (anti-replay)
            if (!nB.equals(nbFromAlice)) {
                System.out.println("VERIFY FAIL (nonce mismatch) — possible replay/attack");
                return;
            }

            // Verify signature over (M|NB)
            PublicKey alicePub = publicKeyFromB64(alicePubB64);
            byte[] data = (M + "|" + nbFromAlice).getBytes(StandardCharsets.UTF_8);
            byte[] sig = Base64.getDecoder().decode(sigB64);

            boolean ok = verifySignatureSHA256withRSA(alicePub, data, sig);
            System.out.println(ok ? "VERIFY SUCCESS ✅ (Alice authenticated)" : "VERIFY FAIL ❌");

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

    private static String nonceB64(int bytes) {
        byte[] n = new byte[bytes];
        RNG.nextBytes(n);
        return Base64.getEncoder().encodeToString(n);
    }

    private static PublicKey publicKeyFromB64(String b64) throws Exception {
        byte[] der = Base64.getDecoder().decode(b64);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(der);
        return KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    private static boolean verifySignatureSHA256withRSA(PublicKey pub, byte[] data, byte[] sigBytes) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(sigBytes);
    }
}
