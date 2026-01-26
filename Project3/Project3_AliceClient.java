import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;

public class Project3_AliceClient {
    private static final String HOST = "127.0.0.1";
    private static final int PORT = 5003;

    public static void main(String[] args) {
        try (Socket sock = new Socket(HOST, PORT);
             BufferedReader in = new BufferedReader(new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8), true)) {

            // (1) Receive Bob's fresh nonce NB
            String nB = readLineOrThrow(in, "nonce NB");
            System.out.println("received nonce NB: " + nB);

            // Create RSA key pair (as required)
            KeyPair aliceKP = genRsa(2048);
            String alicePubB64 = Base64.getEncoder().encodeToString(aliceKP.getPublic().getEncoded());

            // Choose message M (you can hardcode or change to user input)
            String M = "Hello Bob";

            // Sign (M|NB) to stop replay
            byte[] data = (M + "|" + nB).getBytes(StandardCharsets.UTF_8);
            byte[] sigBytes = signSHA256withRSA(aliceKP, data);
            String sigB64 = Base64.getEncoder().encodeToString(sigBytes);

            // Send: M | NB | AlicePubKeyB64 | SigB64
            String packet = M + "|" + nB + "|" + alicePubB64 + "|" + sigB64;
            out.println(packet);

            // Demo prints
            System.out.println("sent message M: " + M);
            System.out.println("signature (base64): " + sigB64);

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // ---------- helpers ----------
    private static String readLineOrThrow(BufferedReader in, String which) throws IOException {
        String s = in.readLine();
        if (s == null) throw new EOFException("peer closed before " + which);
        return s;
    }

    private static KeyPair genRsa(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }

    private static byte[] signSHA256withRSA(KeyPair kp, byte[] data) throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }
}
