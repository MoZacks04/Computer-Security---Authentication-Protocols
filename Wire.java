import java.util.Arrays;

public final class Wire {
    private Wire() {}

    public static String pack(String... parts) {
        return String.join("|", parts);
    }

    public static String[] unpackExact(String msg, int fields) {
        String[] p = msg.split("\\|", -1);
        if (p.length != fields) {
            throw new IllegalArgumentException("Expected " + fields + " fields, got " + p.length + ": " + msg);
        }
        return p;
    }

    // Useful when the last field can be "big" (e.g., ciphertext) and you want to keep it intact.
    public static String[] unpackAtMost(String msg, int maxFields) {
        String[] p = msg.split("\\|", maxFields);
        if (p.length > maxFields) {
            p = Arrays.copyOf(p, maxFields);
        }
        return p;
    }
}
