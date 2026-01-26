public interface CryptoBox {
    String seal(String plaintext) throws Exception;
    String open(String sealed) throws Exception;
}
