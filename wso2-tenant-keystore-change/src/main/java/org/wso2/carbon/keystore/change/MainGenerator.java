package org.wso2.carbon.keystore.change;

import org.wso2.carbon.keystore.change.utils.KeyChangeCryptoUtils;

import java.nio.charset.StandardCharsets;

public class MainGenerator {

    public static void main(String[] args) {
        boolean quiet = false;

        // Handle --quiet flag
        if (args.length > 0 && "--quiet".equals(args[0])) {
            quiet = true;
            String[] shifted = new String[args.length - 1];
            System.arraycopy(args, 1, shifted, 0, shifted.length);
            args = shifted;
        }

        if (args.length < 4) {
            System.err.println(
                    "Usage: java MainGenerator <plainPassword> <keystorePath> <keystorePassword> <keyAlias>"
            );
            System.exit(1);
        }

        try {
            String plainPassword = args[0];
            String keystorePath = args[1];
            String keystorePassword = args[2];
            String keyAlias = args[3];

            // Print inputs BEFORE encryption (to stderr)
            System.err.println("INFO: Generating encrypted value with inputs:");
            System.err.println(" - plainPassword        : " + plainPassword);
            System.err.println(" - keystorePath         : " + keystorePath);
            System.err.println(" - keystorePassword     : " + keystorePassword);
            System.err.println(" - keyAlias             : " + keyAlias);

            // Generate encrypted value (APIM-compatible)
            String encrypted =
                    KeyChangeCryptoUtils.encryptAndBase64EncodeCipherMetadataHolder(
                            plainPassword.getBytes(StandardCharsets.UTF_8),
                            keystorePath,
                            keystorePassword,
                            keyAlias
                    );

            // IMPORTANT: print in shell-friendly format
            System.out.println(encrypted);

        } catch (Exception e) {
            e.printStackTrace();
            System.exit(2);
        }
    }
}
