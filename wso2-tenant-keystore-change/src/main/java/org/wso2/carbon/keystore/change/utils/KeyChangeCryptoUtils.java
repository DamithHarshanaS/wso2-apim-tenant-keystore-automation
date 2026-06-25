/*
 * Copyright (c) 2023, WSO2 LLC (http://www.wso2.com).
 *
 * WSO2 LLC licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.wso2.carbon.keystore.change.utils;

import com.google.gson.Gson;
import org.apache.axiom.om.util.Base64;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.wso2.carbon.keystore.change.KeyChangeConstants;
import org.wso2.carbon.keystore.change.KeyChangeException;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.Charset;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;

/**
 * This class holds the key change cryptography utility methods.
 */
public final class KeyChangeCryptoUtils {

    /**
     * Variable used to log entries.
     */
    private static final Log log = LogFactory.getLog(KeyChangeCryptoUtils.class);

    /**
     * To get BR reference from keyStore.
     */
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Method used to encrypt a plain text. This.
     *
     * @param plainTextBytes text to be encrypted in bytes.
     * @param keyPath        path to key store. This is configured in keyChange.xml. Cannot be null since
     *                       keyChange.xml is validated through keyChange.xsd.
     * @param keyPass        key store password. This is configured in keyChange.xml. Cannot be null since
     *                       keyChange.xml is validated through keyChange.xsd.
     * @param keyAlias       key store alias. This is configured in keyChange.xml. Cannot be null since
     *                       keyChange.xml is validated through keyChange.xsd.
     * @return cipher text byte array.
     * @throws KeyChangeException Throws when:
     *                            <ul>
     *                                <li>Encryption fails in getKeyStore, loadKeyStore, getCertificates,
     *                                getPublicKey, initCipherForEncryption, cipherDoFinal methods.</li>
     *                                <li>There are no certificates in key store.</li>
     *                            </ul>
     */
    public static byte[] encrypt(byte[] plainTextBytes, String keyPath, String keyPass, String keyAlias) throws
            KeyChangeException {
        // Get key store.
        KeyStore keyStore = getKeyStore();
        // Load key store.
        loadKeyStore(keyStore, keyPath, keyPass);
        // Get Cipher instance.
        Cipher cipher = getCypherInstance();
        // Get public key.
        PublicKey publicKey = getPublicKey(keyStore, keyAlias);
        // Initialize cipher instance for encryption mode.
        initCipherForEncryption(cipher, publicKey);
        // Encrypt data.
        return cipherDoFinal(cipher, plainTextBytes);
    }


    /**
     * This method is used to get KeyStore instance for type JKS.
     *
     * @return key store instance for type JKS.
     * @throws KeyChangeException Throws when no provider supports a KeyStore Service provider interface
     *                            implementation for JKS.
     */
    private static KeyStore getKeyStore() throws KeyChangeException {
        try {
            return KeyStore.getInstance(KeyChangeConstants.KEY_STORE_TYPE);
        } catch (KeyStoreException e) {
            throw new KeyChangeException("No provider supports a KeyStore Service provider interface implementation "
                    + "for JKS in key store", e);
        }
    }

    private static Certificate getCertificateFromStore(String keyPath, String keyPass, String keyAlias)
            throws KeyChangeException {
        KeyStore keyStore = getKeyStore();
        loadKeyStore(keyStore, keyPath, keyPass);
        try {
            return keyStore.getCertificate(keyAlias);
        } catch (KeyStoreException e) {
            throw new KeyChangeException("Error occurred while retrieving the certificate", e);
        }
    }

    /**
     * This method is used to load a key store.
     *
     * @param keyStore key store used.
     * @param keyPath  path to key store. This is configured in keyChange.xml. Cannot be null since
     *                 keyChange.xml is validated through keyChange.xsd.
     * @param keyPass  key store password. This is configured in keyChange.xml. Cannot be null since
     *                 keyChange.xml is validated through keyChange.xsd.
     * @throws KeyChangeException Throws when:
     *                            <ul>Key store files fails to open.
     *                                <li>Certificate issue in key store.</li>
     *                                <li>Cryptographic algorithm is requested but is not available in the
     *                                environment.</li>
     *                                <li>Interrupted I/O operations when reading key store.</li>
     *                            </ul>
     */
    private static void loadKeyStore(KeyStore keyStore, String keyPath, String keyPass) throws KeyChangeException {
        String file = new File(keyPath).getAbsolutePath();
        FileInputStream fileInputStream = null;
        try {
            fileInputStream = new FileInputStream(file);
            // fileInputStream cannot be null since keyPath is not null and file is not null.
            keyStore.load(fileInputStream, keyPass.toCharArray());
        } catch (FileNotFoundException e) {
            throw new KeyChangeException("Attempt to open the file failed in:" + keyPath, e);
        } catch (CertificateException e) {
            throw new KeyChangeException("Certificate issue in: " + keyPath, e);
        } catch (NoSuchAlgorithmException e) {
            throw new KeyChangeException("Cryptographic algorithm is requested but is not available in the "
                    + "environment.", e);
        } catch (IOException e) {
            throw new KeyChangeException("Interrupted I/O operations when reading key store.", e);
        } finally {
            if (fileInputStream != null) {
                try {
                    fileInputStream.close();
                } catch (IOException e) {
                    log.error("Error while closing file input stream for key store in: " + keyPath, e);
                }
            }
        }
    }

    /**
     * This method is used to get public key.
     *
     * @param keyStore key store used.
     * @param keyAlias key store alias. This is configured in keyChange.xml. Cannot be null since
     *                 keyChange.xml is validated through keyChange.xsd.
     * @return public key for the key store.
     * @throws KeyChangeException Throws when:
     *                            <ul>
     *                                <li>No provider supports a KeyStore Service provider interface
     *                                implementation for JKS in key store.</li>
     *                                <li>There are no certificates in key store.</li>
     *                            </ul>
     */
    private static PublicKey getPublicKey(KeyStore keyStore, String keyAlias) throws KeyChangeException {
        Certificate[] certificateArray;
        try {
            certificateArray = keyStore.getCertificateChain(keyAlias);
        } catch (KeyStoreException e) {
            throw new KeyChangeException("No provider supports a KeyStore Service provider interface implementation "
                    + "for JKS in key store.", e);
        }
        if (certificateArray != null && certificateArray.length > 0) {
            return certificateArray[0].getPublicKey();
        } else {
            throw new KeyChangeException("There are no certificates in key store.");
        }
    }

    /**
     * This method is used to get Cypher instance for RSA transformation and BC provider.
     *
     * @return cypher instance for RSA transformation and BC provider.
     * @throws KeyChangeException Throws when:
     *                            <ul>
     *                                <li>Cryptographic algorithm is requested but is not available in the
     *                                environment.</li>
     *                                <li>Security provider for BC is not in the environment.</li>
     *                                <li>Padding mechanism is not available in environment.</li>
     *                            </ul>
     */
    private static Cipher getCypherInstance() throws KeyChangeException {
        try {
            return Cipher.getInstance(KeyChangeConstants.CIPHER_TRANSFORMATION_METHOD,
                    KeyChangeConstants.CIPHER_PROVIDER);
        } catch (NoSuchAlgorithmException e) {
            throw new KeyChangeException("Cryptographic algorithm is requested but is not available in the "
                    + "environment.", e);
        } catch (NoSuchProviderException e) {
            throw new KeyChangeException("Security provider for BC is not in the environment.", e);
        } catch (NoSuchPaddingException e) {
            throw new KeyChangeException("Padding mechanism is not available in environment.", e);
        }
    }

    /**
     * This method used to init cypher for encryption.
     *
     * @param cipher    cipher object usd for initialization.
     * @param publicKey public key which uses to init cypher.
     * @throws KeyChangeException Throws when invalid Keys (invalid encoding, wrong length, uninitialized) in
     *                            certificate.
     */
    private static void initCipherForEncryption(Cipher cipher, PublicKey publicKey) throws
            KeyChangeException {
        try {
            cipher.init(KeyChangeConstants.OPERATION_MODE_ENCRYPTION, publicKey);
        } catch (InvalidKeyException e) {
            throw new KeyChangeException("Invalid Keys (invalid encoding, wrong length, uninitialized) in certificate.",
                    e);
        }
    }


    /**
     * This method is used to encrypt or decrypt data with an initialized cipher.
     * <ul>
     *     <li>Encrypts for a cipher initialization with a public key.</li>
     *     <li>Decrypts for a cipher initialization with a private key.</li>
     * </ul>
     *
     * @param cipher     initializes cipher object using private key or public key.
     * @param byteStream byte steam to be encrypt or decrypt.
     * @return byte array stream encrypted or decrypted.
     * @throws KeyChangeException Throws when:
     *                            <ul>
     *                                <li>Length of data(byte[]) provided to the cipher is incorrect.</li>
     *                                <li>Input data(byte[]) not padded properly.</li>
     *                            </ul>
     */
    private static byte[] cipherDoFinal(Cipher cipher, byte[] byteStream) throws KeyChangeException {
        try {
            return cipher.doFinal(byteStream);
        } catch (IllegalBlockSizeException e) {
            throw new KeyChangeException("Length of data(byte[]) provided to the cipher is incorrect.", e);
        } catch (BadPaddingException e) {
            throw new KeyChangeException("Input data(byte[]) not padded properly.", e);
        }
    }

    /**
     * This method used to encrypt and encode the encrypted data to base64.
     *
     * @param plainTextBytes text to be encrypted in bytes.
     * @return cipher text encrypted and encoded.
     * @throws KeyChangeException Throws when:
     *                            <ul>
     *                                <li>If KeyChangeException occurs while decrypting the cypher text.</li>
     *                                <li>If invalid arguments supplied for plainTextBytes or keyPath or keyPass or
     *                                keyAlias</li>
     *                            </ul>
     */
    public static String encryptAndBase64EncodeCipherMetadataHolder(byte[] plainTextBytes, String keyPath, String keyPass, String keyAlias)
            throws KeyChangeException {
        byte[] encryptedKey = encrypt(plainTextBytes, keyPath, keyPass, keyAlias);
        byte[] selfSignedEncryptedKey = getSelfSignedEncryptedKey(encryptedKey, keyPath, keyPass, keyAlias);
        return Base64.encode(selfSignedEncryptedKey);
    }

    private static byte[] getSelfSignedEncryptedKey(byte[] originalCipher, String keyPath, String keyPass,
                                                    String keyAlias) throws KeyChangeException {
        Gson gson = new Gson();
        CipherMetaDataHolder cipherHolder = new CipherMetaDataHolder();
        cipherHolder.setCipherText(Base64.encode(originalCipher));
        cipherHolder.setTransformation(KeyChangeConstants.CIPHER_TRANSFORMATION_METHOD);
        Certificate certificate = getCertificateFromStore(keyPath, keyPass, keyAlias);
        cipherHolder.setThumbPrint(calculateThumbprint(certificate, "SHA-1"), "SHA-1");
        String cipherWithMetadataStr = gson.toJson(cipherHolder);
        return cipherWithMetadataStr.getBytes(Charset.defaultCharset());
    }

    private static String calculateThumbprint(Certificate certificate, String digest) throws KeyChangeException {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance(digest);
            messageDigest.update(certificate.getEncoded());
            byte[] digestByteArray = messageDigest.digest();
            char[] hexCharacters = new char[]{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B',
                    'C', 'D', 'E', 'F'};

            // convert digest in form of byte array to hex format
            StringBuffer strBuffer = new StringBuffer();

            for (byte b : digestByteArray) {
                int leftNibble = (b & 0xF0) >> 4;
                int rightNibble = (b & 0x0F);
                strBuffer.append(hexCharacters[leftNibble]).append(hexCharacters[rightNibble]);
            }

            return strBuffer.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new KeyChangeException("Error occurred while encoding the certificate", e);
        } catch (CertificateEncodingException e) {
            throw new KeyChangeException("Error occurred while creating the MessageDigest object", e);
        }
    }
}

