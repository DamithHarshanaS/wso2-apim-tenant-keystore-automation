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

/**
 * This class is used to hold the cipher meta data.
 */
public class CipherMetaDataHolder {
    // Base64 encoded ciphertext.
    private String c;

    // Transformation used for encryption, default is "RSA".
    private String t = "RSA";

    // Thumbprint of the certificate.
    private String tp;

    // Digest used to generate certificate thumbprint.
    private String tpd;

    /**
     * This method is used to set the cipher text.
     *
     * @param cipher cipher text.
     */
    public void setCipherText(String cipher) {
        this.c = cipher;
    }

    /**
     * This method is used to set the transformation.
     *
     * @param transformation transformation.
     */
    public void setTransformation(String transformation) {
        this.t = transformation;
    }

    /**
     * This method is used to set the thumbprint and digest.
     *
     * @param tp     thumbprint.
     * @param digest digest.
     */
    public void setThumbPrint(String tp, String digest) {
        this.tp = tp;
        this.tpd = digest;
    }
}
