package org.unibl.etf.services;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.encoders.Hex;

public class MetadataService {
    private static final byte[] HMAC_KEY = "etf-bl-kriptografija-2026-projektni-zadatak".getBytes();

    public static String hmac(String title, String options) {
        String dataToSign = title + "::" + options;
        byte[] inputBytes = dataToSign.getBytes();

        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(HMAC_KEY));

        byte[] resultBytes = new byte[hmac.getMacSize()];
        hmac.update(inputBytes, 0, inputBytes.length);
        hmac.doFinal(resultBytes, 0);

        return Hex.toHexString(resultBytes);
    }

    public static boolean verifyIntegrity(String title, String options, String otherHmac) {
        String hmac = hmac(title, options);
        return hmac.equalsIgnoreCase(otherHmac);
    }
}
