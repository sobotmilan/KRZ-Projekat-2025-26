package org.unibl.etf.services;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.encoders.Hex;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.Properties;

public class MetadataService {
    private static final byte[] HMAC_KEY = "etf-bl-kriptografija-2026-projektni-zadatak".getBytes();

    public static String hmac(String title, String description, String options) {
        String dataToSign = title + "::" + description + "::" + options;
        byte[] inputBytes = dataToSign.getBytes();

        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(HMAC_KEY));

        byte[] resultBytes = new byte[hmac.getMacSize()];
        hmac.update(inputBytes, 0, inputBytes.length);
        hmac.doFinal(resultBytes, 0);

        return Hex.toHexString(resultBytes);
    }

    public static boolean verifyIntegrity(String title, String description, String options, String otherHmac) {
        String hmac = hmac(title, description, options);
        return hmac.equalsIgnoreCase(otherHmac);
    }

    public static Properties loadAndVerifyMetadata(String votingId) {
        File metaFile = new File("data" + File.separator + "voting" + File.separator + votingId + File.separator + "metadata.properties");
        if (!metaFile.exists()) {
            return null;
        }

        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(metaFile)) {
            properties.load(fis);

            String title = properties.getProperty("title");
            String options = properties.getProperty("options");
            String description = properties.getProperty("description");
            String storedHmac = properties.getProperty("integrity");

            if (!MetadataService.verifyIntegrity(title, description, options, storedHmac)) {
                System.err.println("Integritet glasanja " + votingId + " je narušen! Neophodno adresirati eksterno!");
                return null;
            }
            return properties;
        } catch (IOException e) {
            return null;
        }
    }
}
