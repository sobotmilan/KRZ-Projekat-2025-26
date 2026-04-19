package org.unibl.etf.services;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.encoders.Hex;
import org.unibl.etf.utility.ConfigManager;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Properties;

public class MetadataService {
    public static String hmac(String title, String description, String options, String startTime, String endTime) {
        try {
            byte[] hmacKey = ConfigManager.getHMACKey();

            String dataToSign = String.join("::",
                    safe(title),
                    safe(description),
                    safe(options),
                    safe(startTime),
                    safe(endTime)
            );

            byte[] inputBytes = dataToSign.getBytes(StandardCharsets.UTF_8);

            HMac hmac = new HMac(new SHA256Digest());
            hmac.init(new KeyParameter(hmacKey));

            byte[] resultBytes = new byte[hmac.getMacSize()];
            hmac.update(inputBytes, 0, inputBytes.length);
            hmac.doFinal(resultBytes, 0);

            return Hex.toHexString(resultBytes);
        } catch (IOException e) {
            System.out.println("Greska pri dobavljanju HMAC kljuca: " + e.getMessage());
            return null;
        }
    }

    public static boolean verifyIntegrity(String title, String description, String options, String startTime,String endTime, String otherHmac) {
        String calculatedHmacHex = hmac(title, description, options, startTime, endTime);
        if (calculatedHmacHex == null || otherHmac == null) return false;

        try {
            byte[] a = Hex.decode(calculatedHmacHex);
            byte[] b = Hex.decode(otherHmac.trim());
            return MessageDigest.isEqual(a, b);
        } catch (Exception e) {
            return false;
        }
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
            String startTime = properties.getProperty("startTime");
            String endTime = properties.getProperty("endTime");
            String storedHmac = properties.getProperty("integrity");

            if (!verifyIntegrity(title, description, options, startTime, endTime, storedHmac)) {
                System.err.println("Integritet glasanja " + votingId + " je narusen! Neophodno adresirati eksterno!");
                return null;
            }
            return properties;
        } catch (IOException e) {
            return null;
        }
    }

    private static String safe(String v) {
        return v == null ? "" : v;
    }
}