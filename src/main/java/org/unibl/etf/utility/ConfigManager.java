package org.unibl.etf.utility;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Scanner;

public class ConfigManager {
    private static final String CONFIG_PATH = "data" + File.separator + "config.properties";
    private static final String CA_PASS_KEY = "ca.keystore.pass";
    private static final String HMAC_KEY_NAME = "metadata.hmac.key";

    public static byte[] getHMACKey() throws IOException {
        ensureConfigExists();
        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(CONFIG_PATH)) {
            properties.load(fis);
        }
        String key = properties.getProperty(HMAC_KEY_NAME);
        if (key == null) throw new IOException("HMAC key missing!");
        return key.getBytes(StandardCharsets.UTF_8);
    }

    public static char[] getCAPassword() throws IOException {
        ensureConfigExists();
        Properties props = new Properties();
        try (FileInputStream fis = new FileInputStream(CONFIG_PATH)) {
            props.load(fis);
        }
        String pass = props.getProperty(CA_PASS_KEY);
        if (pass == null) throw new IOException("CA password missing!");
        return pass.toCharArray();
    }

    public static void ensureConfigExists() throws IOException {
        File configFile = new File(CONFIG_PATH);

        File dataDir = configFile.getParentFile();
        if (dataDir != null && !dataDir.exists()) {
            dataDir.mkdirs();
        }

        if (!configFile.exists()) {
            Scanner inputScanner = new Scanner(System.in);
            Properties properties = new Properties();

            System.out.print("Postavite lozinku za CA infrastrukturu: ");
            String caPass = inputScanner.nextLine();
            properties.setProperty(CA_PASS_KEY, caPass);

            System.out.print("Postavite tajni kljuc za HMAC: ");
            String hmacKey = inputScanner.nextLine();
            properties.setProperty(HMAC_KEY_NAME, hmacKey);

            try (FileOutputStream fos = new FileOutputStream(configFile)) {
                properties.store(fos, "JVote konfiguracija");
            }
            System.out.println("Konfiguracija sacuvana!\n");
        }
    }
}