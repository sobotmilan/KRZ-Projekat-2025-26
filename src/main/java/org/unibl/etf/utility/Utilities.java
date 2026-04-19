package org.unibl.etf.utility;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

public class Utilities {

    private static String getEntryAlias(KeyStore ks) throws KeyStoreException {
        var aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (ks.isKeyEntry(alias)) {
                return alias;
            }
        }
        throw new KeyStoreException("Nije pronađen validan unos u keystore-u.");
    }

    public static PrivateKey extractPrivKeyFromFile(File userCertFile, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(userCertFile)) {
            ks.load(fis, password.toCharArray());
            String alias = getEntryAlias(ks);

            KeyStore.PasswordProtection keyPass = new KeyStore.PasswordProtection(password.toCharArray());
            KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) ks.getEntry(alias, keyPass);

            if (entry == null) throw new Exception("Privatni ključ nije pronađen pod aliasom: " + alias);
            return entry.getPrivateKey();
        }
    }

    public static PublicKey extractPubKeyFromFile(File userCertFile, String password) throws Exception {
        X509Certificate cert = extractCertificateFromFile(userCertFile, password);
        return cert.getPublicKey();
    }

    public static X509Certificate extractCertificateFromFile(File userCertFile, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(userCertFile)) {
            ks.load(fis, password.toCharArray());
            String alias = getEntryAlias(ks);

            X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
            if (cert == null) throw new Exception("Sertifikat nije pronađen u fajlu.");
            return cert;
        }
    }
}