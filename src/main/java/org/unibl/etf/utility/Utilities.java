package org.unibl.etf.utility;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class Utilities {

    private static String getPrivateKeyAlias(KeyStore ks) throws KeyStoreException {
        var aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (ks.isKeyEntry(alias)) {
                return alias;
            }
        }
        throw new KeyStoreException("Nije pronadjen unos sa privatnim kljucem u ponudjenom fajlu.");
    }

    public static PrivateKey extractPrivKeyFromFile(File userCertFile, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(userCertFile)) {
            ks.load(fis, password.toCharArray());
            String alias = getPrivateKeyAlias(ks);

            KeyStore.PasswordProtection keyPass = new KeyStore.PasswordProtection(password.toCharArray());
            KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) ks.getEntry(alias, keyPass);

            return entry.getPrivateKey();
        }
    }

    public static X509Certificate extractCertificateFromFile(File userCertFile, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(userCertFile)) {
            ks.load(fis, password.toCharArray());
            String alias = getPrivateKeyAlias(ks);

            return (X509Certificate) ks.getCertificate(alias);
        }
    }
}