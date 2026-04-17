package org.unibl.etf.services;

import org.unibl.etf.pki.ChildCAAuthority;
import java.io.*;
import java.math.BigInteger;
import java.security.KeyStore;
import java.security.cert.*;
import java.util.Properties;

public class LoginService {
    private static final CRLService crlManager = new CRLService();
    private static final String loginAttemptCounter = "data" + File.separator + "attempts.properties";

    public static boolean login(String username, String password, File p12File, boolean isGlasac, ChildCAAuthority auth) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(p12File)) {
            ks.load(fis, password.toCharArray());
        } catch (Exception e) {
            loginFail(username, isGlasac, auth, p12File);
            return false;
        }

        X509Certificate userCert = (X509Certificate) ks.getCertificate(username);
        userCert.checkValidity();
        userCert.verify(auth.childCert().getPublicKey());

        if (isRevoked(userCert, isGlasac)) {
            throw new Exception("Ovaj digitalni sertifikat vise nije vazeci (povucen je).");
        }

        String certCN = userCert.getSubjectX500Principal().getName();
        if (!certCN.contains("CN=" + username)) {
            throw new Exception("Ovaj digitalni sertifikat ne pripada ovom korisniku!");
        }

        System.out.println("Uspjesna prijava!");
        resetAttempts(username);
        return true;
    }

    private static boolean isRevoked(X509Certificate cert, boolean isGlasac) throws Exception {
        String crlListPath = "data/ca/" + (isGlasac ? "glasac.crl" : "organizator.crl");
        File crlFile = new File(crlListPath);

        if(!crlFile.exists()) {
            return false;
        }

        try (FileInputStream fis = new FileInputStream(crlListPath)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            X509CRL crlList = (X509CRL) cf.generateCRL(fis);
            return crlList.isRevoked(cert);
        }
    }

    private static void loginFail(String username, boolean isGlasac, ChildCAAuthority auth, File p12File) throws Exception {
        Properties properties = new Properties();
        File file = new File(loginAttemptCounter);
        if (file.exists()) {
            try (FileInputStream in = new FileInputStream(file))
            {
                properties.load(in);
            }
        }

        int numberOfFails = Integer.parseInt(properties.getProperty(username, "0")) + 1;
        properties.setProperty(username, String.valueOf(numberOfFails));

        try (FileOutputStream out = new FileOutputStream(file))
        {
            properties.store(out, null);
        }

        if (numberOfFails >= 3) {
            System.err.println("Treca neuspjesna prijava. Povlacenje digitalnog sertifikata za korisnika " + username + " u toku.");

            BigInteger serial = getSerialFromUsername(username, isGlasac);

            if (serial != null) {
                crlManager.addSerialToFile(serial, isGlasac);
                crlManager.generateCRL(auth, isGlasac);
                System.out.println("Povlacenje uspjesno.");
            } else {
                throw new Exception("Neuspjesan pronalazak serijskog broja za korisnika: " + username);
            }
        }
    }

    private static BigInteger getSerialFromUsername(String username, boolean isGlasac) throws IOException {
        File mapFile = new File("data" + File.separator + "auth" + File.separator + (isGlasac ? "glasaci_serijski_brojevi.properties" : "organizatori_serijski_brojevi.properties"));

        if(!mapFile.exists()) {
            return null;
        }

        Properties properties = new Properties();
        try(FileInputStream fis = new FileInputStream(mapFile)) {
            properties.load(fis);
        }

        String result = properties.getProperty(username);
        return (result != null) ? new BigInteger(result) : null;
    }

    private static void resetAttempts(String username) throws IOException {
        Properties properties = new Properties();
        File file = new File(loginAttemptCounter);
        if (file.exists()) {
            try (FileInputStream in = new FileInputStream(file))
            {
                properties.load(in);
            }
            properties.remove(username);
            try (FileOutputStream out = new FileOutputStream(file))
            {
                properties.store(out, null);
            }
        }
    }
}