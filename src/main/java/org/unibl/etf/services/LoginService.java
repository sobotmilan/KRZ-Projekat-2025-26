package org.unibl.etf.services;

import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.unibl.etf.pki.ChildCAAuthority;
import java.io.*;
import java.math.BigInteger;
import java.security.KeyStore;
import java.security.cert.*;
import java.util.Properties;

public class LoginService {
    private static final CRLService crlManager = new CRLService();
    private static final String loginAttemptCounter = "data" + File.separator + "attempts.properties";

    public static UserType login(String username, String password, File p12File) throws Exception {
        UserType type = inferIsGlasac(p12File.getName());
        if(type == UserType.NONE) {
            throw new Exception("Nepoznati digitalni sertifikat predstavljen.");
        }

        ChildCAAuthority auth = RegService.loadAuthority(type == UserType.GLASAC);

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream(p12File)) {
            ks.load(fis, password.toCharArray());
        } catch (Exception e) {
            loginFail(username, type == UserType.GLASAC, auth, p12File);
            throw new Exception("Pogresna lozinka!");
        }

        String serial = p12File.getName().replace(".p12", "");
        String trueUsername = getUsernameFromSerial(serial, type == UserType.GLASAC);

        X509Certificate userCert = (X509Certificate) ks.getCertificate(trueUsername);
        if (userCert == null) {
            throw new Exception("Korisnicko ime se ne poklapa sa pseudonimom u sertifikatu.");
        }

        try{
            validityChecks(userCert, username, type == UserType.GLASAC, auth);
        }catch(Exception e){
            loginFail(username,type == UserType.GLASAC,auth,p12File);
            throw e;
        }

        System.out.println("Uspjesna prijava!");
        resetAttempts(username);
        return type;
    }

    private static void validityChecks(X509Certificate userCert, String username, boolean isGlasac, ChildCAAuthority auth) throws Exception {
        userCert.checkValidity();
        userCert.verify(auth.childCert().getPublicKey());

        if (isRevoked(userCert, isGlasac)) {
            throw new Exception("Ovaj digitalni sertifikat vise nije vazeci (povucen je).");
        }

        X500Name x500name = new JcaX509CertificateHolder(userCert).getSubject();
        RDN cn = x500name.getRDNs(BCStyle.CN)[0];
        String trueCN = IETFUtils.valueToString(cn.getFirst().getValue());
        if (!trueCN.equals(username)) {
            throw new Exception("Ovaj digitalni sertifikat ne pripada ovom korisniku!");
        }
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

    private static String getUsernameFromSerial(String serial, boolean isGlasac) throws IOException {
        File mapFile = new File("data" + File.separator + "auth" + File.separator + (isGlasac ? "glasaci_serijski_brojevi.properties" : "organizatori_serijski_brojevi.properties"));

        if(!mapFile.exists()) {
            return null;
        }

        Properties properties = new Properties();
        try(FileInputStream fis = new FileInputStream(mapFile)) {
            properties.load(fis);
        }

        for(String username : properties.stringPropertyNames()) {
            if(properties.getProperty(username).equals(serial)) {
                return username;
            }
        }

        return null;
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

    private static UserType inferIsGlasac(String filename) {
        String serial = filename.replace(".p12", "");

        if (serialNumLookup("data" + File.separator + "auth" + File.separator + "glasaci_serijski_brojevi.properties", serial)) {
            return UserType.GLASAC;
        }

        if (serialNumLookup("data" + File.separator + "auth" + File.separator + "organizatori_serijski_brojevi.properties", serial)) {
            return UserType.ORGANIZATOR;
        }

        return UserType.NONE;
    }

    private static boolean serialNumLookup(String path, String serial) {
        File mapFile = new File(path);
        if (!mapFile.exists()) {
            return false;
        }

        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(mapFile)) {
            properties.load(fis);
            return properties.containsValue(serial);
        } catch (IOException e) {
            return false;
        }
    }

}

