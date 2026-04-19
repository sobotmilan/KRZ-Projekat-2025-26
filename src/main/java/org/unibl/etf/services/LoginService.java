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
import java.util.Date;
import java.util.Properties;

public class LoginService {
    private static final CRLService crlManager = new CRLService();
    private static final String loginAttemptCounter = "data" + File.separator + "auth" + File.separator + "attempts.properties";

    public static boolean login(String password, File p12File, UserType type, String... extras) throws Exception {
        String serialAsStr = p12File.getName().replace(".p12", "");
        boolean isGlasac = (type == UserType.GLASAC);
        ChildCAAuthority auth = RegService.loadAuthority(isGlasac);

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");

        try (FileInputStream fis = new FileInputStream(p12File)) {
            ks.load(fis, password.toCharArray());
        } catch (Exception e) {
            failLogin(serialAsStr, isGlasac, auth, "Greska pri citanju sertifikata. " + e.getMessage());
        }

        try {
            String alias = "";
            var aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String current = aliases.nextElement();
                if (ks.isKeyEntry(current)) {
                    alias = current;
                    break;
                }
            }

            if (alias.isEmpty()) {
                throw new Exception("Sertifikat nije pronadjen u datoteci.");
            }

            X509Certificate userCert = (X509Certificate) ks.getCertificate(alias);
            if (userCert == null) {
                throw new Exception("Sertifikat nije pronadjen u datoteci.");
            }

            basicPkiChecks(userCert, isGlasac, auth);

            if (isGlasac) {
                verifyIdentity(userCert, BCStyle.CN, extras[0], "Korisnicko ime se ne poklapa!");
            } else {
                verifyIdentity(userCert, BCStyle.OU, extras[1], "Identifikator organizatora se ne poklapa!");
                verifyIdentity(userCert, BCStyle.O, extras[0], "Naziv organizacije se ne poklapa!");
            }

            if (inferRole(userCert) != type) {
                throw new Exception("Ovaj sertifikat nije namijenjen za ovu vrstu prijave!");
            }
        } catch (Exception e) {
            failLogin(serialAsStr, isGlasac, auth, e.getMessage());
        }

        System.out.println("Uspjesna prijava.");
        resetAttempts(serialAsStr);
        return true;
    }

    private static void basicPkiChecks(X509Certificate userCert, boolean isGlasac, ChildCAAuthority auth) throws Exception {
        userCert.checkValidity();
        auth.childCert().checkValidity();
        auth.rootCert().checkValidity();

        if (!userCert.getIssuerX500Principal().equals(auth.childCert().getSubjectX500Principal())) {
            throw new Exception("Izdavalac korisnickog sertifikata nije odgovarajuci ChildCA.");
        }
        if (!auth.childCert().getIssuerX500Principal().equals(auth.rootCert().getSubjectX500Principal())) {
            throw new Exception("Izdavalac childCA sertifikata nije RootCA.");
        }

        auth.rootCert().verify(auth.rootCert().getPublicKey(), "BC");
        auth.childCert().verify(auth.rootCert().getPublicKey(), "BC");
        userCert.verify(auth.childCert().getPublicKey(), "BC");

        if (auth.rootCert().getBasicConstraints() < 0) {
            throw new Exception("Root sertifikat nije CA sertifikat.");
        }
        if (auth.childCert().getBasicConstraints() < 0) {
            throw new Exception("Child sertifikat nije CA sertifikat.");
        }

        boolean[] rootKU = auth.rootCert().getKeyUsage();
        if (rootKU != null) {
            if (!rootKU[5]) {
                throw new Exception("Root sertifikat nema keyCertSign dozvolu.");
            }
            if (!rootKU[6]) {
                throw new Exception("Root sertifikat nema cRLSign dozvolu.");
            }
        }

        boolean[] childKU = auth.childCert().getKeyUsage();
        if (childKU != null) {
            if (!childKU[5]) {
                throw new Exception("Child CA sertifikat nema keyCertSign dozvolu.");
            }
            if (!childKU[6]) {
                throw new Exception("Child CA sertifikat nema cRLSign dozvolu.");
            }
        }

        if (userCert.getBasicConstraints() >= 0) {
            throw new Exception("Korisnicki sertifikat ne smije biti CA sertifikat.");
        }

        boolean[] userKU = userCert.getKeyUsage();
        if (userKU != null) {
            boolean digitalSignature = userKU[0];
            boolean keyEncipherment = userKU[2];
            if (!digitalSignature && !keyEncipherment) {
                throw new Exception("Korisnicki sertifikat nema odgovarajuci KeyUsage (digitalSignature/keyEncipherment).");
            }
        }

        if (isRevoked(userCert, auth, isGlasac)) {
            throw new Exception("Ovaj digitalni sertifikat vise nije vazeci (povucen je).");
        }
    }

    private static void verifyIdentity(X509Certificate cert, org.bouncycastle.asn1.ASN1ObjectIdentifier attribute, String expectedValue, String errorMsg) throws Exception {
        X500Name x500name = new JcaX509CertificateHolder(cert).getSubject();
        RDN[] rdns = x500name.getRDNs(attribute);

        if (rdns.length == 0) {
            throw new Exception("Sertifikat ne sadrzi trazene podatke o identitetu.");
        }

        String actualValue = IETFUtils.valueToString(rdns[0].getFirst().getValue());
        if (!actualValue.equals(expectedValue)) {
            throw new Exception(errorMsg);
        }
    }

    private static boolean isRevoked(X509Certificate cert, ChildCAAuthority auth, boolean isGlasac) throws Exception {
        String crlListPath = "data" + File.separator + "crl" + File.separator + (isGlasac ? "glasac.crl" : "organizator.crl");
        File crlFile = new File(crlListPath);

        if (!crlFile.exists()) {
            return false;
        }

        try (FileInputStream fis = new FileInputStream(crlListPath)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            X509CRL crlList = (X509CRL) cf.generateCRL(fis);

            if (!crlList.getIssuerX500Principal().equals(auth.childCert().getSubjectX500Principal())) {
                throw new Exception("CRL izdavalac nije odgovarajuci childCA.");
            }

            crlList.verify(auth.childCert().getPublicKey(), "BC");

            Date now = new Date();
            Date thisUpdate = crlList.getThisUpdate();
            Date nextUpdate = crlList.getNextUpdate();

            if (thisUpdate == null) {
                throw new Exception("CRL nema obavezno thisUpdate polje.");
            }
            if (nextUpdate == null) {
                throw new Exception("CRL nema obavezno nextUpdate polje.");
            }
            if (now.before(thisUpdate)) {
                throw new Exception("CRL vremenska validnost nije ispravna (thisUpdate u buducnosti).");
            }
            if (now.after(nextUpdate)) {
                throw new Exception("CRL je istekao.");
            }
            return crlList.isRevoked(cert);
        } catch (Exception e) {
            System.out.println("Greska pri provjeri CRL-a: " + e.getMessage());
            throw new Exception("Neuspjela provjera CRL potpisa ili integriteta.", e);
        }
    }

    private static void failLogin(String serialStr, boolean isGlasac, ChildCAAuthority auth, String internalMessage) throws Exception {
        try {
            loginFail(serialStr, isGlasac, auth, internalMessage);
        } catch (Exception e) {
            System.out.println("NEUSPJESNA PRIJAVA! " + internalMessage + " (" + e.getMessage() + ")");
        }
        throw new Exception("LOGIN_FAIL");
    }

    private static boolean isRevokedBySerial(String serialStr, boolean isGlasac) {
        String crlListPath = "data" + File.separator + "crl" + File.separator + (isGlasac ? "glasac.crl" : "organizator.crl");
        File crlFile = new File(crlListPath);

        if (!crlFile.exists()) return false;

        try (FileInputStream fis = new FileInputStream(crlFile)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            X509CRL crlList = (X509CRL) cf.generateCRL(fis);

            ChildCAAuthority auth = RegService.loadAuthority(isGlasac);

            if (!crlList.getIssuerX500Principal().equals(auth.childCert().getSubjectX500Principal())) {
                return false;
            }

            crlList.verify(auth.childCert().getPublicKey(), "BC");

            Date now = new Date();
            Date thisUpdate = crlList.getThisUpdate();
            Date nextUpdate = crlList.getNextUpdate();

            if (thisUpdate == null || nextUpdate == null) return false;
            if (now.before(thisUpdate) || now.after(nextUpdate)) return false;

            BigInteger serial = new BigInteger(serialStr);
            return crlList.getRevokedCertificate(serial) != null;
        } catch (Exception e) {
            return false;
        }
    }

    private static void loginFail(String serialStr, boolean isGlasac, ChildCAAuthority auth, String internalMessage) throws Exception {
        System.out.println("NEUSPJESNA PRIJAVA! " + internalMessage);

        Properties properties = new Properties();
        File file = new File(loginAttemptCounter);

        if (file.exists()) {
            try (FileInputStream in = new FileInputStream(file))
            {
                properties.load(in);
            }
        }

        int numberOfFails = Integer.parseInt(properties.getProperty(serialStr, "0")) + 1;
        properties.setProperty(serialStr, String.valueOf(numberOfFails));

        if (file.getParentFile() != null) {
            file.getParentFile().mkdirs();
        }

        try (FileOutputStream out = new FileOutputStream(file))
        {
            properties.store(out, "Pracenje neuspjelih pokusaja prijavljivanja po serijskom broju sertifikata");
        }

        if (numberOfFails >= 3) {
            if (isRevokedBySerial(serialStr, isGlasac)) {
                return;
            }

            System.out.println("Treca neuspjesna prijava. Povlacenje digitalnog sertifikata '" + serialStr + "' u toku.");

            BigInteger serial = new BigInteger(serialStr);
            crlManager.addSerialToFile(serial, isGlasac);
            crlManager.generateCRL(auth, isGlasac);
            System.out.println("Povlacenje digitalnog sertifikata uspjesno.");
        }
    }

    private static void resetAttempts(String serialStr) throws IOException {
        Properties properties = new Properties();
        File file = new File(loginAttemptCounter);
        if (file.exists()) {
            try (FileInputStream in = new FileInputStream(file))
            {
                properties.load(in);
            }
            properties.remove(serialStr);
            try (FileOutputStream out = new FileOutputStream(file))
            {
                properties.store(out, null);
            }
        }
    }

    private static UserType inferRole(X509Certificate cert) throws Exception {
        X500Name x500name = new JcaX509CertificateHolder(cert).getSubject();
        RDN[] rdns = x500name.getRDNs(BCStyle.T);
        if (rdns.length > 0) {
            String role = IETFUtils.valueToString(rdns[0].getFirst().getValue());
            if ("Glasac".equalsIgnoreCase(role)) return UserType.GLASAC;
            if ("Organizator".equalsIgnoreCase(role)) return UserType.ORGANIZATOR;
        }
        return UserType.NONE;
    }
}
