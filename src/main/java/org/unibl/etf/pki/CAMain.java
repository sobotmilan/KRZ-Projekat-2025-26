package org.unibl.etf.pki;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.unibl.etf.utility.ConfigManager;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;

public class CAMain {
    public static void main(String[] args) {
        try {
            Security.addProvider(new BouncyCastleProvider());
            ConfigManager.ensureConfigExists();

            RootCAHandler.generateRootCA();
            verifyRootCA();

            ChildCAHandler childCA = new ChildCAHandler();
            childCA.generateGlasacCA();
            childCA.generateOrganizatorCA();

            verifyVoterCA();
            verifyOrganizerCA();

            System.out.println("PKI hijerarhija je uspjesno uspostavljena i verifikovana.");
        } catch(Exception e) {
            System.out.println("Doslo je do greske.");
            e.printStackTrace();
        }
    }

    public static void verifyRootCA() throws Exception {
        char[] pass = ConfigManager.getCAPassword();
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");

        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "rootCA.p12")) {
            ks.load(fis, pass);
        }

        X509Certificate cert = (X509Certificate) ks.getCertificate("rootCA");
        PublicKey pubKey = cert.getPublicKey();

        cert.verify(pubKey);

        System.out.println("--- Korijenski CA izvjestaj verifikacije: ---");
        System.out.println("Subjekat: " + cert.getSubjectX500Principal());
        System.out.println("Izdavac:  " + cert.getIssuerX500Principal());
        System.out.println("Serijski broj:  " + cert.getSerialNumber());
        System.out.println("Basic Constraints status: " + (cert.getBasicConstraints() != -1));
        System.out.println("Algoritam: " + cert.getSigAlgName());
        System.out.println("------------------------------------");
    }

    public static void verifyVoterCA() throws Exception {
        char[] pass = ConfigManager.getCAPassword();

        KeyStore rootKs = KeyStore.getInstance("PKCS12", "BC");
        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "rootCA.p12")) {
            rootKs.load(fis, pass);
        }
        X509Certificate rootCert = (X509Certificate) rootKs.getCertificate("rootCA");

        KeyStore childKs = KeyStore.getInstance("PKCS12", "BC");
        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "glasacCA.p12")) {
            childKs.load(fis, pass);
        }
        X509Certificate childCert = (X509Certificate) childKs.getCertificate("GlasacCA");

        childCert.verify(rootCert.getPublicKey());

        System.out.println("Glasac CA je validan");
        System.out.println("Subjekat: " + childCert.getSubjectX500Principal());
        System.out.println("Izdavac:  " + childCert.getIssuerX500Principal());
    }

    public static void verifyOrganizerCA() throws Exception {
        char[] pass = ConfigManager.getCAPassword();

        KeyStore rootKs = KeyStore.getInstance("PKCS12", "BC");
        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "rootCA.p12")) {
            rootKs.load(fis, pass);
        }
        X509Certificate rootCert = (X509Certificate) rootKs.getCertificate("rootCA");

        KeyStore childKs = KeyStore.getInstance("PKCS12", "BC");
        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "organizatorCA.p12")) {
            childKs.load(fis, pass);
        }
        X509Certificate childCert = (X509Certificate) childKs.getCertificate("OrganizatorCA");

        childCert.verify(rootCert.getPublicKey());

        System.out.println("Organizator CA je validan");
        System.out.println("Subjekat: " + childCert.getSubjectX500Principal());
        System.out.println("Izdavac:  " + childCert.getIssuerX500Principal());
    }
}