package org.unibl.etf.dev.sobotmilan;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.unibl.etf.App.App;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;


public class Main {
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());

        App app = new App();
        app.displayEntryPoint();
    }

    public static void verifyRootCA() throws Exception {
        char[] pass = "AkoCitasOvoOkreniSeIZaboraviStaSiProcitao".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");


        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "rootCA.p12")) {
            ks.load(fis,pass);
        }

        X509Certificate cert = (X509Certificate) ks.getCertificate("rootCA");
        PublicKey pubKey = cert.getPublicKey();

        cert.verify(pubKey);

        System.out.println("--- Korijenski CA izvjestaj verifikacije: ---");
        System.out.println("Subjekat: " + cert.getSubjectX500Principal());
        System.out.println("Izdavac:  " + cert.getIssuerX500Principal());
        System.out.println("Serijski broj:  " + cert.getSerialNumber());
        System.out.println("Basic Constraints status: " + (cert.getBasicConstraints() != -1));
        System.out.println("Algoritam koristen za potpis: " + cert.getSigAlgName());
        System.out.println("------------------------------------");
    }
}