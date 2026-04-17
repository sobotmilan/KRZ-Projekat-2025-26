package org.unibl.etf.dev.sobotmilan;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.unibl.etf.pki.ChildCAHandler;
import org.unibl.etf.pki.RootCAHandler;
import org.unibl.etf.services.LoginService;
import org.unibl.etf.services.RegService;
import org.unibl.etf.services.VotingService;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;

public class Main {
    public static void main(String[] args) {
        System.out.printf("Hello and welcome!");

        Security.addProvider(new BouncyCastleProvider());
        System.out.println("Provider registered: Bouncy Castle");

        if (Security.getProvider("BC") == null) {
            System.out.println("Bouncy Castle provider NOT found. Check your Maven dependencies.");
        } else {
            System.out.println("BC Provider Version: " + Security.getProvider("BC").getVersionStr());
        }

        try{
            System.out.println("Generating root CA...");
            RootCAHandler.generateRootCA();
            System.out.println("Generation successful!");

            verifyRootCA();

            ChildCAHandler childHandler = new ChildCAHandler();
            System.out.println("Generating organizator CA...");
            childHandler.generateOrganizatorCA();
            System.out.println("Generating glasac CA...");
            childHandler.generateGlasacCA();
            System.out.println("Sub-CAs generated successfully!");

            RegService regService = new RegService();

            System.out.println("Registrovanje probnog glasača: msobot_glasac...");
            regService.registerNewUser("msobot_glasac", "etf_pass_2026", true);

            System.out.println("Registrovanje probnog organizatora: msobot_organizator...");
            regService.registerNewUser("msobot_organizator", "etf_pass_123", false);

            File glasac = new File("data/users/msobot_glasac.p12");
            File organizator = new File("data/users/msobot_organizator.p12");

            System.out.println("Registrovanje uspjesno!");

            System.out.println("Pokusaj ulogovanja sa msobot_glasac...");
            boolean loginSuccess = LoginService.login("msobot_glasac", "etf_pass_2026", glasac, true, RegService.loadAuthority(true));
            System.out.println("Rezultat: " + loginSuccess);

            if (loginSuccess) {
                String pollId = "TEST_GLASANJE_001";
                System.out.println("Kreiranje glasanja i glasanje...");

                VotingService.serializeMetadata(pollId, "Testna Anketa", "Opcija A, Opcija B",
                        LocalDateTime.now().minusHours(1), LocalDateTime.now().plusHours(1));

                if (VotingService.votingIsActive(pollId)) {
                    System.out.println("Glasanje aktivno");
                }
            }

            System.out.println("testiranje mehanizma za revokaciju:");
            for (int i = 1; i <= 3; i++) {
                LoginService.login("msobot_glasac", "nekasifra", glasac, true, RegService.loadAuthority(true));
            }

            System.out.println("Prijava sa ispravnom sifrom nakon povlacenja:");
            try {
                LoginService.login("msobot_glasac", "etf_pass_2026", glasac, true, RegService.loadAuthority(true));
            } catch (Exception e) {
                System.out.println("Neuspjesna prijava, uspjesan test.");
            }

        }catch(Exception e) {
            e.printStackTrace();
        }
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