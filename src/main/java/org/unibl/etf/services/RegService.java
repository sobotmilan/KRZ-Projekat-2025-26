package org.unibl.etf.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.pki.*;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.rmi.UnexpectedException;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Properties;

public class RegService {
    public static ChildCAAuthority loadAuthority(boolean isGlasac) throws IOException, KeyStoreException, NoSuchProviderException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException {
        String fileName = isGlasac ? "glasacCA.p12" : "organizatorCA.p12";
        String alias = isGlasac ? "GlasacCA" : "OrganizatorCA";
        char[] pass = "AkoCitasOvoOkreniSeIZaboraviStaSiProcitao".toCharArray();

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try(FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + fileName)) {
            ks.load(fis,pass);
        }

        KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) ks.getEntry(alias, new KeyStore.PasswordProtection(pass));

        X509Certificate subCert = (X509Certificate) entry.getCertificate();
        X509Certificate rootCert = (X509Certificate) entry.getCertificateChain()[1];

        return new ChildCAAuthority(entry.getPrivateKey(), subCert, rootCert);
    }

    public static void registerNewUser(String identity, String password, boolean isGlasac, String... extras) throws IOException, KeyStoreException, NoSuchProviderException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException, OperatorCreationException {
        File userDirectory = new File("data" + File.separator + "users");
        if(!userDirectory.exists()) {
            userDirectory.mkdirs();
        }

        ChildCAAuthority authority = loadAuthority(isGlasac);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048);
        KeyPair userKeyPair = kpg.generateKeyPair();

        System.out.println("Kljucevi uspjesno generisani.");

        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.C, "BA");
        nameBuilder.addRDN(BCStyle.CN, identity);
        nameBuilder.addRDN(BCStyle.O, "UNIBL");

        if (isGlasac) {
            nameBuilder.addRDN(BCStyle.T, "Glasac");
            if(extras.length < 2) {
                throw new UnexpectedException("Nepravilan poziv metode sa nedostatkom argumenata!");
            }
            nameBuilder.addRDN(BCStyle.GIVENNAME, extras[0]);
            nameBuilder.addRDN(BCStyle.SURNAME, extras[1]);
        } else {
            nameBuilder.addRDN(BCStyle.T, "Organizator");
            if(extras.length != 1) {
                throw new UnexpectedException("Nepravilan poziv metode!");
            }
            nameBuilder.addRDN(BCStyle.OU, extras[0]);
        }
        X500Name subject = nameBuilder.build();

        X500Name issuer = new JcaX509CertificateHolder(authority.childCert()).getSubject();

        long currentTime = System.currentTimeMillis();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(issuer, new BigInteger(64, new SecureRandom()), new Date(currentTime), new Date(currentTime + (365L * 24 * 60 * 60 * 1000)), subject, userKeyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(authority.pKey());
        X509Certificate userCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certBuilder.build(signer));

        storeUserInKeyStore(identity,password,userKeyPair.getPrivate(),userCert,authority.childCert(),authority.rootCert());
        mapUsernameToSerialNumber(identity,userCert.getSerialNumber(), isGlasac);

        System.out.println("Digitalni sertifikat uspjesno generisan i pohranjen.");
    }

    public static void mapUsernameToSerialNumber(String username, BigInteger serialNum, boolean isGlasac) throws IOException {
        File mapFile = new File("data" + File.separator + "auth" + File.separator + (isGlasac ? "glasaci_serijski_brojevi.properties" : "organizatori_serijski_brojevi.properties"));
        mapFile.getParentFile().mkdirs();

        Properties properties = new Properties();
        if(mapFile.exists()) {
            try(FileInputStream fis = new FileInputStream(mapFile)) {
                properties.load(fis);
            }
        }

        properties.setProperty(username,serialNum.toString());

        try(FileOutputStream fos = new FileOutputStream(mapFile)) {
            properties.store(fos, "Mapiranje korisnickih imena u serijske brojeve radi povlacenja u slucaju 3 neuspjesna pokusaja prijave!");
        }
    }

    private static void storeUserInKeyStore(String user, String pass, PrivateKey pKey, X509Certificate... chain ) throws IOException, KeyStoreException, NoSuchProviderException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null,null);
        ks.setKeyEntry(user,pKey,pass.toCharArray(), chain);

        String filename = chain[0].getSerialNumber().toString();
        File outFile = new File("data" + File.separator + "users" + File.separator + filename + ".p12");
        outFile.getParentFile().mkdirs();

        try(FileOutputStream fos = new FileOutputStream(outFile)) {
            ks.store(fos,pass.toCharArray());
            System.out.println("VAZNO!!!!!!!!!!" + "\n" + "Vas digitalni sertifikat je sacuvan kao: " + filename + ".p12\n"+ "Ovaj fajl se nalazi u folderu 'data/users/'. Prilikom prijave neophodno je da prilozite apsolutnu putanju do Vaseg sertifikata, sto ce ukljucivati i naziv samog fajla pomocu kog ce biti moguce verifikovati Vas identitet!");
        }

        Path exportFolder = Paths.get(System.getProperty("user.home"), ".topsecret");
        File exportFile = exportFolder.resolve(filename).toFile();

        try {
            if (!exportFile.getParentFile().exists()) {
                exportFile.getParentFile().mkdirs();
            }
            Files.copy(outFile.toPath(), exportFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            System.out.println("VAZNO!!!!!!!!!!");
            System.out.println("Digitalni sertifikat je uspješno kreiran i pohranjen u interno skladiste pod nazivom: " + filename + ".p12" +".");
            System.out.println("Rezervna kopija je takodje kreirana na lokaciji:");
            System.out.println(exportFile.getAbsolutePath());
            System.out.println("Molimo da pazite na ovu kopiju i ne dijelite je ni sa kim.");
        } catch (IOException e) {
            System.err.println("Upozorenje: Rezervna kopija nije kreirana, ali je registracija završena.");
        }
    }
}
