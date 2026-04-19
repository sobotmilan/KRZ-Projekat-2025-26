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

import java.io.*;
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
    private static final String CONFIG_PATH = "data" + File.separator + "config.properties";

    private static char[] getCAPassword() throws IOException {
        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(CONFIG_PATH)) {
            properties.load(fis);
        }
        String pass = properties.getProperty("ca.keystore.pass");
        if (pass == null) throw new IOException("CA password missing in config!");
        return pass.toCharArray();
    }

    public static ChildCAAuthority loadAuthority(boolean isGlasac) throws Exception {
        String fileName = isGlasac ? "glasacCA.p12" : "organizatorCA.p12";
        String alias = isGlasac ? "GlasacCA" : "OrganizatorCA";
        char[] pass = getCAPassword();

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        try (FileInputStream fis = new FileInputStream("data/ca/" + fileName)) {
            ks.load(fis, pass);
        }

        KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) ks.getEntry(alias, new KeyStore.PasswordProtection(pass));
        java.security.cert.Certificate[] chain = entry.getCertificateChain();

        X509Certificate child = (X509Certificate) chain[0];
        X509Certificate root = (X509Certificate) chain[1];

        return new ChildCAAuthority(entry.getPrivateKey(), child, root);
    }

    public static void registerNewUser(String identity, String password, boolean isGlasac, String... extras) throws Exception {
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

        if (isGlasac) {
            nameBuilder.addRDN(BCStyle.CN, identity);
            nameBuilder.addRDN(BCStyle.O, "UNIBL");
            nameBuilder.addRDN(BCStyle.T, "Glasac");

            if(extras.length < 2) {
                throw new UnexpectedException("Nedostaju ime i prezime!");
            }
            nameBuilder.addRDN(BCStyle.GIVENNAME, extras[0]);
            nameBuilder.addRDN(BCStyle.SURNAME, extras[1]);
        } else {
            if(extras.length != 1) {
                throw new UnexpectedException("Nepravilan broj parametara!");
            }

            String orgName = extras[0];
            String orgID = identity;

            nameBuilder.addRDN(BCStyle.CN, orgName + " " + orgID);
            nameBuilder.addRDN(BCStyle.O, orgName);
            nameBuilder.addRDN(BCStyle.OU, orgID);
            nameBuilder.addRDN(BCStyle.T, "Organizator");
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

        System.out.println("Digitalni sertifikat uspjesno generisan i pohranjen.");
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
        }

        Path exportFolder = Paths.get(System.getProperty("user.home"), ".topsecret");
        File exportFile = exportFolder.resolve(filename+".p12").toFile();

        try {
            if (!exportFile.getParentFile().exists()) {
                exportFile.getParentFile().mkdirs();
            }
            Files.copy(outFile.toPath(), exportFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            System.out.println("\n-----------------------------------------------------------");
            System.out.println("Registracija uspjesna!");
            System.out.println("Serijski broj Vaseg digitalnog sertifikata: " + filename);
            System.out.println("Kreirana su dva primjerka, jedan se nalazi u data" + File.separator + "users.");
            System.out.println("Lokacija rezervne kopije: " + exportFile.getAbsolutePath());
            System.out.println("NAPOMENA: Putanju rezervne kopije koristite prilikom prijave na sistem. Nemojte dijeliti ovu datoteku ni sa kim drugim.");
            System.out.println("-----------------------------------------------------------\n");
        } catch (IOException e) {
            System.out.println("Upozorenje: Rezervna kopija nije kreirana, ali je registracija završena.");
        }
    }
}
