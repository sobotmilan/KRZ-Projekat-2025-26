package org.unibl.etf.pki;

import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.unibl.etf.pki.RootCA;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.utility.ConfigManager;

import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Properties;

public class RootCAHandler {
    public static void generateRootCA() throws NoSuchProviderException, NoSuchAlgorithmException, IOException, OperatorCreationException, CertificateException, KeyStoreException, SignatureException, InvalidKeyException {
        KeyPair rootKeyPair = generateRSAKeyPair(4096);

        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.C, "BA");
        nameBuilder.addRDN(BCStyle.CN, "ETF-Root-CA");
        nameBuilder.addRDN(BCStyle.O, "UNIBL");
        nameBuilder.addRDN(BCStyle.OU, "ETF");
        X500Name name = nameBuilder.build();


        BigInteger serial = new BigInteger(64, new SecureRandom());
        Date notBefore = new Date();
        Date notAfter = new Date(System.currentTimeMillis() + (10L * 365 * 24 * 60 * 60 * 1000));

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(name,serial,notBefore,notAfter,name,rootKeyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(1));
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(rootKeyPair.getPrivate());

        X509Certificate rootCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certBuilder.build(signer));

        rootCert.verify(rootKeyPair.getPublic());

        char[] pass = ConfigManager.getCAPassword();

        File dir = new File("data" + File.separator + "ca");
        dir.mkdirs();

        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null,null);
        ks.setKeyEntry("rootCA", rootKeyPair.getPrivate(), pass, new java.security.cert.Certificate[]{rootCert});

        try (FileOutputStream fos = new FileOutputStream(dir + File.separator + "rootCA.p12")) {
            ks.store(fos,pass);
        }
    }

    public static RootCA loadRootCA() throws KeyStoreException, NoSuchProviderException, IOException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        char[] pass = ConfigManager.getCAPassword();

        try (FileInputStream fis = new FileInputStream("data" + File.separator + "ca" + File.separator + "rootCA.p12")) {
            ks.load(fis, pass);
            KeyStore.PasswordProtection keyPass = new KeyStore.PasswordProtection(pass);
            KeyStore.PrivateKeyEntry rootEntry = (KeyStore.PrivateKeyEntry) ks.getEntry("rootCA", keyPass);
            return new RootCA(rootEntry.getPrivateKey(), (X509Certificate) rootEntry.getCertificate());
        }
    }

    private static KeyPair generateRSAKeyPair(int size) throws NoSuchProviderException, NoSuchAlgorithmException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC") ;
        kpg.initialize(size);
        return kpg.generateKeyPair();
    }


}
