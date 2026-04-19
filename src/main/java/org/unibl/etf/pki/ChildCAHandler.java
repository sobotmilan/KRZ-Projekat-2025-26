package org.unibl.etf.pki;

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
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.utility.ConfigManager;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Properties;

public class ChildCAHandler {
    private final RootCA root;

    public ChildCAHandler() throws Exception {
        this.root = RootCAHandler.loadRootCA();
    }

    public void generateOrganizatorCA() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA","BC");
        kpg.initialize(2048);
        KeyPair subKeyPair = kpg.generateKeyPair();

        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.C, "BA");
        nameBuilder.addRDN(BCStyle.CN, "ETF-Organizator-CA");
        nameBuilder.addRDN(BCStyle.O, "UNIBL");
        nameBuilder.addRDN(BCStyle.OU, "ETF");
        X500Name name = nameBuilder.build();
        X500Name issuer = new JcaX509CertificateHolder(root.cert()).getSubject();

        long currentTime = System.currentTimeMillis();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(issuer, new BigInteger(64,new SecureRandom()), new Date(currentTime), new Date(currentTime + (10L * 365 * 24 * 60 * 60 * 1000)), name, subKeyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(root.privKey());
        X509Certificate subCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certBuilder.build(signer));

        this.serializeSubCA("organizatorCA.p12", "OrganizatorCA", subKeyPair.getPrivate(), subCert);
    }

    public void generateGlasacCA() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048);
        KeyPair subKeyPair = kpg.generateKeyPair();

        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        nameBuilder.addRDN(BCStyle.C, "BA");
        nameBuilder.addRDN(BCStyle.CN, "ETF-Glasac-CA");
        nameBuilder.addRDN(BCStyle.O, "UNIBL");
        nameBuilder.addRDN(BCStyle.OU, "ETF");
        X500Name name = nameBuilder.build();
        X500Name issuer = new JcaX509CertificateHolder(root.cert()).getSubject();

        long currentTime = System.currentTimeMillis();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(issuer, new BigInteger(64, new SecureRandom()), new Date(currentTime), new Date(currentTime + (5L * 365 * 24 * 60 * 60 * 1000)), name, subKeyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(root.privKey());
        X509Certificate subCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certBuilder.build(signer));

        serializeSubCA("glasacCA.p12", "GlasacCA", subKeyPair.getPrivate(), subCert);
    }


    private void serializeSubCA(String fileName, String alias, PrivateKey pKey, X509Certificate certi) throws KeyStoreException, NoSuchProviderException, CertificateException, IOException, NoSuchAlgorithmException {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null,null);

        char[] pass = ConfigManager.getCAPassword();

        java.security.cert.Certificate[] certChain = {certi, root.cert()};
        ks.setKeyEntry(alias,pKey,pass,certChain);

        try(FileOutputStream fos = new FileOutputStream("data" + File.separator + "ca" + File.separator + fileName)){
            ks.store(fos,pass);
        }

    }
}
