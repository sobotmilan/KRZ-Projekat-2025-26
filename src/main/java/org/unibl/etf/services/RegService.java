package org.unibl.etf.services;

import org.bouncycastle.asn1.x500.X500Name;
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

    public void registerNewUser(String username, String userPassword, boolean isGlasac) throws IOException, KeyStoreException, NoSuchProviderException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException, OperatorCreationException {
        File userDirectory = new File("data" + File.separator + "users");
        if(!userDirectory.exists()) {
            userDirectory.mkdirs();
        }

        ChildCAAuthority authority = loadAuthority(isGlasac);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "BC");
        kpg.initialize(2048);
        KeyPair userKeyPair = kpg.generateKeyPair();


        X500Name subject = new X500Name("CN=" + username + ", O=UNIBL, C=BA");
        X500Name issuer = new JcaX509CertificateHolder(authority.childCert()).getSubject();

        long currentTime = System.currentTimeMillis();
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(issuer, new BigInteger(64, new SecureRandom()), new Date(currentTime), new Date(currentTime + (365L * 24 * 60 * 60 * 1000)), subject, userKeyPair.getPublic());

        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(authority.pKey());

        X509Certificate userCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(certBuilder.build(signer));

        storeUserInKeyStore(username,userPassword,userKeyPair.getPrivate(),userCert,authority.childCert(),authority.rootCert());

        mapUsernameToSerialNumber(username,userCert.getSerialNumber(), isGlasac);
    }

    public void mapUsernameToSerialNumber(String username, BigInteger serialNum, boolean isGlasac) throws IOException {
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

    private void storeUserInKeyStore(String user, String pass, PrivateKey pKey, X509Certificate... chain ) throws IOException, KeyStoreException, NoSuchProviderException, CertificateException, NoSuchAlgorithmException, UnrecoverableEntryException {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null,null);
        ks.setKeyEntry(user,pKey,pass.toCharArray(), chain);

        try(FileOutputStream fos = new FileOutputStream("data" + File.separator + "users" + File.separator + user + ".p12")) {
            ks.store(fos,pass.toCharArray());
        }
    }
}
