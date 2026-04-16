package org.unibl.etf.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.pki.ChildCAAuthority;

import java.io.*;
import java.math.BigInteger;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class CRLService {
    private static final String revocationDir = "data" + File.separator + "ca" + File.separator;

    public void revokeCertificate(X509Certificate userCert, ChildCAAuthority auth, String fileName) throws Exception {
        X509v2CRLBuilder crlBuilder = new X509v2CRLBuilder(new X500Name(auth.childCert().getSubjectX500Principal().getName()), new Date());

        crlBuilder.addCRLEntry(userCert.getSerialNumber(), new Date(), CRLReason.privilegeWithdrawn);

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC").build(auth.pKey());

        X509CRL crl = new JcaX509CRLConverter()
                .setProvider("BC").getCRL(crlBuilder.build(signer));

        try (FileOutputStream fos = new FileOutputStream("data/ca/" + fileName)) {
            fos.write(crl.getEncoded());
        }
    }

    public void addSerialToFile(BigInteger serial, boolean isGlasac) throws IOException {
        String fileName = isGlasac ? "glasaci.txt" : "organizatori.txt";
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(revocationDir + fileName, true)))) {
            out.println(serial.toString());
        }
    }

    private List<BigInteger> loadRevokedSerials(boolean isGlasac) throws IOException {
        List<BigInteger> serials = new ArrayList<>();
        File file = new File(revocationDir + (isGlasac ? "glasaci.txt" : "organizatori.txt"));
        if (!file.exists()) return serials;

        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = br.readLine()) != null) {
                serials.add(new BigInteger(line.trim()));
            }
        }
        return serials;
    }

    public void generateCRL(ChildCAAuthority auth, boolean isGlasac) throws Exception {
        X509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(auth.childCert(), new Date());

        List<BigInteger> revokedSerials = loadRevokedSerials(isGlasac);
        for (BigInteger serial : revokedSerials) {
            crlBuilder.addCRLEntry(serial, new Date(), CRLReason.privilegeWithdrawn);
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(auth.pKey());
        X509CRL crl = new JcaX509CRLConverter().setProvider("BC").getCRL(crlBuilder.build(signer));

        String fileName = isGlasac ? "glasac.crl" : "organizator.crl";
        try (FileOutputStream fos = new FileOutputStream(revocationDir + fileName)) {
            fos.write(crl.getEncoded());
        }
    }
}