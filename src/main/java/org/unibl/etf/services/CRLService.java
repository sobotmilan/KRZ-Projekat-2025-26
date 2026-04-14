package org.unibl.etf.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.pki.ChildCAAuthority;

import java.io.FileOutputStream;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Date;

public class CRLService {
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
}