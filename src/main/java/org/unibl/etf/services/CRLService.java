package org.unibl.etf.services;

import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.unibl.etf.pki.ChildCAAuthority;

import java.io.*;
import java.math.BigInteger;
import java.security.cert.X509CRL;
import java.util.*;

public class CRLService {
    private static final String REVOCATION_DIR = "data" + File.separator + "crl" + File.separator;

    private static final long CRL_VALIDITY_MILLIS = 24L * 60L * 60L * 1000L;

    public void addSerialToFile(BigInteger serial, boolean isGlasac) throws IOException {
        String fileName = isGlasac ? "glasaci.txt" : "organizatori.txt";
        File revocationFile = new File(REVOCATION_DIR + fileName);

        if (revocationFile.getParentFile() != null) {
            revocationFile.getParentFile().mkdirs();
        }

        Map<BigInteger, Date> existing = loadRevokedSerialsWithDates(isGlasac);
        if (existing.containsKey(serial)) {
            return;
        }

        long now = System.currentTimeMillis();
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(revocationFile, true)))) {
            out.println(serial + "," + now);
        }
    }


    private List<BigInteger> loadRevokedSerials(boolean isGlasac) throws IOException {
        return new ArrayList<>(loadRevokedSerialsWithDates(isGlasac).keySet());
    }

    private Map<BigInteger, Date> loadRevokedSerialsWithDates(boolean isGlasac) throws IOException {
        Map<BigInteger, Date> serials = new LinkedHashMap<>();
        File file = new File(REVOCATION_DIR + (isGlasac ? "glasaci.txt" : "organizatori.txt"));
        if (!file.exists()) {
            return serials;
        }

        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;

                String[] parts = trimmed.split(",");
                try {
                    BigInteger serial = new BigInteger(parts[0].trim());
                    Date revocationDate;
                    if (parts.length >= 2) {
                        long ts = Long.parseLong(parts[1].trim());
                        revocationDate = new Date(ts);
                    } else {
                        revocationDate = new Date();
                    }
                    serials.putIfAbsent(serial, revocationDate);
                } catch (Exception ignored) {
                }
            }
        }
        return serials;
    }

    public void generateCRL(ChildCAAuthority auth, boolean isGlasac) throws Exception {
        Date now = new Date();
        Date nextUpdate = new Date(now.getTime() + CRL_VALIDITY_MILLIS);

        X509v2CRLBuilder crlBuilder = new JcaX509v2CRLBuilder(auth.childCert(), now);
        crlBuilder.setNextUpdate(nextUpdate);

        Map<BigInteger, Date> revoked = loadRevokedSerialsWithDates(isGlasac);
        for (Map.Entry<BigInteger, Date> entry : revoked.entrySet()) {
            BigInteger serial = entry.getKey();
            Date revocationDate = entry.getValue();
            crlBuilder.addCRLEntry(serial, revocationDate, CRLReason.privilegeWithdrawn);
        }

        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

        crlBuilder.addExtension(
                Extension.authorityKeyIdentifier,
                false,
                extUtils.createAuthorityKeyIdentifier(auth.childCert())
        );

        BigInteger crlNumber = loadAndIncrementCrlNumber(isGlasac);
        crlBuilder.addExtension(
                Extension.cRLNumber,
                false,
                new CRLNumber(crlNumber)
        );

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA")
                .setProvider("BC")
                .build(auth.pKey());

        X509CRL crl = new JcaX509CRLConverter()
                .setProvider("BC")
                .getCRL(crlBuilder.build(signer));

        String fileName = isGlasac ? "glasac.crl" : "organizator.crl";
        File revocationFile = new File(REVOCATION_DIR + fileName);
        if (revocationFile.getParentFile() != null) {
            revocationFile.getParentFile().mkdirs();
        }

        try (FileOutputStream fos = new FileOutputStream(revocationFile)) {
            fos.write(crl.getEncoded());
        }
    }

    private BigInteger loadAndIncrementCrlNumber(boolean isGlasac) throws IOException {
        String numFileName = isGlasac ? "glasac.crlnum" : "organizator.crlnum";
        File numFile = new File(REVOCATION_DIR + numFileName);

        if (numFile.getParentFile() != null) {
            numFile.getParentFile().mkdirs();
        }

        BigInteger current = BigInteger.ZERO;
        if (numFile.exists()) {
            try (BufferedReader br = new BufferedReader(new FileReader(numFile))) {
                String line = br.readLine();
                if (line != null && !line.trim().isEmpty()) {
                    current = new BigInteger(line.trim());
                }
            } catch (Exception ignored) {
                current = BigInteger.ZERO;
            }
        }

        BigInteger next = current.add(BigInteger.ONE);
        try (PrintWriter pw = new PrintWriter(new FileWriter(numFile, false))) {
            pw.println(next.toString());
        }

        return next;
    }
}