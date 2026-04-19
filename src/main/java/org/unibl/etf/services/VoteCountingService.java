package org.unibl.etf.services;

import org.unibl.etf.App.App;
import org.bouncycastle.util.encoders.Hex;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.LocalDateTime;
import java.util.*;

public class VoteCountingService {
    private static final String BASE_DIR = "data" + File.separator + "voting";
    private static final Scanner scanner = new Scanner(System.in);

    public static void manageVotings(PrivateKey orgKey) {
        File root = new File(BASE_DIR);
        File[] votings = root.listFiles(File::isDirectory);

        if (votings == null) {
            return;
        }

        System.out.println("SPISAK SVIH GLASANJA:");
        for (File vote : votings) {
            String id = vote.getName();
            try {
                Properties properties = MetadataService.loadAndVerifyMetadata(id);
                if (properties == null) {
                    System.out.printf("%s - [PRESKOCENO: neispravni metapodaci]\n", id);
                    continue;
                }

                String status = getVotingStatus(properties);
                System.out.printf("%s - %s (%s) -- %s\n", id, properties.getProperty("title"), status, properties.getProperty("description"));
            } catch (Exception e) {
                System.out.printf("%s - Greska pri ucitavanju metapodataka: %s]\n", id, e.getMessage());
            }
        }

        System.out.println("0. Nazad");
        System.out.print("Unesite ID glasanja: ");
        String targetId = scanner.nextLine();

        if (!targetId.equals("0")) {
            try {
                Properties properties = MetadataService.loadAndVerifyMetadata(targetId);
                if (properties == null) {
                    System.out.println("Greska: Metapodaci glasanja su neispravni.");
                    return;
                }

                String status = getVotingStatus(properties);

                if (!status.equals("ZAVRSENO")) {
                    System.out.println("Glasanje je " + status.toLowerCase() + ". Brojanje/pregled je moguc tek nakon zavrsetka.");
                    return;
                }

                System.out.println("1. Pokreni brojanje glasova (generise novi izvjestaj)");
                System.out.println("2. Pregledaj postojeci izvjestaj (verifikuje integritet)");
                System.out.print("Vas izbor: ");
                String subChoice = scanner.nextLine();

                if ("1".equals(subChoice)) {
                    countVotesAndGenerateReport(targetId, orgKey);
                } else if ("2".equals(subChoice)) {
                    verifyAndDisplayReport(targetId);
                }
            } catch (Exception e) {
                System.out.println("Greska: " + e.getMessage());
            }
        }
    }

    private static void generateReport(String votingId, Map<String, Integer> results, PrivateKey organizerPKey) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("IZVJESTAJ O GLASANJU:\n");
        sb.append("ID Glasanja: ").append(votingId).append("\n");
        sb.append("-------------------------------------------\n");
        results.forEach((candidate, count) -> sb.append(candidate).append(": ").append(count).append(" glasova\n"));
        sb.append("-------------------------------------------\n");

        byte[] contentBytes = sb.toString().getBytes(StandardCharsets.UTF_8);

        String signatureHex = signReport(contentBytes, organizerPKey);
        byte[] signatureBytes = Hex.decode(signatureHex);

        File reportFile = new File(BASE_DIR + File.separator + votingId + File.separator + "rezultati.rep");
        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(reportFile))) {
            dos.writeInt(contentBytes.length);
            dos.write(contentBytes);
            dos.writeInt(signatureBytes.length);
            dos.write(signatureBytes);
        }
    }

    private static String signReport(byte[] reportContent, PrivateKey organizerPrivateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA", "BC");
        signature.initSign(organizerPrivateKey);
        signature.update(reportContent);

        byte[] sigBytes = signature.sign();
        return Hex.toHexString(sigBytes);
    }

    private static void verifyAndDisplayReport(String votingId) {
        File reportFile = new File(BASE_DIR + File.separator + votingId + File.separator + "rezultati.rep");

        if (!reportFile.exists()) {
            System.out.println("Izvjestaj nije pronadjen. Prvo pokrenite brojanje.");
            return;
        }

        try (DataInputStream dis = new DataInputStream(new FileInputStream(reportFile))) {
            byte[] contentBytes = new byte[dis.readInt()];
            dis.readFully(contentBytes);

            byte[] signatureBytes = new byte[dis.readInt()];
            dis.readFully(signatureBytes);

            var orgCert = App.loadOrganizerCert(votingId);
            boolean isValid = verifySignature(contentBytes, Hex.toHexString(signatureBytes), orgCert.getPublicKey());

            if (isValid) {
                System.out.println();
                System.out.print(new String(contentBytes, StandardCharsets.UTF_8));
                System.out.println();
                System.out.println("STATUS POTPISA: Autentican i netaknut");
            } else {
                System.out.println("NEMOGUCE VERIFIKOVATI AUTENTICNOST I INTEGRITET IZVJESTAJA!");
            }
        } catch (EOFException e) {
            System.out.println("STRUKTURALNA GRESKA: Fajl je skracen ili ostecen!");
            System.out.println("NEMOGUCE VERIFIKOVATI AUTENTICNOST I INTEGRITET IZVJESTAJA!");
        } catch (Exception e) {
            System.out.println("Greska pri citanju izvjestaja: " + e.getMessage());
            System.out.println("NEMOGUCE VERIFIKOVATI AUTENTICNOST I INTEGRITET IZVJESTAJA!");
        }
    }

    private static boolean verifySignature(byte[] data, String signatureHex, PublicKey publicKey) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA", "BC");
            sig.initVerify(publicKey);
            sig.update(data);

            byte[] signatureBytes = Hex.decode(signatureHex);
            return sig.verify(signatureBytes);
        } catch (Exception e) {
            System.out.println("Greska pri kriptografskoj verifikaciji: " + e.getMessage());
            return false;
        }
    }

    private static String getVotingStatus(Properties p) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start = LocalDateTime.parse(p.getProperty("startTime"));
        LocalDateTime end = LocalDateTime.parse(p.getProperty("endTime"));
        if (now.isBefore(start)) return "NIJE POCELO";
        if (now.isAfter(end)) return "ZAVRSENO";
        return "U TOKU";
    }

    public static Map<String, Integer> countVotes(String votingId, PrivateKey organizerPrivateKey) {
        Map<String, Integer> results = new HashMap<>();
        File votesDir = new File(BASE_DIR + File.separator + votingId + File.separator + "ballots");

        if (!votesDir.exists()) {
            System.out.println("Nema pristiglih glasova za ovo glasanje.");
            return results;
        }

        int corruptedBallotCounter = 0;
        File[] files = votesDir.listFiles();
        if (files == null) {
            System.out.println("Nema pristiglih glasova za ovo glasanje.");
            return results;
        }

        for (File voteFile : files) {
            if (voteFile.isFile() && voteFile.getName().endsWith(".vote")) {
                try {
                    String vote = decryptVote(voteFile, organizerPrivateKey);
                    results.put(vote, results.getOrDefault(vote, 0) + 1);
                } catch (Exception e) {
                    corruptedBallotCounter++;
                    System.out.println("UPOZORENJE: Preskocen ostecen glas: " + voteFile.getName());
                }
            }
        }

        if (corruptedBallotCounter > 0) {
            System.out.println("Ukupno nevazecih/ostecenih glasova = " + corruptedBallotCounter);
        }
        return results;
    }

    private static String decryptVote(File voteFile, PrivateKey organizerPrivateKey) throws Exception {
        try (DataInputStream dis = new DataInputStream(new FileInputStream(voteFile))) {
            int version = dis.readInt();
            if (version != 2) {
                throw new Exception("Nepodrzana verzija ballot formata: " + version);
            }

            int receiptLen = dis.readInt();
            if (receiptLen <= 0 || receiptLen > 512) throw new Exception("Neispravan receipt length.");
            byte[] receiptBytes = new byte[receiptLen];
            dis.readFully(receiptBytes);
            String receipt = new String(receiptBytes, StandardCharsets.UTF_8);

            int nonceLen = dis.readInt();
            if (nonceLen <= 0 || nonceLen > 64) throw new Exception("Neispravan nonce length.");
            byte[] nonce = new byte[nonceLen];
            dis.readFully(nonce);

            int encKeyLen = dis.readInt();
            if (encKeyLen <= 0 || encKeyLen > 4096) throw new Exception("Neispravan encrypted key length.");
            byte[] encryptedKey = new byte[encKeyLen];
            dis.readFully(encryptedKey);

            int sigLen = dis.readInt();
            if (sigLen <= 0 || sigLen > 4096) throw new Exception("Neispravan signature length.");
            byte[] signature = new byte[sigLen];
            dis.readFully(signature);

            int voteLen = dis.readInt();
            if (voteLen <= 0 || voteLen > 1_000_000) throw new Exception("Neispravan encrypted vote length.");
            byte[] encryptedVote = new byte[voteLen];
            dis.readFully(encryptedVote);

            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC");
            javax.crypto.spec.OAEPParameterSpec oaepParams = new javax.crypto.spec.OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    java.security.spec.MGF1ParameterSpec.SHA256,
                    javax.crypto.spec.PSource.PSpecified.DEFAULT
            );
            rsaCipher.init(Cipher.DECRYPT_MODE, organizerPrivateKey, oaepParams);
            byte[] aesKeyBytes = rsaCipher.doFinal(encryptedKey);

            SecretKeySpec aesKey = new SecretKeySpec(aesKeyBytes, "AES");
            Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            javax.crypto.spec.GCMParameterSpec gcmSpec = new javax.crypto.spec.GCMParameterSpec(128, nonce);
            aesCipher.init(Cipher.DECRYPT_MODE, aesKey, gcmSpec);

            byte[] decryptedVote = aesCipher.doFinal(encryptedVote);
            return new String(decryptedVote, StandardCharsets.UTF_8);
        }
    }

    public static void countVotesAndGenerateReport(String votingId, PrivateKey organizerPrivateKey) throws Exception {
        Map<String, Integer> results = countVotes(votingId, organizerPrivateKey);

        System.out.println("REZULTATI GLASANJA:");
        if (results.isEmpty()) {
            System.out.println("Nema vazecih glasova za prikazati.");
        } else {
            results.forEach((candidate, count) -> System.out.printf("%-16s : %d glas(a)\n", candidate, count));
        }

        generateReport(votingId, results, organizerPrivateKey);

        System.out.println("Proces brojanja glasova je sada zavrsen. Izvjestaj je generisan i potpisan.");
    }
}