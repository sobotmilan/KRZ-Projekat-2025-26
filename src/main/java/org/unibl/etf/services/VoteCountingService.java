package org.unibl.etf.services;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.security.PrivateKey;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class VoteCountingService {
    private static final String voteDir = "data" + File.separator + "voting";
    private static Scanner scanner;

    static{
        scanner = new Scanner(System.in);
    }


    public static void manageVotings(PrivateKey orgKey) {
        File root = new File("data" + File.separator + "voting");
        File[] votings = root.listFiles(File::isDirectory);

        System.out.println("SPISAK SVIH GLASANJA:");
        for (File vote : votings) {
            String id = vote.getName();
            try {
                boolean finished = canStartTally(id);
                String status = finished ? "ZAVRSENO" : "U TOKU";
                System.out.println(id + " " + status);
            } catch (IOException e) {}
        }
        System.out.println("0. Nazad");
        System.out.print("Unesite ID glasanja za brojanje: ");
        String targetId = scanner.nextLine();

        if (!targetId.equals("0")) {
            try {
                if (canStartTally(targetId)) {
                    countVotesAndGenerateReport(targetId, orgKey);
                } else {
                    System.out.println("Glasanje jos uvijek traje!");
                }
            } catch (Exception e) {
                System.out.println("Izuzetak " + e.getMessage());
            }
        }
    }

    public static Map<String, Integer> countVotes(String votingId, PrivateKey organizatorPrivateKey) throws Exception {
        Map<String, Integer> results = new HashMap<>();
        File votesDir = new File(voteDir + File.separator + votingId + File.separator + "votes");

        if (!votesDir.exists()) {
            return results;
        }

        for (File voteFile : Objects.requireNonNull(votesDir.listFiles())) {
            if (voteFile.isFile() && voteFile.getName().endsWith(".vote")) {
                String vote = decryptVote(voteFile, organizatorPrivateKey);
                results.put(vote, results.getOrDefault(vote, 0) + 1);
            }
        }
        return results;
    }

    private static String decryptVote(File voteFile, PrivateKey organizerPrivateKey) throws Exception {
        try (DataInputStream dis = new DataInputStream(new FileInputStream(voteFile))) {
            byte[] initVector = new byte[dis.readInt()];
            dis.readFully(initVector);

            byte[] encryptedKey = new byte[dis.readInt()];
            dis.readFully(encryptedKey);

            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC");
            rsaCipher.init(Cipher.DECRYPT_MODE, organizerPrivateKey);
            byte[] aesKeyBytes = rsaCipher.doFinal(encryptedKey);
            SecretKeySpec aesKey = new SecretKeySpec(aesKeyBytes, "AES");

            byte[] signature = new byte[dis.readInt()];
            dis.readFully(signature);

            byte[] encryptedVote = new byte[dis.readInt()];
            dis.readFully(encryptedVote);

            Cipher aesCipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");
            aesCipher.init(Cipher.DECRYPT_MODE, aesKey, new IvParameterSpec(initVector));
            byte[] decryptedVote = aesCipher.doFinal(encryptedVote);

            return new String(decryptedVote);
        }
    }

    private static void generateReport(String votingId, Map<String, Integer> results, PrivateKey organizerPKey) throws Exception {
        StringBuilder reportBuilder = new StringBuilder();
        reportBuilder.append("IZVJEŠTAJ O GLASANJU:\n");
        reportBuilder.append("ID Glasanja: ").append(votingId).append("\n");
        reportBuilder.append("-------------------------------------------\n");

        results.forEach((candidate, count) -> {
            reportBuilder.append(candidate).append(": ").append(count).append(" glasova\n");
        });

        reportBuilder.append("-------------------------------------------\n");
        String reportContent = reportBuilder.toString();

        String signature = VotingService.signVote(reportContent.getBytes(), organizerPKey);

        File reportFile = new File(voteDir + File.separator + votingId + File.separator + "izvjestaj_glasanja.txt");
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(reportFile)))) {
            out.println(reportContent);
            out.println(signature);
        }
    }

    public static void countVotesAndGenerateReport(String votingId, PrivateKey organizerPrivateKey) throws Exception {
        Map<String, Integer> results = countVotes(votingId, organizerPrivateKey);

        generateReport(votingId, results, organizerPrivateKey);

        System.out.println("Proces brojanja glasova je sada zavrsen. Izvjestaj je generisan i potpisan.");
    }

    public static boolean canStartTally(String votingId) throws IOException {
        File metaFile = new File(voteDir + File.separator + votingId + File.separator + "metadata.properties");
        if (!metaFile.exists()) {
            throw new FileNotFoundException("Metapodaci za glasanje sa ovim glasackim ID-jem ne postoje!");
        }

        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(metaFile)) {
            properties.load(fis);
        }

        String endTimeAsString = properties.getProperty("endTime");
        LocalDateTime endTime = LocalDateTime.parse(endTimeAsString, DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        
        return LocalDateTime.now().isAfter(endTime);
    }
}
