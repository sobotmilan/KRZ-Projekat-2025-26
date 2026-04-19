package org.unibl.etf.services;

import org.bouncycastle.util.encoders.Hex;
import org.unibl.etf.utility.DigestCalculator;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Properties;
import java.util.Scanner;
import java.util.UUID;

public class VotingService {
    private static final String voteDir = "data" + File.separator + "voting";
    private static final Scanner scanner;

    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    static {
        scanner = new Scanner(System.in);
    }

    public static String vote(String username, String selectedId, PrivateKey voterPrivateKey, X509Certificate orgCert) throws Exception {
        if (!votingIsActive(selectedId)) {
            throw new Exception("Glasanje nije aktivno.");
        }
        if (hasAlreadyVoted(username, selectedId)) {
            throw new Exception("Vec ste glasali u ovom glasanju.");
        }

        Properties properties = MetadataService.loadAndVerifyMetadata(selectedId);
        if (properties == null) {
            throw new Exception("Metapodaci glasanja su neispravni.");
        }

        String title = properties.getProperty("title");
        String desc = properties.getProperty("description");
        String optionsStr = properties.getProperty("options");
        String[] optionsArr = optionsStr.split(",");

        System.out.println("Naslov glasanja: " + title);
        System.out.println("Opis glasanja: " + desc);
        System.out.println("Odaberite jednu od opcija za ucesce u glasanju:");
        for (int i = 0; i < optionsArr.length; i++) {
            System.out.printf("%d. %s\n", (i + 1), optionsArr[i].trim());
        }
        System.out.println("0. Odustanak od ucesca u ovom glasanju");

        int userChoice = -1;
        while (userChoice < 0 || userChoice > optionsArr.length) {
            System.out.print("Vas izbor: ");
            if (scanner.hasNextInt()) {
                userChoice = scanner.nextInt();
            }
            scanner.nextLine();
        }

        if (userChoice == 0) {
            return null;
        }

        String choice = optionsArr[userChoice - 1].trim();
        String voteReceipt = UUID.randomUUID().toString();

        encryptVote(choice, orgCert, selectedId, voterPrivateKey, username, voteReceipt);

        return voteReceipt;
    }

    public static void encryptVote(String choice,
                                   X509Certificate organizerCert,
                                   String voteId,
                                   PrivateKey voterPrivateKey,
                                   String username,
                                   String voteReceipt) throws Exception {

        organizerCert.checkValidity();
        boolean[] ku = organizerCert.getKeyUsage();
        if (ku != null && ku.length > 2 && !ku[2]) { // keyEncipherment
            throw new Exception("Sertifikat organizatora nema keyEncipherment dozvolu.");
        }

        KeyGenerator keyGen = KeyGenerator.getInstance("AES", "BC");
        keyGen.init(256);
        SecretKey aesKey = keyGen.generateKey();

        byte[] nonce = new byte[GCM_IV_LEN];
        new java.security.SecureRandom().nextBytes(nonce);

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, nonce);
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, gcmSpec);
        byte[] encryptedVote = aesCipher.doFinal(choice.getBytes(StandardCharsets.UTF_8));

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );
        rsaCipher.init(Cipher.ENCRYPT_MODE, organizerCert.getPublicKey(), oaepParams);
        byte[] encryptedKey = rsaCipher.doFinal(aesKey.getEncoded());

        String voterSignature = signVote(voteId, voteReceipt, nonce, encryptedKey, encryptedVote, voterPrivateKey);

        serializeVote(voteId, voteReceipt, encryptedVote, encryptedKey, nonce, voterSignature, username);
    }

    public static String signVote(String voteId, String voteReceipt, byte[] nonce, byte[] encryptedKey, byte[] encryptedVote, PrivateKey voterPKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA", "BC");
        signature.initSign(voterPKey);
        signature.update(buildSignedPayload(voteId, voteReceipt, nonce, encryptedKey, encryptedVote));

        byte[] sigBytes = signature.sign();
        return Hex.toHexString(sigBytes);
    }

    private static byte[] buildSignedPayload(String voteId, String voteReceipt, byte[] nonce, byte[] encryptedKey, byte[] encryptedVote) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(bos);

        byte[] voteIdBytes = voteId.getBytes(StandardCharsets.UTF_8);
        byte[] receiptBytes = voteReceipt.getBytes(StandardCharsets.UTF_8);

        dos.writeInt(voteIdBytes.length);
        dos.write(voteIdBytes);

        dos.writeInt(receiptBytes.length);
        dos.write(receiptBytes);

        dos.writeInt(nonce.length);
        dos.write(nonce);

        dos.writeInt(encryptedKey.length);
        dos.write(encryptedKey);

        dos.writeInt(encryptedVote.length);
        dos.write(encryptedVote);

        dos.flush();
        return bos.toByteArray();
    }

    public static String getVoteFilename(String username, String voteID) {
        String rawStr = username + "::" + voteID;
        return DigestCalculator.SHA256(rawStr.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    public static void serializeVote(String voteID, String voteReceipt, byte[] encryptedVote, byte[] encryptedKey, byte[] nonce, String voterSignature, String username) throws IOException {
        File ballotsDir = new File(voteDir + File.separator + voteID + File.separator + "ballots");
        if (!ballotsDir.exists()) {
            ballotsDir.mkdirs();
        }

        String fileName = getVoteFilename(username, voteID) + ".vote";
        File voteFile = new File(ballotsDir, fileName);

        if (voteFile.exists()) {
            throw new IOException("Glas je vec zabiljezen za ovog korisnika.");
        }

        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(voteFile))) {
            dos.writeInt(2);

            byte[] receiptBytes = voteReceipt.getBytes(StandardCharsets.UTF_8);
            dos.writeInt(receiptBytes.length);
            dos.write(receiptBytes);

            dos.writeInt(nonce.length);
            dos.write(nonce);

            dos.writeInt(encryptedKey.length);
            dos.write(encryptedKey);

            byte[] sigBytes = Hex.decode(voterSignature);
            dos.writeInt(sigBytes.length);
            dos.write(sigBytes);

            dos.writeInt(encryptedVote.length);
            dos.write(encryptedVote);
        }
    }

    public static void serializeMetadata(String voteId, String title, String description, String options, LocalDateTime start, LocalDateTime end) throws IOException {
        File metaFile = new File(voteDir + File.separator + voteId + File.separator + "metadata.properties");
        metaFile.getParentFile().mkdirs();

        String startStr = start.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        String endStr = end.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);

        String hmac = MetadataService.hmac(title, description, options, startStr, endStr);

        Properties properties = new Properties();
        properties.setProperty("title", title);
        properties.setProperty("description", description);
        properties.setProperty("options", options);
        properties.setProperty("integrity", hmac);
        properties.setProperty("startTime", startStr);
        properties.setProperty("endTime", endStr);

        try (FileOutputStream fos = new FileOutputStream(metaFile)) {
            properties.store(fos, "Zasticeni metapodaci glasa.");
        }
    }

    public static boolean votingIsActive(String votingId) throws IOException {
        File metaFile = new File(voteDir + File.separator + votingId + File.separator + "metadata.properties");
        if (!metaFile.exists()) {
            return false;
        }

        Properties properties = new Properties();
        try (FileInputStream fis = new FileInputStream(metaFile)) {
            properties.load(fis);
        }

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start = LocalDateTime.parse(properties.getProperty("startTime"), DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        LocalDateTime end = LocalDateTime.parse(properties.getProperty("endTime"), DateTimeFormatter.ISO_LOCAL_DATE_TIME);

        return now.isAfter(start) && now.isBefore(end);
    }

    public static boolean hasAlreadyVoted(String username, String votingId) {
        String voteFileName = getVoteFilename(username, votingId) + ".vote";
        File voteFile = new File(voteDir + File.separator + votingId + File.separator + "ballots" + File.separator + voteFileName);
        return voteFile.exists();
    }

    public static boolean verifyVotePresence(String votingId, String voteUuid, PublicKey voterPublicKey) {
        if (!isValidUuid(voteUuid)) {
            return false;
        }

        File ballotsDir = new File(voteDir + File.separator + votingId + File.separator + "ballots");
        if (!ballotsDir.exists() || !ballotsDir.isDirectory()) {
            return false;
        }

        File[] ballotFiles = ballotsDir.listFiles((dir, name) -> name.endsWith(".vote"));
        if (ballotFiles == null || ballotFiles.length == 0) {
            return false;
        }

        for (File voteFile : ballotFiles) {
            try (DataInputStream dis = new DataInputStream(new FileInputStream(voteFile))) {
                int version = dis.readInt();
                if (version != 2) continue;

                int receiptLen = dis.readInt();
                if (receiptLen <= 0 || receiptLen > 512) continue;
                byte[] receiptBytes = new byte[receiptLen];
                dis.readFully(receiptBytes);
                String storedReceipt = new String(receiptBytes, StandardCharsets.UTF_8);

                if (!voteUuid.equals(storedReceipt)) {
                    continue;
                }

                int nonceLen = dis.readInt();
                if (nonceLen <= 0 || nonceLen > 64) continue;
                byte[] nonce = new byte[nonceLen];
                dis.readFully(nonce);

                int keyLen = dis.readInt();
                if (keyLen <= 0 || keyLen > 4096) continue;
                byte[] encryptedKey = new byte[keyLen];
                dis.readFully(encryptedKey);

                int sigLen = dis.readInt();
                if (sigLen <= 0 || sigLen > 4096) continue;
                byte[] signatureBytes = new byte[sigLen];
                dis.readFully(signatureBytes);

                int voteLen = dis.readInt();
                if (voteLen <= 0 || voteLen > 1_000_000) continue;
                byte[] encryptedVote = new byte[voteLen];
                dis.readFully(encryptedVote);

                Signature sig = Signature.getInstance("SHA256withRSA", "BC");
                sig.initVerify(voterPublicKey);
                sig.update(buildSignedPayload(votingId, storedReceipt, nonce, encryptedKey, encryptedVote));

                return sig.verify(signatureBytes);
            } catch (Exception ignored) {
            }
        }

        return false;
    }

    private static boolean isValidUuid(String maybeUuid) {
        if (maybeUuid == null) return false;
        String s = maybeUuid.trim().toLowerCase(Locale.ROOT);
        return s.matches("^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    }
}