package org.unibl.etf.services;

import org.bouncycastle.util.encoders.Hex;
import org.unibl.etf.utility.DigestCalculator;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import java.io.*;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Properties;
import java.util.Scanner;


public class VotingService {
    private static final String voteDir = "data" + File.separator + "voting";
    private static final Scanner scanner;

    static{
        scanner = new Scanner(System.in);
    }

    public static String vote(String username, String selectedId, PrivateKey voterPrivateKey, X509Certificate orgCert) throws Exception {
        Properties properties = MetadataService.loadAndVerifyMetadata(selectedId);
        if(properties == null) {
            throw new Exception("Metapodaci glasanja su neispravni.");
        }

        String title = properties.getProperty("title");
        String desc = properties.getProperty("description");
        String optionsStr = properties.getProperty("options");
        String[] optionsArr = optionsStr.split(",");

        System.out.println("Naslov glasanja: " + title);
        System.out.println("Opis glasanja: " + desc);
        System.out.println("Odaberite jednu od opcija za ucesce u glasanju:");
        for(int i = 0; i<optionsArr.length; i++) {
            System.out.printf("%d. %s\n", (i+1), optionsArr[i].trim());
        }
        System.out.println("0. Odustanak od ucesca u ovom glasanju");

        int userChoice = -1;
        while(userChoice < 0 || userChoice > optionsArr.length) {
            System.out.print("Vas izbor: ");
            if (scanner.hasNextInt()) {
                userChoice = scanner.nextInt();
            }
            scanner.nextLine();
        }

        if(userChoice == 0) {
            return null;
        }

        String choice = optionsArr[userChoice - 1].trim();

        String voteUuid = VotingService.getVoteFilename(username, selectedId);

        VotingService.encryptVote(choice, orgCert, selectedId, voterPrivateKey, username);

        return voteUuid;
    }


    public static void encryptVote(String choice, X509Certificate organizerCert, String voteId, PrivateKey voterPrivateKey, String username) throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES", "BC");
        keyGen.init(256);
        SecretKey aesKey = keyGen.generateKey();

        Cipher aesCipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");
        byte[] initVector = new byte[16];
        new java.security.SecureRandom().nextBytes(initVector);
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, new javax.crypto.spec.IvParameterSpec(initVector));
        byte[] encryptedVote = aesCipher.doFinal(choice.getBytes());

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC");
        rsaCipher.init(Cipher.ENCRYPT_MODE, organizerCert.getPublicKey());
        byte[] encryptedKey = rsaCipher.doFinal(aesKey.getEncoded());

        String voterSignature = signVote(voteId, initVector, encryptedKey, encryptedVote, voterPrivateKey);

        serializeVote(voteId, encryptedVote, encryptedKey, initVector, voterSignature, username);
    }

    public static String signVote(String voteId, byte[] initVector, byte[] encryptedKey, byte[] encryptedVote, PrivateKey voterPKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA", "BC");
        signature.initSign(voterPKey);
        signature.update(buildSignedPayload(voteId, initVector, encryptedKey, encryptedVote));

        byte[] sigBytes = signature.sign();
        return Hex.toHexString(sigBytes);
    }

    private static byte[] buildSignedPayload(String voteId, byte[] initVector, byte[] encryptedKey, byte[] encryptedVote) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(bos);

        byte[] voteIdBytes = voteId.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        dos.writeInt(voteIdBytes.length);
        dos.write(voteIdBytes);

        dos.writeInt(initVector.length);
        dos.write(initVector);

        dos.writeInt(encryptedKey.length);
        dos.write(encryptedKey);

        dos.writeInt(encryptedVote.length);
        dos.write(encryptedVote);

        dos.flush();
        return bos.toByteArray();
    }

    public static String getVoteFilename(String username, String voteID) {
        String rawStr = username + "::" + voteID;
        return DigestCalculator.SHA256(rawStr.getBytes()).substring(0,16);
    }

    public static void serializeVote(String voteID, byte[] encryptedVote, byte[] encryptedKey, byte[] initVector, String voterSignature, String username) throws IOException {
        File ballotsDir = new File(voteDir + File.separator + voteID + File.separator + "ballots");
        if (!ballotsDir.exists()) {
            ballotsDir.mkdirs();
        }

        String fileName = getVoteFilename(username, voteID) + ".vote";
        File voteFile = new File(ballotsDir, fileName);

        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(voteFile))) {
            dos.writeInt(initVector.length);
            dos.write(initVector);
            dos.writeInt(encryptedKey.length);
            dos.write(encryptedKey);
            byte[] sigBytes = Hex.decode(voterSignature);
            dos.writeInt(sigBytes.length);
            dos.write(sigBytes);
            dos.writeInt(encryptedVote.length);
            dos.write(encryptedVote);
        }
    }

    public static void serializeMetadata(String voteId, String title,String description, String options, LocalDateTime start, LocalDateTime end) throws IOException {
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
        if(!metaFile.exists()) {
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
        String fileName = voteUuid.endsWith(".vote") ? voteUuid : voteUuid + ".vote";
        File voteFile = new File(voteDir + File.separator + votingId + File.separator + "ballots" + File.separator + fileName);

        if (!voteFile.exists()) {
            return false;
        }

        try (DataInputStream dis = new DataInputStream(new FileInputStream(voteFile))) {
            int ivLen = dis.readInt();
            byte[] initVector = new byte[ivLen];
            dis.readFully(initVector);

            int keyLen = dis.readInt();
            byte[] encryptedKey = new byte[keyLen];
            dis.readFully(encryptedKey);

            int sigLen = dis.readInt();
            byte[] signatureBytes = new byte[sigLen];
            dis.readFully(signatureBytes);

            int voteLen = dis.readInt();
            byte[] encryptedVote = new byte[voteLen];
            dis.readFully(encryptedVote);

            Signature sig = Signature.getInstance("SHA256withRSA", "BC");
            sig.initVerify(voterPublicKey);
            sig.update(buildSignedPayload(votingId, initVector, encryptedKey, encryptedVote));

            return sig.verify(signatureBytes);

        } catch (Exception e) {
            System.out.println("Greska prilikom kriptografske verifikacije: " + e.getMessage());
            return false;
        }
    }
}