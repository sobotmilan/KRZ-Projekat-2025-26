package org.unibl.etf.services;

import org.bouncycastle.util.encoders.Hex;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import java.io.*;

import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Properties;
import java.util.UUID;


public class VotingService {
    private static final String voteDir = "data" + File.separator + "voting";

    public static void encryptVote(String choice, X509Certificate organizerCert, String voteId, PrivateKey voterPrivateKey) throws Exception {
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

        String voterSignature = signVote(encryptedVote, voterPrivateKey);

        serializeVote(voteId, encryptedVote, encryptedKey, initVector, voterSignature);
    }

    public static String signVote(byte[] vote, PrivateKey voterPKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA", "BC");
        signature.initSign(voterPKey);
        signature.update(vote);

        byte[] sigBytes = signature.sign();
        return Hex.toHexString(sigBytes);
    }

    public static void serializeVote(String votingId, byte[] encryptedVote, byte[] wrappedKey, byte[] iv, String voterSignature) throws IOException {
        File votesDir = new File(voteDir + File.separator + votingId + File.separator + "ballots");
        if (!votesDir.exists()) {
            votesDir.mkdirs();
        }

        String fileName = UUID.randomUUID().toString() + ".vote";
        File voteFile = new File(votesDir, fileName);

        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(voteFile))) {
            dos.writeInt(iv.length);
            dos.write(iv);
            dos.writeInt(wrappedKey.length);
            dos.write(wrappedKey);
            byte[] sigBytes = Hex.decode(voterSignature);
            dos.writeInt(sigBytes.length);
            dos.write(sigBytes);
            dos.writeInt(encryptedVote.length);
            dos.write(encryptedVote);
        }
    }

    public static void serializeMetadata(String voteId, String title, String options, LocalDateTime start, LocalDateTime end) throws IOException {
        File metaFile = new File(voteDir + File.separator + voteId + File.separator + "metadata.properties");
        metaFile.getParentFile().mkdirs();

        String hmac = MetadataService.hmac(title, options);

        Properties properties = new Properties();
        properties.setProperty("title", title);
        properties.setProperty("options", options);
        properties.setProperty("integrity", hmac);
        properties.setProperty("startTime", start.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
        properties.setProperty("endTime", end.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));

        try (FileOutputStream fos = new FileOutputStream(metaFile)) {
            properties.store(fos, "Zasticeni metapodaci glasa.");
        }
    }

    public boolean verifyVotePresence(String votingId, String voteUuid) {
        File voteFilePath = new File(voteDir + File.separator + votingId +
                File.separator + "ballots" + File.separator + voteUuid + ".vote");

        return voteFilePath.exists();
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
        LocalDateTime start = LocalDateTime.parse(properties.getProperty("startTime"));
        LocalDateTime end = LocalDateTime.parse(properties.getProperty("endTime"));

        return now.isAfter(start) && now.isBefore(end);
    }
}