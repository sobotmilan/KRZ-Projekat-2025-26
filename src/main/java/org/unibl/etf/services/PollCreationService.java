package org.unibl.etf.services;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Scanner;
import java.util.UUID;

public class PollCreationService {
    private static Scanner scanner;

    static{
        scanner = new Scanner(System.in);
    }

    public static void createPoll(X509Certificate orgCert) {
        System.out.println("Da biste kreirali novo glasanje, potrebno je unijeti par podataka:");
        System.out.print("Unesite naslov glasanja: ");
        String title = scanner.nextLine();
        System.out.print("Unesite opis glasanja: ");
        String desc = scanner.nextLine();
        System.out.println("Unesite datum i vrijeme pocetka (BITNO: FORMAT MORA BITI dd-MM-yyyy HH:mm):");
        LocalDateTime start = LocalDateTime.parse(scanner.nextLine(), DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm"));
        System.out.println("Unesite datum i vrijeme zavrsetka (BITNO: FORMAT MORA BITI dd-MM-yyyy HH:mm):");
        LocalDateTime end = LocalDateTime.parse(scanner.nextLine(), DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm"));
        String options;
        while(true) {
            System.out.print("Unesite moguce kandidate glasanja ali razdvojene zarezom (npr. naziv_prvog_izbora, naziv_drugog_izbora): ");
            options = scanner.nextLine();
            if(options.split(",").length < 2 || options.split(",").length > 5 ) {
                System.out.println("Morate unijeti izmedju 2 i 5 opcija!");
            }else {
                break;
            }
        }

        String votingId = UUID.randomUUID().toString().substring(0, 8);

        try {
            VotingService.serializeMetadata(votingId, title, desc, options, start, end);

            exportPublicCert(votingId, orgCert);

            System.out.println("Glasanje je uspjesno kreirano sa ID: " + votingId);
        } catch (Exception e) {
            System.out.println("Greska: " + e.getMessage());
        }
    }

    private static void exportPublicCert(String votingID, X509Certificate cert) throws Exception {
        File dir = new File("data" + File.separator + "voting" + File.separator + votingID);
        dir.mkdirs();
        try(FileOutputStream fos = new FileOutputStream(new File(dir, "organizator.cer"))) {
            fos.write(cert.getEncoded());
        }
    }
}
