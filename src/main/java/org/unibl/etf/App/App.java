package org.unibl.etf.App;

import org.unibl.etf.services.*;
import org.unibl.etf.utility.DigestCalculator;
import org.unibl.etf.utility.Utilities;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Scanner;

public class App {
    public static Scanner scanner;
    private String currentUser;
    private PrivateKey voterPrivateKey;
    private static final String voteDir = "data" + File.separator + "voting";

    static{
        scanner = new Scanner(System.in);
    }

    public void displayEntryPoint() {
        while(true) {
            System.out.println("=====================");
            System.out.println("        JVote");
            System.out.println("=====================");
            System.out.println("1. Prijava");
            System.out.println("2. Registracija");
            System.out.println("0. Izlaz");
            System.out.print("Vas izbor: ");

            int userChoice = scanner.nextInt();
            switch(userChoice) {
                case 1:
                    loginHandler();
                    break;
                case 2:
                    regHandler();
                    break;
                case 0:
                    System.out.println("Dovidjenja!");
                    return;
                default:
                    System.out.println("Neispravan odabir! Pokusajte ponovo...");
            }
        }
    }

    private void loginHandler() {
        scanner.nextLine();

        System.out.println("Za pocetak, molimo unesite Vas digitalni sertifikat, tako sto cete ili unijeti apsolutnu putanju do Vaseg sertifikata, ili tako sto cete iz GUI prozora vaseg odabranog file explorera prevuci ikonu kojom je Vas sertifikat predstavljen u ovaj prozor.");
        String userCertPath = scanner.nextLine().replace("\"", "").trim();
        File userCertFile = new File(userCertPath);

        if(!userCertFile.exists()) {
            System.out.println("Neispravno unijeta putanja do digitalnog sertifikata.");
            return;
        }

        System.out.println("Molimo unesite Vase kredencijale za prijavu na sistem:");
        System.out.print("Korisnicko ime: ");
        String username = scanner.nextLine();
        System.out.print("Lozinka: ");
        String password = scanner.nextLine();

        try {
            UserType type = LoginService.login(username, password, userCertFile);

            PrivateKey privKey = Utilities.extractPrivKeyFromFile(userCertFile,password);
            X509Certificate userCert = Utilities.extractCertificateFromFile(userCertFile,password);

            switch(type) {
                case GLASAC:
                    this.voterPrivateKey = privKey;
                    launchVoterMenu(username);
                    break;
                case ORGANIZATOR:
                    launchOrganizerMenu(username, privKey, userCert);
                    break;
                default:
                    System.out.println("NEPOZNATA ULOGA KORISNIKA U SISTEMU!");
                    break;
            }
        }catch(Exception e) {
            System.out.println("NEUSPJESNA PRIJAVA! " + e.getMessage());
        }
    }

    private void regHandler() {
        System.out.println("Dobrodosli u uslugu JVote! Kako bismo uspjesno registrovali Vas nalog na sistemu, neophodno nam je nekoliko podataka o Vama. Za pocetak:");
        System.out.println("Da li ste Vi organizator ili glasac? (Unijeti odgovarajuci redni broj odabrane opcije)");
        System.out.println("1. Ja sam organizator glasanja.");
        System.out.println("2. Ja sam glasac.");
        int accTypeChoice = -1;
        do {
            System.out.print("Vas odabir: ");
            accTypeChoice = scanner.nextInt();
            switch (accTypeChoice) {
                case 1:
                    OrgReg.registerOrg();
                    break;
                case 2:
                    VoterReg.registerNewVoter();
                    break;
                default:
                    System.out.println("Niste ispravno odabrali jednu od ponudjenih opcija! Molimo pokusajte ponovo.");
            }
        }while(accTypeChoice != 1 && accTypeChoice != 2);
    }

    private void launchVoterMenu(String username) {
        System.out.println("Dobrodosli! Odaberite jednu od ponudjenih opcija ispod:");
        System.out.println("1. Pregled aktivnih glasanja i glasanje");
        System.out.println("2. Verifikacija glasa");
        System.out.println("0. Odjava");
        while (true) {
            System.out.print("Vas izbor: ");
            int choice = scanner.nextInt();
            scanner.nextLine();
            switch (choice) {
                case 1:
                    listActiveVotings(username);
                    break;
                case 2:
                    verifyMyVoteUI(username);
                    break;
                case 0:
                    this.voterPrivateKey = null;
                    return;
                default:
                    System.out.println("Neispravan izbor.");
            }
        }
    }

    private void listActiveVotings(String username) {
        File votingsRoot = new File("data" + File.separator + "voting");

        if (!votingsRoot.exists() || !votingsRoot.isDirectory()) {
            System.out.println("Trenutno nema dostupnih glasanja.");
            return;
        }

        File[] votingsFolders = votingsRoot.listFiles(File::isDirectory);
        if (votingsFolders == null || votingsFolders.length == 0) {
            System.out.println("Trenutno nema dostupnih glasanja.");
            return;
        }

        System.out.println("Glasanja u kojima mozete ucestvovati:");
        List<String> votings = new ArrayList<>();

        for (File folder : votingsFolders) {
            String votingId = folder.getName();
            try {
                Properties properties = MetadataService.loadAndVerifyMetadata(votingId);
                if (properties == null) {
                    continue;
                }

                if (VotingService.votingIsActive(votingId)) {
                    votings.add(votingId);
                    System.out.printf("%d. %s - %s\n", votings.size(), votingId, properties.getProperty("title"));
                }
            } catch (Exception e) {}
        }

        if (votings.isEmpty()) {
            System.out.println("Nema aktivnih glasanja u ovom trenutku.");
            return;
        }

        System.out.println("0. Nazad");
        while(true) {
            System.out.print("Vas odabir: ");
            try {
                int choice = Integer.parseInt(scanner.nextLine());
                if (choice == 0) return;

                if (choice > 0 && choice <= votings.size()) {
                    String selectedId = votings.get(choice - 1);

                    if (VotingService.hasAlreadyVoted(username, selectedId)) {
                        System.out.println("U ovom glasanju ste vec ucestvovali.");
                    } else {
                        try{
                            X509Certificate orgCert = loadOrganizerCert(selectedId);

                            String receipt = VotingService.vote(username,selectedId, this.voterPrivateKey, orgCert);
                            if (receipt != null) {
                                System.out.println("Glas je zabiljezen!");
                                System.out.println("Vas jedinstveni identifikator: " + receipt);
                                System.out.println("Obavezno sacuvajte ovaj ID za kasniju verifikaciju.");
                            }
                        }catch(Exception e) {
                            System.out.println("Neuspjesno glasanje.");
                        }

                    }
                } else {
                    System.out.println("Neispravan izbor!");
                }
            } catch (NumberFormatException e) {
                System.out.println("Molimo unesite broj.");
            }
        }
    }

    private void verifyMyVoteUI(String username) {
        System.out.print("Unesite ID glasanja: ");
        String vId = scanner.nextLine();

        String receipt = VotingService.getVoteFilename(username, vId);

        if (VotingService.verifyVotePresence(vId, receipt)) {
            System.out.println("Vas glas je prisutan i potvrdjen.");
            System.out.println("Identifikator fajla: " + receipt + ".vote");
        } else {
            System.out.println("Glas sa vasim parametrima nije pronadjen.");
        }
    }

    private boolean verifyVoteIntegrity(String votingId, String username) {
        String expectedFileName = VotingService.getVoteFilename(username, votingId);
        File voteFile = new File(voteDir + File.separator + votingId + File.separator + "ballots" + File.separator + expectedFileName + ".vote");

        if (!voteFile.exists()) return false;

        try {
            byte[] fileBytes = Files.readAllBytes(voteFile.toPath());
            String currentHash = DigestCalculator.SHA256(fileBytes);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private X509Certificate loadOrganizerCert(String votingId) throws Exception {
        File certFile = new File("data" + File.separator + "voting" + File.separator + votingId + File.separator + "organizer.cer");
        if (!certFile.exists()) {
            throw new FileNotFoundException("Sertifikat organizatora nije pronađen za ovo glasanje!");
        }

        try (FileInputStream fis = new FileInputStream(certFile)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            return (X509Certificate) cf.generateCertificate(fis);
        }
    }

    private void launchOrganizerMenu(String username, PrivateKey orgKey, X509Certificate orgCert) {
        System.out.println("Odaberite jednu od ponudjenih opcija za rad:");
        System.out.println("1. Kreiraj novo glasanje");
        System.out.println("2. Pregledaj rezultate završenih glasanja");
        System.out.println("0. Odjava");
        while (true) {
            System.out.print("Vaš izbor: ");
            try {
                int choice = Integer.parseInt(scanner.nextLine());
                switch (choice) {
                    case 1:
                        PollCreationService.createPoll(orgCert);
                        break;
                    case 2:
                        VoteCountingService.manageVotings(orgKey);
                        break;
                    case 0:
                        return;
                    default:
                        System.out.println("Neispravan izbor.");
                }
            } catch (Exception e) {
                System.out.println("Greška: " + e.getMessage());
            }
        }
    }
}
