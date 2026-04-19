package org.unibl.etf.App;

import org.unibl.etf.services.RegService;

import java.util.Scanner;

public class VoterReg {
    private static Scanner scanner;

    static{
        scanner = new Scanner(System.in);
    }

    public static void registerNewVoter() {
        try {
            System.out.println("Da biste se registrovali kao glasac, neophodno je da unesete sljedece podatke:");
            System.out.print("Vase ime: ");
            String firstName = scanner.nextLine();
            System.out.print("Vase prezime: ");
            String lastName = scanner.nextLine();
            System.out.print("Vase korisnicko ime: ");
            String username = scanner.nextLine();
            System.out.print("Lozinka: ");
            String password = scanner.nextLine();
            RegService.registerNewUser(username, password, true, firstName, lastName);
            System.out.println("Registracija uspjesna!");
        }catch(Exception e) {
            System.out.println("Doslo je do problema prilikom registracije kao glasac.\n" + e.getMessage() + "\nPrintStackTrace poziv je ispod:");
            e.printStackTrace();
        }
    }
}
