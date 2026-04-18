package org.unibl.etf.App;

import org.unibl.etf.services.RegService;

import java.util.Scanner;

public class OrgReg {
    public static Scanner scanner;

    static{
        scanner = new Scanner(System.in);
    }

    public static void registerOrg() {
        try {
            System.out.println("Kako biste se registrovali kao organizator, molimo da unesete sljedece podatke koji identifikuju Vasu organizaciju:");
            System.out.print("Naziv organizacije: ");
            String nazivOrg = scanner.nextLine();
            System.out.print("Identifikacioni broj Vase organizacije: ");
            String orgID = scanner.nextLine();
            System.out.print("Lozinka: ");
            String password = scanner.nextLine();
            RegService.registerNewUser(orgID,password,false,nazivOrg);
            System.out.println("Registracija uspjesna!");
        }catch(Exception e) {
            System.err.println("Doslo je do problema prilikom registracije kao organizator glasanja.\n" + e.getMessage() + "\nPrintStackTrace poziv je ispod:");
            e.printStackTrace();
        }
    }
}
